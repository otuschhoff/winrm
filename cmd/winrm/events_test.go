package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/wsman"
)

func TestEventsSymlinkAndFlagsValidation(t *testing.T) {
	var stderr bytes.Buffer

	for _, prog := range []string{"winev", "/usr/local/bin/winev", "winrm-events", `C:\bin\winev.exe`, "WINEV"} {
		o, err := parseOptionsForProgram(prog, []string{"-F", "none", "-channel", "Security", "-format", "json", "-from-start", "-once", "-l", "alice", "host.example"}, &stderr)
		if err != nil {
			t.Fatalf("parseOptionsForProgram(%q): %v", prog, err)
		}
		if o.shell != shellEvents || o.eventChannel != "Security" || o.cimFormat != "json" || !o.eventFromStart || !o.eventOnce {
			t.Fatalf("prog %q: unexpected options: shell=%q chan=%q fmt=%q", prog, o.shell, o.eventChannel, o.cimFormat)
		}
	}

	// Explicit -shell cmd overrides winev symlink.
	oOverride, err := parseOptionsForProgram("winev", []string{"-F", "none", "-cmd", "-l", "alice", "host.example"}, &stderr)
	if err != nil || oOverride.shell != shellCmd {
		t.Fatalf("winev -cmd override = %q, %v", oOverride.shell, err)
	}

	// Invalid combinations rejected.
	for _, tc := range []struct {
		prog string
		args []string
	}{
		{"winrm", []string{"-F", "none", "-channel", "System", "-l", "alice", "host.example"}},
		{"winev", []string{"-F", "none", "-format", "yaml", "-l", "alice", "host.example"}},
		{"winev", []string{"-F", "none", "-content-format", "Bad", "-l", "alice", "host.example"}},
	} {
		if _, err := parseOptionsForProgram(tc.prog, tc.args, &stderr); err == nil {
			t.Fatalf("expected error for %s %v", tc.prog, tc.args)
		}
	}
}

func eventSoapResp(headerExtra, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/Response</a:Action>` + headerExtra + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func TestEventsTailingBookmarksFormatsAndControlMaster(t *testing.T) {
	var mu sync.Mutex
	var subscribeRequests []string
	unsubCount := 0
	pullNum := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, wsman.ActionSubscribe):
			subscribeRequests = append(subscribeRequests, body)
			_, _ = io.WriteString(w, eventSoapResp("", `<e:SubscribeResponse><e:Expires>PT600S</e:Expires><n:EnumerationContext>E1</n:EnumerationContext></e:SubscribeResponse>`))
		case strings.Contains(body, wsman.ActionPull):
			pullNum++
			recID := strconv.Itoa(100 + pullNum)
			bm := `<w:Bookmark><BookmarkList><Bookmark Channel="System" RecordId="` + recID + `" IsCurrent="true"/></BookmarkList></w:Bookmark>`
			_, _ = io.WriteString(w, eventSoapResp(bm, `<n:PullResponse>
  <n:EnumerationContext>E2</n:EnumerationContext>
  <n:Items>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Service Control Manager"/>
        <EventID>7036</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-09T17:15:00Z"/>
        <EventRecordID>`+recID+`</EventRecordID>
        <Channel>System</Channel>
        <Computer>WIN01</Computer>
      </System>
      <EventData><Data Name="param1">WinRM</Data></EventData>
      <RenderingInfo Culture="en-US"><Message>WinRM service entered the running state.</Message></RenderingInfo>
    </Event>
  </n:Items>
</n:PullResponse>`))
		case strings.Contains(body, wsman.ActionUnsubscribe):
			unsubCount++
			_, _ = io.WriteString(w, eventSoapResp("", `<e:UnsubscribeResponse/>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client := newFakeCLIClient(t, srv)
	ctx := context.Background()
	bmPath := filepath.Join(t.TempDir(), "state", "system.bookmark.xml")

	// Run 1: JSON output, creates bookmark file with RecordId="101".
	var stdout, stderr bytes.Buffer
	code, err := runClientShell(ctx, client, options{
		host:               "win.example",
		shell:              shellEvents,
		eventChannel:       "System",
		eventBookmarkFile:  bmPath,
		eventFromStart:     true,
		eventOnce:          true,
		cimFormat:          "json",
		eventContentFormat: string(eventing.FormatRenderedText),
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("events JSON run failed: code=%d err=%v", code, err)
	}
	var decoded eventJSON
	if jsonErr := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &decoded); jsonErr != nil {
		t.Fatalf("invalid event JSON %q: %v", stdout.String(), jsonErr)
	}
	if decoded.EventID != 7036 || decoded.EventRecordID != 101 || decoded.EventData["param1"] != "WinRM" {
		t.Fatalf("unexpected JSON event: %+v", decoded)
	}
	saved1, err := os.ReadFile(bmPath)
	if err != nil || !strings.Contains(string(saved1), `RecordId="101"`) {
		t.Fatalf("bookmark file after run 1 = %q, %v", string(saved1), err)
	}

	// Run 2: text output with -max-events 1, resumes from RecordId="101".
	stdout.Reset()
	code, err = runClientShell(ctx, client, options{
		host:              "win.example",
		shell:             shellEvents,
		eventChannel:      "System",
		eventBookmarkFile: bmPath,
		eventMaxEvents:    1,
		cimFormat:         "text",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 || !strings.Contains(stdout.String(), "2026-12-09 17:15:00 [System] EventID=7036 RecordID=102") {
		t.Fatalf("events text run failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	// Run 3: XML output via ControlMaster multiplexing, resumes from RecordId="102".
	sock := filepath.Join(t.TempDir(), "events.sock")
	master, err := startControlMaster(ctx, client, options{host: "win.example", user: "alice"}, sock)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code, err = runViaControlSocket(ctx, sock, options{
		host:               "win.example",
		shell:              shellEvents,
		eventChannel:       "System",
		eventBookmarkFile:  bmPath,
		eventOnce:          true,
		cimFormat:          "xml",
		eventContentFormat: string(eventing.FormatEvents),
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	master.stop()
	master.wait()
	if err != nil || code != 0 || !strings.Contains(stdout.String(), "<EventRecordID>103</EventRecordID>") {
		t.Fatalf("multiplexed winev XML run failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(subscribeRequests) != 3 || !strings.Contains(subscribeRequests[1], `RecordId="101"`) || !strings.Contains(subscribeRequests[2], `RecordId="102"`) {
		t.Fatalf("unexpected Subscribe resume chain: %d requests", len(subscribeRequests))
	}
	if unsubCount != 3 {
		t.Fatalf("expected 3 clean Unsubscribe calls, got %d", unsubCount)
	}

	// Invalid bookmark file returns error.
	badBM := filepath.Join(t.TempDir(), "bad.xml")
	if writeErr := os.WriteFile(badBM, []byte("<NotABookmark/>"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, bmErr := loadEventBookmarkFile(badBM); bmErr == nil {
		t.Fatal("expected error for invalid bookmark file")
	}
}
