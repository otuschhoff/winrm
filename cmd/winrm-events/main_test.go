package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/wsman"
)

func TestParseCLIOptionsValidation(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := parseCLIOptions([]string{}, &stderr); err == nil {
		t.Fatal("expected error when -host is missing")
	}
	if _, err := parseCLIOptions([]string{"-host", "win.example", "-auth", "basic"}, &stderr); err == nil {
		t.Fatal("expected error for basic auth without -https")
	}
	if _, err := parseCLIOptions([]string{"-host", "win.example", "-format", "yaml"}, &stderr); err == nil {
		t.Fatal("expected error for unsupported -format")
	}
	if _, err := parseCLIOptions([]string{"-host", "win.example", "-content-format", "Bad"}, &stderr); err == nil {
		t.Fatal("expected error for unsupported -content-format")
	}

	o, err := parseCLIOptions([]string{
		"-host", "win.example",
		"-https",
		"-auth", "basic",
		"-channel", "Security",
		"-xpath", "*[System[(EventID=4624)]]",
		"-format", "json",
		"-from-start",
		"-once",
	}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if o.port != defaultHTTPSPort || o.channel != "Security" || o.outputFormat != "json" || !o.fromStart || !o.once {
		t.Fatalf("unexpected options: %+v", o)
	}
}

func soapResp(headerExtra, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/Response</a:Action>` + headerExtra + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func newTestWSMan(t *testing.T, srv *httptest.Server) *wsman.Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 10*time.Second)
	base, err := winrm.NewClientWithParameters(ep, "alice", "secret", winrm.DefaultParameters)
	if err != nil {
		t.Fatal(err)
	}
	return wsman.NewClient(base)
}

func TestTailEventsBookmarkPersistenceAndFormats(t *testing.T) {
	var mu sync.Mutex
	var subscribeRequests []string
	var unsubCount int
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
			_, _ = io.WriteString(w, soapResp("", `<e:SubscribeResponse><e:Expires>PT600S</e:Expires><n:EnumerationContext>E1</n:EnumerationContext></e:SubscribeResponse>`))
		case strings.Contains(body, wsman.ActionPull):
			pullNum++
			recID := strconv.Itoa(100 + pullNum)
			bm := `<w:Bookmark><BookmarkList><Bookmark Channel="System" RecordId="` + recID + `" IsCurrent="true"/></BookmarkList></w:Bookmark>`
			_, _ = io.WriteString(w, soapResp(bm, `<n:PullResponse>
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
			_, _ = io.WriteString(w, soapResp("", `<e:UnsubscribeResponse/>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	bmPath := filepath.Join(t.TempDir(), "state", "system.bookmark.xml")
	ws := newTestWSMan(t, srv)

	// Run 1: JSON output, creates bookmark file with RecordId="101".
	var out1 bytes.Buffer
	err := tailEvents(context.Background(), ws, cliOptions{
		channel:       "System",
		xpath:         "*",
		bookmarkFile:  bmPath,
		fromStart:     true,
		once:          true,
		outputFormat:  "json",
		contentFormat: string(eventing.FormatRenderedText),
		locale:        "en-US",
	}, &out1)
	if err != nil {
		t.Fatal(err)
	}
	var decoded eventJSON
	if jsonErr := json.Unmarshal(bytes.TrimSpace(out1.Bytes()), &decoded); jsonErr != nil {
		t.Fatalf("invalid JSON output %q: %v", out1.String(), jsonErr)
	}
	if decoded.EventID != 7036 || decoded.EventRecordID != 101 || decoded.EventData["param1"] != "WinRM" {
		t.Fatalf("unexpected JSON event: %+v", decoded)
	}

	saved1, err := os.ReadFile(bmPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved1), `RecordId="101"`) {
		t.Fatalf("bookmark file after run 1 = %q", string(saved1))
	}

	// Run 2: text output, resumes from RecordId="101" and updates bookmark to RecordId="102".
	var out2 bytes.Buffer
	err = tailEvents(context.Background(), ws, cliOptions{
		channel:       "System",
		xpath:         "*",
		bookmarkFile:  bmPath,
		maxEvents:     1,
		outputFormat:  "text",
		contentFormat: string(eventing.FormatRenderedText),
		locale:        "en-US",
	}, &out2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out2.String(), "2026-12-09 17:15:00 [System] EventID=7036 RecordID=102") {
		t.Fatalf("unexpected text output: %q", out2.String())
	}

	// Run 3: XML output.
	var out3 bytes.Buffer
	err = tailEvents(context.Background(), ws, cliOptions{
		channel:       "System",
		xpath:         "*",
		bookmarkFile:  bmPath,
		once:          true,
		outputFormat:  "xml",
		contentFormat: string(eventing.FormatEvents),
		locale:        "en-US",
	}, &out3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out3.String(), "<EventRecordID>103</EventRecordID>") {
		t.Fatalf("unexpected XML output: %q", out3.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(subscribeRequests) != 3 {
		t.Fatalf("expected 3 Subscribe requests, got %d", len(subscribeRequests))
	}
	if !strings.Contains(subscribeRequests[1], `RecordId="101"`) {
		t.Fatalf("run 2 Subscribe did not resume from RecordId 101:\n%s", subscribeRequests[1])
	}
	if !strings.Contains(subscribeRequests[2], `RecordId="102"`) {
		t.Fatalf("run 3 Subscribe did not resume from RecordId 102:\n%s", subscribeRequests[2])
	}
	if unsubCount != 3 {
		t.Fatalf("expected 3 clean Unsubscribe calls, got %d", unsubCount)
	}
}
