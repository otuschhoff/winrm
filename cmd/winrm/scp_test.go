package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

func TestPSCPSymlinkAndSCPFlags(t *testing.T) {
	for _, prog := range []string{"pscp", "/usr/local/bin/pscp", `C:\bin\pscp.exe`, "wincp", "winrm-scp"} {
		var stderr bytes.Buffer
		o, err := parseOptionsForProgram(prog, []string{
			"-F", "none", "-r", "-p", "-B", "-C", "-q", "-P", "5986", "--https",
			"./local.txt", `alice@win.example:C:\Temp\remote.txt`,
		}, &stderr)
		if err != nil {
			t.Fatalf("parseOptionsForProgram(%q): %v", prog, err)
		}
		if o.shell != shellSCP || !o.scpUpload || !o.scpRecursive || !o.scpPreserve || !o.batchMode || !o.quiet {
			t.Fatalf("prog=%q unexpected scp flags: %+v", prog, o)
		}
		if o.host != "win.example" || o.user != "alice" || o.port != 5986 || !o.https {
			t.Fatalf("prog=%q unexpected target: %+v", prog, o)
		}
		if len(o.scpSources) != 1 || o.scpSources[0] != "./local.txt" || o.scpDest != `C:\Temp\remote.txt` {
			t.Fatalf("prog=%q unexpected paths: sources=%v dest=%q", prog, o.scpSources, o.scpDest)
		}
	}

	// Download syntax with Kerberos principal and IPv6
	var stderr bytes.Buffer
	oDown, err := parseOptionsForProgram("pscp", []string{
		"-F", "none", `alice@EXAMPLE.COM@[::1]:C:\Logs\app.log`, "/tmp/app.log",
	}, &stderr)
	if err != nil {
		t.Fatalf("download parse: %v", err)
	}
	if oDown.scpUpload || oDown.host != "::1" || oDown.user != "alice@EXAMPLE.COM" || oDown.scpDest != "/tmp/app.log" {
		t.Fatalf("unexpected download options: %+v", oDown)
	}

	// Validation rejections
	for _, tc := range []struct {
		prog string
		args []string
	}{
		{"pscp", []string{"-F", "none", "only-one-arg"}},
		{"pscp", []string{"-F", "none", "./a.txt", "./b.txt"}},
		{"pscp", []string{"-F", "none", "h1:a.txt", "h2:b.txt"}},
		{"pscp", []string{"-F", "none", "h1:a.txt", "h2:b.txt", "/tmp"}},
		{"winrm", []string{"-F", "none", "-r", "alice@win.example"}},
		{"winrm", []string{"-F", "none", "--list-sessions", "alice@win.example"}},
		{"winrm", []string{"-F", "none", "--disconnect", "alice@win.example"}},
		{"winrm", []string{"-F", "none", "--reconnect", "SHELL-1", "alice@win.example"}},
	} {
		if _, err := parseOptionsForProgram(tc.prog, tc.args, &stderr); err == nil {
			t.Fatalf("expected error for prog=%q args=%v", tc.prog, tc.args)
		}
	}
}

func TestParseSCPEndpointWindowsLocalDrive(t *testing.T) {
	ep, err := parseSCPEndpoint(`C:\Users\alice\file.txt`)
	if err != nil || ep.remote || ep.path != `C:\Users\alice\file.txt` {
		t.Fatalf("Windows drive path misparsed: ep=%+v err=%v", ep, err)
	}
	ep2, err := parseSCPEndpoint(`win01:C:\Temp\out.txt`)
	if err != nil || !ep2.remote || ep2.host != "win01" || ep2.path != `C:\Temp\out.txt` {
		t.Fatalf("remote Windows path misparsed: ep=%+v err=%v", ep2, err)
	}
}

func TestPSCPUploadDownloadAndControlMaster(t *testing.T) {
	var (
		mu       sync.Mutex
		poolID   psrp.GUID
		defrag   = psrp.NewDefragmenter(psrp.DefaultMaxMessageBytes)
		frag     = psrp.NewFragmenter(psrp.DefaultMaxFragmentSize)
		stored   = map[string][]byte{}
		curPipe  psrp.GUID
		curInput bytes.Buffer
		cmdCount int
	)

	encode := func(msgType psrp.MessageType, plID psrp.GUID, payload any) []byte {
		data, err := psrp.MarshalCLIXML(payload)
		if err != nil {
			panic(err)
		}
		wire, err := (psrp.Message{
			Destination:    psrp.DestinationClient,
			Type:           msgType,
			RunspacePoolID: poolID,
			PipelineID:     plID,
			Data:           data,
		}).MarshalBinary()
		if err != nil {
			panic(err)
		}
		frags, err := frag.Fragment(wire)
		if err != nil {
			panic(err)
		}
		var out bytes.Buffer
		for _, f := range frags {
			out.Write(f)
		}
		return out.Bytes()
	}

	ingest := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		msgs, err := defrag.Add(raw)
		if err != nil {
			return
		}
		for _, m := range msgs {
			dec, err := psrp.DecodeMessage(m)
			if err != nil {
				continue
			}
			if poolID == psrp.ZeroGUID {
				poolID = dec.RunspacePoolID
			}
			if dec.Type == psrp.MessageCreatePipeline {
				curPipe = dec.PipelineID
				curInput.Reset()
			}
			if dec.Type == psrp.MessagePipelineInput {
				if val, err := psrp.DecodeCLIXML(dec.Data); err == nil {
					if s, ok := val.(string); ok {
						b, _ := base64.StdEncoding.DecodeString(s)
						curInput.Write(b)
					}
				}
			}
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionCreate):
			if start := strings.Index(body, `http://schemas.microsoft.com/powershell">`); start >= 0 {
				rest := body[start+len(`http://schemas.microsoft.com/powershell">`):]
				if end := strings.Index(rest, "</creationXml>"); end >= 0 {
					ingest(rest[:end])
				}
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>SCP-SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "/windows/shell/Command"):
			cmdCount++
			if start := strings.Index(body, "<rsp:Arguments>"); start >= 0 {
				rest := body[start+len("<rsp:Arguments>"):]
				if end := strings.Index(rest, "</rsp:Arguments>"); end >= 0 {
					ingest(rest[:end])
				}
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:CommandId>CMD-`+strconv.Itoa(cmdCount)+`</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "/windows/shell/Send"):
			if b64 := extractStreamTagText(body); b64 != "" {
				ingest(b64)
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:SendResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/></s:Body></s:Envelope>`)
		case strings.Contains(body, wsman.ActionDelete):
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
		case strings.Contains(body, "/windows/shell/Receive"):
			var chunks [][]byte
			done := false
			if !strings.Contains(body, `CommandId="`) {
				chunks = [][]byte{
					encode(psrp.MessageSessionCapability, psrp.ZeroGUID, &psrp.PSObject{Extended: map[string]any{"protocolversion": "2.3"}}),
					encode(psrp.MessageRunspacePoolState, psrp.ZeroGUID, &psrp.PSObject{Extended: map[string]any{"RunspaceState": int32(psrp.RunspacePoolOpened)}}),
				}
			} else {
				done = true
				switch cmdCount {
				case 1:
					// StatRemote for upload dest
					chunks = [][]byte{
						encode(psrp.MessagePipelineOutput, curPipe, `{"path":"C:\\Temp\\hello.txt","exists":false,"is_dir":false,"size":0,"mtime":""}`),
						encode(psrp.MessagePipelineState, curPipe, &psrp.PSObject{Extended: map[string]any{"PipelineState": int32(psrp.PipelineCompleted)}}),
					}
				case 2:
					// CopyToRemote
					data := append([]byte(nil), curInput.Bytes()...)
					stored[`C:\Temp\hello.txt`] = data
					sum := sha256.Sum256(data)
					meta, _ := json.Marshal(map[string]any{
						"path":   `C:\Temp\hello.txt`,
						"bytes":  len(data),
						"sha256": hex.EncodeToString(sum[:]),
					})
					chunks = [][]byte{
						encode(psrp.MessagePipelineOutput, curPipe, string(meta)),
						encode(psrp.MessagePipelineState, curPipe, &psrp.PSObject{Extended: map[string]any{"PipelineState": int32(psrp.PipelineCompleted)}}),
					}
				case 3:
					// StatRemote for download source
					data := stored[`C:\Temp\hello.txt`]
					st, _ := json.Marshal(map[string]any{
						"path":   `C:\Temp\hello.txt`,
						"exists": true,
						"is_dir": false,
						"size":   len(data),
						"mtime":  "2026-12-10T10:00:00Z",
					})
					chunks = [][]byte{
						encode(psrp.MessagePipelineOutput, curPipe, string(st)),
						encode(psrp.MessagePipelineState, curPipe, &psrp.PSObject{Extended: map[string]any{"PipelineState": int32(psrp.PipelineCompleted)}}),
					}
				default:
					// CopyFromRemote
					data := stored[`C:\Temp\hello.txt`]
					sum := sha256.Sum256(data)
					hdr, _ := json.Marshal(map[string]any{"path": `C:\Temp\hello.txt`, "bytes": len(data), "mtime": "2026-12-10T10:00:00Z"})
					ftr, _ := json.Marshal(map[string]any{"path": `C:\Temp\hello.txt`, "bytes": len(data), "sha256": hex.EncodeToString(sum[:]), "mtime": "2026-12-10T10:00:00Z"})
					chunks = [][]byte{
						encode(psrp.MessagePipelineOutput, curPipe, string(hdr)),
						encode(psrp.MessagePipelineOutput, curPipe, base64.StdEncoding.EncodeToString(data)),
						encode(psrp.MessagePipelineOutput, curPipe, string(ftr)),
						encode(psrp.MessagePipelineState, curPipe, &psrp.PSObject{Extended: map[string]any{"PipelineState": int32(psrp.PipelineCompleted)}}),
					}
				}
			}
			var b strings.Builder
			b.WriteString(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`)
			for _, c := range chunks {
				b.WriteString(`<rsp:Stream Name="stdout">`)
				b.WriteString(base64.StdEncoding.EncodeToString(c))
				b.WriteString(`</rsp:Stream>`)
			}
			state := "Running"
			if done {
				state = "Done"
			}
			b.WriteString(`<rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/` + state + `"/></rsp:ReceiveResponse></s:Body></s:Envelope>`)
			_, _ = io.WriteString(w, b.String())
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	client, err := newClient(options{
		host:    u.Hostname(),
		port:    port,
		auth:    authBasic,
		user:    "alice",
		timeout: defaultCLIRequestTimeout,
	}, func() (string, error) { return "secret", nil })
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "hello.txt")
	wantContent := []byte("pscp-over-psrp-and-controlmaster")
	if err := os.WriteFile(srcFile, wantContent, 0o600); err != nil {
		t.Fatal(err)
	}
	dstFile := filepath.Join(tmp, "roundtrip.txt")

	sock := filepath.Join(tmp, "ctrl.sock")
	master, err := startControlMaster(context.Background(), client, options{
		host:           u.Hostname(),
		user:           "alice",
		controlPersist: "30s",
	}, sock)
	if err != nil {
		t.Fatalf("startControlMaster: %v", err)
	}
	defer func() {
		master.stop()
		master.wait()
	}()

	// 1. Upload via ControlMaster
	var out1, err1 bytes.Buffer
	code, err := runViaControlSocket(context.Background(), sock, options{
		shell:      shellSCP,
		scpUpload:  true,
		scpSources: []string{srcFile},
		scpDest:    `C:\Temp\hello.txt`,
	}, io.NopCloser(strings.NewReader("")), &out1, &err1, nil)
	if code != 0 || err != nil {
		t.Fatalf("control upload failed: code=%d err=%v stderr=%q", code, err, err1.String())
	}
	if !strings.Contains(err1.String(), "100%") {
		t.Fatalf("expected progress output on stderr, got %q", err1.String())
	}

	// 2. Download via ControlMaster (reuses pooled PSRP RunspacePool!)
	var out2, err2 bytes.Buffer
	code, err = runViaControlSocket(context.Background(), sock, options{
		shell:       shellSCP,
		scpUpload:   false,
		scpPreserve: true,
		scpSources:  []string{`C:\Temp\hello.txt`},
		scpDest:     dstFile,
	}, io.NopCloser(strings.NewReader("")), &out2, &err2, nil)
	if code != 0 || err != nil {
		t.Fatalf("control download failed: code=%d err=%v stderr=%q", code, err, err2.String())
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(got, wantContent) {
		t.Fatalf("roundtrip content mismatch: err=%v got=%q", err, string(got))
	}
}

func TestSafeRemotePathBaseRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"..", "foo/..", `C:\foo\..`} {
		if _, err := safeRemotePathBase(bad); err == nil {
			t.Fatalf("safeRemotePathBase(%q) should fail", bad)
		}
	}
	if base, err := safeRemotePathBase(`C:\Temp\report.txt`); err != nil || base != "report.txt" {
		t.Fatalf("safeRemotePathBase valid = (%q, %v)", base, err)
	}
}

func extractStreamTagText(body string) string {
	sIdx := strings.Index(body, "<rsp:Stream ")
	if sIdx < 0 {
		return ""
	}
	sub := body[sIdx:]
	gt := strings.Index(sub, ">")
	if gt < 0 {
		return ""
	}
	rest := sub[gt+1:]
	end := strings.Index(rest, "</rsp:Stream>")
	if end < 0 {
		return ""
	}
	return rest[:end]
}
