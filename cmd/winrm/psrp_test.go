package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

func TestPSRPOptionsAndEffectiveConfig(t *testing.T) {
	var stderr bytes.Buffer
	o, err := parseOptions([]string{"-F", "none", "-shell", "psrp", "-configuration", "JEA.Ops", "-l", "alice", "host.example", "Get-Date"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if o.shell != shellPSRP || o.configuration != "JEA.Ops" || o.command != "Get-Date" {
		t.Fatalf("unexpected parsed options: shell=%q cfg=%q cmd=%q", o.shell, o.configuration, o.command)
	}

	var cfgOut bytes.Buffer
	if err := printEffectiveConfig(&cfgOut, o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfgOut.String(), "shell psrp\n") || !strings.Contains(cfgOut.String(), "configurationname JEA.Ops\n") {
		t.Fatalf("unexpected -G output:\n%s", cfgOut.String())
	}

	o2, err := parseOptions([]string{"-F", "none", "-o", "Shell=psrp", "-o", "ConfigurationName=Microsoft.Exchange", "-l", "alice", "host.example"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if o2.shell != shellPSRP || o2.configuration != "Microsoft.Exchange" {
		t.Fatalf("unexpected -o options: shell=%q cfg=%q", o2.shell, o2.configuration)
	}
}

type fakeCLIPSServer struct {
	mu          sync.Mutex
	poolID      psrp.GUID
	defrag      *psrp.Defragmenter
	frag        *psrp.Fragmenter
	createCount int
	deleteCount int
	cmdCount    int
	lastPL      psrp.GUID
	lastScript  string
	lastMsgType psrp.MessageType
	pipedInputs []string
}

func newFakeCLIPSServer() *fakeCLIPSServer {
	return &fakeCLIPSServer{
		defrag: psrp.NewDefragmenter(psrp.DefaultMaxMessageBytes),
		frag:   psrp.NewFragmenter(psrp.DefaultMaxFragmentSize),
	}
}

func (s *fakeCLIPSServer) encode(msgType psrp.MessageType, plID psrp.GUID, payload any) []byte {
	data, err := psrp.MarshalCLIXML(payload)
	if err != nil {
		panic(err)
	}
	wire, err := (psrp.Message{
		Destination:    psrp.DestinationClient,
		Type:           msgType,
		RunspacePoolID: s.poolID,
		PipelineID:     plID,
		Data:           data,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	frags, err := s.frag.Fragment(wire)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	for _, f := range frags {
		out.Write(f)
	}
	return out.Bytes()
}

func (s *fakeCLIPSServer) ingest(b64 string) {
	if b64 == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return
	}
	msgs, err := s.defrag.Add(raw)
	if err != nil {
		return
	}
	for _, m := range msgs {
		dec, decErr := psrp.DecodeMessage(m)
		if decErr != nil {
			continue
		}
		if s.poolID == psrp.ZeroGUID {
			s.poolID = dec.RunspacePoolID
		}
		//nolint:exhaustive // Only test-relevant inbound message types are inspected.
		switch dec.Type {
		case psrp.MessageCreatePipeline:
			s.lastPL = dec.PipelineID
			s.lastMsgType = dec.Type
			s.lastScript = extractFirstScript(dec.Data)
		case psrp.MessageGetCommandMetadata:
			s.lastPL = dec.PipelineID
			s.lastMsgType = dec.Type
		case psrp.MessagePipelineInput:
			if v, err := psrp.DecodeCLIXML(dec.Data); err == nil {
				if str, ok := v.(string); ok {
					s.pipedInputs = append(s.pipedInputs, str)
				}
			}
		}
	}
}

func extractFirstScript(clixml []byte) string {
	val, err := psrp.DecodeCLIXML(clixml)
	if err != nil {
		return ""
	}
	root, ok := val.(*psrp.PSObject)
	if !ok || root == nil {
		return ""
	}
	psVal, ok := root.Property("PowerShell")
	if !ok {
		return ""
	}
	psObj, ok := psVal.(*psrp.PSObject)
	if !ok || psObj == nil {
		return ""
	}
	cmdsVal, ok := psObj.Property("Cmds")
	if !ok {
		return ""
	}
	cmdsObj, ok := cmdsVal.(*psrp.PSObject)
	if !ok || cmdsObj == nil || len(cmdsObj.List) == 0 {
		return ""
	}
	first, ok := cmdsObj.List[0].(*psrp.PSObject)
	if !ok || first == nil {
		return ""
	}
	return first.StringProperty("Cmd")
}

func extractTag(body, tag string) string {
	openTag := "<" + tag
	idx := strings.Index(body, openTag)
	if idx < 0 {
		return ""
	}
	gt := strings.IndexByte(body[idx:], '>')
	if gt < 0 {
		return ""
	}
	start := idx + gt + 1
	end := strings.Index(body[start:], "</"+tag+">")
	if end < 0 {
		return ""
	}
	return body[start : start+end]
}

func (s *fakeCLIPSServer) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := string(raw)

	s.mu.Lock()
	defer s.mu.Unlock()

	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	switch {
	case strings.Contains(body, wsman.ActionCreate):
		s.createCount++
		s.ingest(extractTag(body, "creationXml"))
		_, _ = io.WriteString(w, cliSoapWrap(`<rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>PSRP-SHELL-1</rsp:ShellId></rsp:Shell>`))
	case strings.Contains(body, "/windows/shell/Command"):
		s.cmdCount++
		s.ingest(extractTag(body, "rsp:Arguments"))
		_, _ = fmt.Fprintf(w, cliSoapWrap(`<rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:CommandId>CMD-%d</rsp:CommandId></rsp:CommandResponse>`), s.cmdCount)
	case strings.Contains(body, "/windows/shell/Send"):
		s.ingest(extractTag(body, "rsp:Stream"))
		_, _ = io.WriteString(w, cliSoapWrap(`<rsp:SendResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/>`))
	case strings.Contains(body, wsman.ActionDelete):
		s.deleteCount++
		_, _ = io.WriteString(w, cliSoapWrap(``))
	case strings.Contains(body, "/windows/shell/Receive"):
		if !strings.Contains(body, `CommandId="`) {
			chunk := s.encode(psrp.MessageRunspacePoolState, psrp.ZeroGUID, &psrp.PSObject{
				Extended: map[string]any{"RunspaceState": int32(psrp.RunspacePoolOpened)},
			})
			_, _ = io.WriteString(w, cliSoapWrap(cliReceiveBody([][]byte{chunk}, false)))
			return
		}
		var outChunk []byte
		if s.lastMsgType == psrp.MessageGetCommandMetadata {
			outChunk = s.encode(psrp.MessagePipelineOutput, s.lastPL, &psrp.PSObject{
				Extended: map[string]any{
					"Name":        "Get-Service",
					"CommandType": "Cmdlet",
					"Parameters":  &psrp.PSObject{Dictionary: map[string]any{"Name": nil}},
				},
			})
		} else {
			outChunk = s.encode(psrp.MessagePipelineOutput, s.lastPL, "echo:"+s.lastScript)
		}
		stateChunk := s.encode(psrp.MessagePipelineState, s.lastPL, &psrp.PSObject{
			Extended: map[string]any{"PipelineState": int32(psrp.PipelineCompleted)},
		})
		_, _ = io.WriteString(w, cliSoapWrap(cliReceiveBody([][]byte{outChunk, stateChunk}, true)))
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func cliSoapWrap(inner string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Response</a:Action></s:Header><s:Body>` + inner + `</s:Body></s:Envelope>`
}

func cliReceiveBody(chunks [][]byte, done bool) string {
	var b strings.Builder
	b.WriteString(`<rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`)
	for _, c := range chunks {
		b.WriteString(`<rsp:Stream Name="stdout">`)
		b.WriteString(base64.StdEncoding.EncodeToString(c))
		b.WriteString(`</rsp:Stream>`)
	}
	state := "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"
	if done {
		state = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
	}
	_, _ = fmt.Fprintf(&b, `<rsp:CommandState State="%s"/></rsp:ReceiveResponse>`, state)
	return b.String()
}

func newFakeCLIClient(t *testing.T, srv *httptest.Server) *winrm.Client {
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
	client, err := winrm.NewClientWithParameters(ep, "alice", "secret", winrm.DefaultParameters)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestDirectPSRPAndControlMasterPoolReuse(t *testing.T) {
	fake := newFakeCLIPSServer()
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()

	client := newFakeCLIClient(t, srv)

	// 1. Direct -shell psrp one-shot execution.
	var stdout, stderr bytes.Buffer
	code, err := runClientShell(context.Background(), client, options{
		host:          "win.example",
		shell:         shellPSRP,
		configuration: "JEA.Ops",
		command:       "Get-Date",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("direct PSRP failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "echo:Get-Date" {
		t.Fatalf("direct PSRP stdout = %q, want echo:Get-Date", stdout.String())
	}

	// 2. ControlMaster pools a single RunspacePool across multiple multiplexed -shell psrp invocations.
	fake.mu.Lock()
	fake.createCount = 0
	fake.deleteCount = 0
	fake.mu.Unlock()

	sock := filepath.Join(t.TempDir(), "psrp.sock")
	master, err := startControlMaster(context.Background(), client, options{
		host: "win.example",
		user: "alice",
	}, sock)
	if err != nil {
		t.Fatal(err)
	}

	for _, cmd := range []string{"first-cmd", "second-cmd"} {
		stdout.Reset()
		stderr.Reset()
		c, runErr := runViaControlSocket(context.Background(), sock, options{
			host:          "win.example",
			shell:         shellPSRP,
			configuration: "Microsoft.PowerShell",
			command:       cmd,
		}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
		if runErr != nil || c != 0 {
			t.Fatalf("multiplexed PSRP %q failed: code=%d err=%v", cmd, c, runErr)
		}
		if strings.TrimSpace(stdout.String()) != "echo:"+cmd {
			t.Fatalf("multiplexed PSRP stdout = %q, want echo:%s", stdout.String(), cmd)
		}
	}

	master.stop()
	master.wait()

	fake.mu.Lock()
	creates, deletes := fake.createCount, fake.deleteCount
	fake.mu.Unlock()
	if creates != 1 {
		t.Fatalf("expected ControlMaster to reuse 1 pooled RunspacePool across 2 commands, got %d Create calls", creates)
	}
	if deletes != 1 {
		t.Fatalf("expected ControlMaster.stop() to delete pooled RunspacePool once, got %d Delete calls", deletes)
	}
}

func TestPSRPSymlinkImpliesShellPSRPAndFlags(t *testing.T) {
	var stderr bytes.Buffer

	for _, prog := range []string{"pssh", "/usr/local/bin/pssh", "psrp", `C:\bin\psrp.exe`, "PSSH"} {
		o, err := parseOptionsForProgram(prog, []string{"-F", "none", "-l", "alice", "host.example", "Get-Date"}, &stderr)
		if err != nil {
			t.Fatalf("parseOptionsForProgram(%q): %v", prog, err)
		}
		if o.shell != shellPSRP {
			t.Fatalf("prog %q: shell = %q, want %q", prog, o.shell, shellPSRP)
		}
	}

	// Regular winrm defaults to powershell; explicit -cmd overrides pssh symlink.
	oWinrm, err := parseOptionsForProgram("winrm", []string{"-F", "none", "-l", "alice", "host.example"}, &stderr)
	if err != nil || oWinrm.shell != shellPowerShell {
		t.Fatalf("winrm default shell = %q, %v", oWinrm.shell, err)
	}
	oOverride, err := parseOptionsForProgram("pssh", []string{"-F", "none", "-cmd", "-l", "alice", "host.example"}, &stderr)
	if err != nil || oOverride.shell != shellCmd {
		t.Fatalf("pssh -cmd override = %q, %v", oOverride.shell, err)
	}

	// -path, -cmdlet, -param, -raw, and -list-commands validation.
	oJEA, err := parseOptionsForProgram("psrp", []string{
		"-F", "none",
		"-path", "/PowerShell",
		"-configuration", "Microsoft.Exchange",
		"-cmdlet",
		"-param", "Name=WinRM",
		"-l", "alice",
		"host.example",
		"Get-Service",
	}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if oJEA.path != "/PowerShell" || !oJEA.cmdletMode || oJEA.psrpParams["Name"] != "WinRM" {
		t.Fatalf("unexpected JEA options: %+v", oJEA)
	}
	var cfgOut bytes.Buffer
	if err := printEffectiveConfig(&cfgOut, oJEA); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfgOut.String(), "path /PowerShell\n") {
		t.Fatalf("-G missing path:\n%s", cfgOut.String())
	}

	// -list-commands rejected without -shell psrp.
	if _, err := parseOptionsForProgram("winrm", []string{"-F", "none", "-list-commands", "-l", "alice", "host.example"}, &stderr); err == nil {
		t.Fatal("expected error for -list-commands without -shell psrp")
	}
	// -param rejected without -cmdlet.
	if _, err := parseOptionsForProgram("pssh", []string{"-F", "none", "-param", "Name=WinRM", "-l", "alice", "host.example", "Get-Service"}, &stderr); err == nil {
		t.Fatal("expected error for -param without -cmdlet")
	}
}

func TestPSRPFormattingPipedStdinMetadataAndHostUI(t *testing.T) {
	// buildPSRPCommands checks Out-String -Stream vs -raw vs -cmdlet.
	scriptCmds := buildPSRPCommands(options{shell: shellPSRP}, "Get-Service")
	if len(scriptCmds) != 2 || !scriptCmds[0].IsScript || scriptCmds[1].Name != "Out-String" {
		t.Fatalf("expected script + Out-String -Stream, got %+v", scriptCmds)
	}
	rawCmds := buildPSRPCommands(options{shell: shellPSRP, rawOutput: true}, "Get-Service")
	if len(rawCmds) != 1 || !rawCmds[0].IsScript {
		t.Fatalf("expected raw single script, got %+v", rawCmds)
	}
	jeaCmds := buildPSRPCommands(options{shell: shellPSRP, cmdletMode: true, psrpParams: map[string]string{"Name": "WinRM"}}, "Get-Service")
	if len(jeaCmds) != 1 || jeaCmds[0].IsScript || len(jeaCmds[0].Parameters) != 1 || jeaCmds[0].Parameters[0].Name != "Name" {
		t.Fatalf("expected structured cmdlet, got %+v", jeaCmds)
	}

	// Prompt formatting.
	if p := formatPSRPPrompt(options{host: "dc01"}); p != "[dc01]: PS> " {
		t.Fatalf("prompt = %q", p)
	}
	if p := formatPSRPPrompt(options{host: "ex01", configuration: "Microsoft.Exchange"}); p != "[ex01 (Microsoft.Exchange)]: PS> " {
		t.Fatalf("prompt(cfg) = %q", p)
	}

	// HostUI PromptForChoice & ReadLineAsSecureString (non-TTY fallback).
	var hostOut, hostErr bytes.Buffer
	ui := newCLIHostUI(strings.NewReader("n\nsecret-val\n"), &hostOut, &hostErr)
	choice, err := ui.PromptForChoice(context.Background(), "Confirm", "Continue?", []string{"&Yes", "&No"}, 0)
	if err != nil || choice != 1 {
		t.Fatalf("PromptForChoice = %d, %v (want 1)", choice, err)
	}
	sec, err := ui.ReadLineAsSecureString(context.Background())
	if err != nil || sec != "secret-val" {
		t.Fatalf("ReadLineAsSecureString = %q, %v", sec, err)
	}

	// End-to-end piped stdin -> SendInput and -list-commands -> GetCommandMetadata.
	fake := newFakeCLIPSServer()
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	client := newFakeCLIClient(t, srv)

	var stdout, stderr bytes.Buffer
	code, err := runClientShell(context.Background(), client, options{
		host:    "win.example",
		shell:   shellPSRP,
		command: "$input",
	}, io.NopCloser(strings.NewReader("line1\nline2\n")), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("piped stdin PSRP failed: code=%d err=%v", code, err)
	}
	fake.mu.Lock()
	gotInputs := append([]string(nil), fake.pipedInputs...)
	fake.mu.Unlock()
	if strings.Join(gotInputs, ",") != "line1,line2" {
		t.Fatalf("pipedInputs = %v, want [line1 line2]", gotInputs)
	}

	stdout.Reset()
	code, err = runClientShell(context.Background(), client, options{
		host:         "win.example",
		shell:        shellPSRP,
		listCommands: true,
		command:      "Get-*",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("-list-commands failed: code=%d err=%v", code, err)
	}
	if !strings.Contains(stdout.String(), "Get-Service (Cmdlet) [Name]") {
		t.Fatalf("-list-commands stdout = %q", stdout.String())
	}
}

func TestPSRPPipedStdinHonorsContextCancel(t *testing.T) {
	fake := newFakeCLIPSServer()
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	client := newFakeCLIClient(t, srv)

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, cancel)

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code, err := runClientShell(ctx, client, options{
		host:    "win.example",
		shell:   shellPSRP,
		command: "hostname",
	}, pr, &stdout, &stderr, nil)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("canceled PSRP pipeline took too long to unblock from stdin: %v", elapsed)
	}
	if code != exitCodeInterrupt || !strings.Contains(fmt.Sprint(err), "context canceled") {
		t.Fatalf("expected interrupt/context canceled, got code=%d err=%v", code, err)
	}
}

func TestFormatPSRPValueWrappedPrimitive(t *testing.T) {
	lineObj := &psrp.PSObject{
		Value:    "[Administrator]",
		Extended: map[string]any{"PSChildName": "users.ini", "ReadCount": int64(1)},
	}
	if got := formatPSRPValue(lineObj); got != "[Administrator]" {
		t.Fatalf("formatPSRPValue(wrapped string) = %q, want %q", got, "[Administrator]")
	}
	emptyLineObj := &psrp.PSObject{
		Value:    "",
		Extended: map[string]any{"PSChildName": "users.ini", "ReadCount": int64(2)},
	}
	if got := formatPSRPValue(emptyLineObj); got != "" {
		t.Fatalf("formatPSRPValue(wrapped empty string) = %q, want empty string", got)
	}
	enumObj := &psrp.PSObject{
		ToString: "Running",
		Value:    int32(4),
	}
	if got := formatPSRPValue(enumObj); got != "Running" {
		t.Fatalf("formatPSRPValue(enum with ToString) = %q, want Running", got)
	}
}

func TestNewPipedScannerHandlesLargeLines(t *testing.T) {
	largeLine := strings.Repeat("x", 128<<10) // 128 KiB > default 64 KiB bufio.Scanner cap
	s := newPipedScanner(strings.NewReader(largeLine + "\n"))
	if !s.Scan() {
		t.Fatalf("expected scan to succeed on 128 KiB line, err=%v", s.Err())
	}
	if got := s.Text(); len(got) != len(largeLine) {
		t.Fatalf("scanned length = %d, want %d", len(got), len(largeLine))
	}
	if err := s.Err(); err != nil {
		t.Fatalf("unexpected scanner error: %v", err)
	}
}
