package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVersionAndEffectiveConfigFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code, err := run(context.Background(), []string{"-V"}, io.NopCloser(strings.NewReader("")), &stdout, &stderr)
	if err != nil || code != 0 {
		t.Fatalf("-V failed: code=%d err=%v", code, err)
	}
	if !strings.Contains(stdout.String(), "winrm version "+version) {
		t.Fatalf("version output = %q", stdout.String())
	}

	stdout.Reset()
	code, err = run(context.Background(),
		[]string{"-F", "none", "-G", "-4", "-b", "127.0.0.1", "-workdir", `C:\Temp`, "-env", "APP=demo", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12", "-o", "ServerAliveInterval=30", "alice@win.example.com"},
		io.NopCloser(strings.NewReader("")), &stdout, &stderr)
	if err != nil || code != 0 {
		t.Fatalf("-G failed: code=%d err=%v", code, err)
	}
	out := stdout.String()
	for _, want := range []string{
		"hostname win.example.com",
		"user alice",
		"addressfamily inet",
		"bindaddress 127.0.0.1",
		"workingdirectory C:\\Temp",
		"setenv APP=demo",
		"batchmode true",
		"connecttimeout 12s",
		"serveraliveinterval 30s",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("-G output missing %q:\n%s", want, out)
		}
	}
}

func TestConfigFileParsingAndPrecedence(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config")
	cfgContent := `
# Global comment
Host prod-*.example.com !prod-bad.example.com
    User prodadmin
    Port 5986
    HTTPS yes
    Shell cmd
    WorkingDirectory C:\Prod
    SetEnv ENV=prod
    ConnectTimeout 15
    ControlPath /tmp/winrm-%r@%h:%p.sock
    ControlPersist 60s

Host *
    User fallback
    Port 5985
    Shell powershell
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	o, err := parseOptions([]string{"-F", cfgPath, "prod-01.example.com"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.user != "prodadmin" || o.port != 5986 || !o.https || o.shell != "cmd" || o.workDir != `C:\Prod` || o.env["ENV"] != "prod" || o.connectTimeout != 15*time.Second {
		t.Fatalf("unexpected prod options: %+v", o)
	}
	if got := expandControlPath(o.controlPath, o); got != "/tmp/winrm-prodadmin@prod-01.example.com:5986.sock" {
		t.Fatalf("expanded ControlPath = %q", got)
	}

	// Negated host falls through to Host *.
	o2, err := parseOptions([]string{"-F", cfgPath, "prod-bad.example.com"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o2.user != "fallback" || o2.port != 5985 || o2.https {
		t.Fatalf("negated host should use fallback block: %+v", o2)
	}

	// CLI flags and -o override config file values.
	o3, err := parseOptions([]string{"-F", cfgPath, "-l", "override", "-o", "Port=5999", "prod-01.example.com"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o3.user != "override" || o3.port != 5999 {
		t.Fatalf("CLI override failed: user=%q port=%d", o3.user, o3.port)
	}
}

func TestExtendedOptionsAndValidation(t *testing.T) {
	t.Setenv("WINRM_TEST_SENDENV_VAR", "hello")
	o, err := parseOptions([]string{"-F", "none", "-vv", "-n", "-6", "-o", "SendEnv=WINRM_TEST_SENDENV_*", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3", "alice@win.example.com"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.verbosity != 2 || !o.redirectNull || o.addressFamily != "inet6" || !o.batchMode {
		t.Fatalf("unexpected extended options: %+v", o)
	}
	if o.env["WINRM_TEST_SENDENV_VAR"] != "hello" {
		t.Fatalf("SendEnv did not capture env var: %+v", o.env)
	}
	if got := shellIdleTimeout(o); got != "PT60S" {
		t.Fatalf("shellIdleTimeout = %q, want PT60S", got)
	}

	// BatchMode rejects password prompt.
	t.Setenv("WINRM_PASSWORD", "")
	_, err = resolvePassword(o, func() (string, error) {
		t.Fatal("prompt should not be called in BatchMode")
		return "", nil
	})
	if !errors.Is(err, errBatchModeNoPassword) {
		t.Fatalf("BatchMode error = %v, want errBatchModeNoPassword", err)
	}

	// Validation rejections.
	for _, bad := range [][]string{
		{"-F", "none", "-4", "-6", "win.example.com"},
		{"-F", "none", "-b", "not-an-ip", "win.example.com"},
		{"-F", "none", "-N", "win.example.com"},
		{"-F", "none", "-auth", "cert", "win.example.com"},
		{"-F", "none", "-auth", "cert", "-https", "win.example.com"},
		{"-F", "none", "-e", "abc", "win.example.com"},
		{"-F", "none", "-o", "UnknownOption=1", "win.example.com"},
	} {
		if _, err := parseOptions(bad, io.Discard); err == nil {
			t.Fatalf("expected error for args %v", bad)
		}
	}
}

func TestEscapeFilterReader(t *testing.T) {
	if _, enabled, err := parseEscapeChar("none"); err != nil || enabled {
		t.Fatalf("parseEscapeChar(none) = %v, %v", enabled, err)
	}
	if ch, enabled, err := parseEscapeChar("^A"); err != nil || !enabled || ch != 1 {
		t.Fatalf("parseEscapeChar(^A) = %d, %v, %v", ch, enabled, err)
	}

	var stderr bytes.Buffer
	disconnected := false
	input := "hello~.\n~?\n~~tilde\n~xkeep\n~.ignored-after-disconnect"
	reader := newEscapeFilter(strings.NewReader(input), '~', &stderr, func() {
		disconnected = true
	})
	out, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !disconnected {
		t.Fatal("expected ~. at start of line to trigger disconnect")
	}
	if want := "hello~.\n\n~tilde\n~xkeep\n"; string(out) != want {
		t.Fatalf("filtered output = %q, want %q", string(out), want)
	}
	if !strings.Contains(stderr.String(), "Supported escape sequences") {
		t.Fatalf("expected escape help in stderr, got %q", stderr.String())
	}
}

func TestControlSocketMultiplexingEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var lastShellCreateBody string
	var commandCalls int

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "Identify"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Create"):
			mu.Lock()
			lastShellCreateBody = body
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			mu.Lock()
			commandCalls++
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			encoded := base64.StdEncoding.EncodeToString([]byte("hello-from-master\n"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">%s</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, encoded)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		}
	}))
	defer server.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	hostPort := strings.TrimPrefix(server.URL, "https://")
	host, port, _ := strings.Cut(hostPort, ":")
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")
	t.Setenv("WINRM_PASSWORD", "test-pass")

	masterCtx, masterCancel := context.WithCancel(context.Background())
	defer masterCancel()
	masterDone := make(chan error, 1)
	go func() {
		_, err := runWithResolver(masterCtx,
			[]string{"-F", "none", "-M", "-N", "-S", sockPath, "-auth", "basic", "-https", "-ca", caPath, "-p", port, "alice@" + host},
			io.NopCloser(strings.NewReader("")), io.Discard, io.Discard,
			func(context.Context, string) ([]string, error) { return []string{"example.com"}, nil },
		)
		masterDone <- err
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !controlSocketAvailable(t.Context(), sockPath) {
		if time.Now().After(deadline) {
			t.Fatal("control master socket did not become ready")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 1. -O check
	var checkOut bytes.Buffer
	code, err := run(context.Background(), []string{"-F", "none", "-O", "check", "-S", sockPath}, io.NopCloser(strings.NewReader("")), &checkOut, io.Discard)
	if err != nil || code != 0 || !strings.Contains(checkOut.String(), "Master running") {
		t.Fatalf("-O check failed: code=%d err=%v out=%q", code, err, checkOut.String())
	}

	// 2. Multiplexed command execution via -S with -workdir and -env
	var execOut, execErr bytes.Buffer
	code, err = run(context.Background(),
		[]string{"-F", "none", "-S", sockPath, "-cmd", "-workdir", `C:\Work`, "-env", "MODE=fast", "alice@" + host, "echo hi"},
		io.NopCloser(strings.NewReader("")), &execOut, &execErr)
	if err != nil || code != 0 {
		t.Fatalf("multiplexed exec failed: code=%d err=%v stderr=%q", code, err, execErr.String())
	}
	if execOut.String() != "hello-from-master\n" {
		t.Fatalf("multiplexed stdout = %q", execOut.String())
	}
	mu.Lock()
	createBody := lastShellCreateBody
	calls := commandCalls
	mu.Unlock()
	if calls != 1 || !strings.Contains(createBody, `C:\Work`) || !strings.Contains(createBody, `Name="MODE"`) {
		t.Fatalf("expected workdir/env in Shell Create body, calls=%d body=%s", calls, createBody)
	}

	// 3. -O exit shuts down master cleanly
	var exitOut bytes.Buffer
	code, err = run(context.Background(), []string{"-F", "none", "-O", "exit", "-S", sockPath}, io.NopCloser(strings.NewReader("")), &exitOut, io.Discard)
	if err != nil || code != 0 || !strings.Contains(exitOut.String(), "Exit request sent") {
		t.Fatalf("-O exit failed: code=%d err=%v out=%q", code, err, exitOut.String())
	}
	select {
	case err := <-masterDone:
		if err != nil {
			t.Fatalf("master exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("master did not exit after -O exit")
	}
}

func TestControlMasterPreflightTimeoutAndErrorSummary(t *testing.T) {
	// Server that stalls forever so ConnectTimeout triggers during -M -N preflight.
	unblock := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	defer func() {
		close(unblock)
		server.Close()
	}()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	hostPort := strings.TrimPrefix(server.URL, "https://")
	host, port, _ := strings.Cut(hostPort, ":")
	sockPath := filepath.Join(t.TempDir(), "ctrl-timeout.sock")
	t.Setenv("WINRM_PASSWORD", "test-pass")

	code, err := runWithResolver(
		context.Background(),
		[]string{
			"-F", "none", "-M", "-N", "-S", sockPath,
			"-o", "ConnectTimeout=200ms", "-timeout", "200ms",
			"-auth", "basic", "-https", "-ca", caPath, "-p", port, "alice@" + host,
		},
		io.NopCloser(strings.NewReader("")), io.Discard, io.Discard,
		func(context.Context, string) ([]string, error) { return []string{"example.com"}, nil },
	)
	if code == 0 || err == nil {
		t.Fatalf("expected preflight timeout failure, got code=%d err=%v", code, err)
	}
	formatted := formatCLIError(err)
	if !strings.Contains(formatted, "timed out") || !strings.Contains(formatted, "5985") {
		t.Fatalf("expected actionable timeout summary, got: %q", formatted)
	}
	if _, statErr := os.Stat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected no zombie control socket after preflight timeout, statErr=%v", statErr)
	}

	// Verify typed timeout summary survives ControlMaster JSON reply encoding.
	reply := exitReply(exitCodeGeneral, context.DeadlineExceeded)
	var buf bytes.Buffer
	if encErr := json.NewEncoder(&buf).Encode(reply); encErr != nil {
		t.Fatal(encErr)
	}
	gotCode, gotErr := readControlReplies(json.NewDecoder(&buf), io.Discard, io.Discard)
	if gotCode != exitCodeGeneral || gotErr == nil {
		t.Fatalf("readControlReplies: code=%d err=%v", gotCode, gotErr)
	}
	if summary := formatCLIError(gotErr); !strings.Contains(summary, "timed out") {
		t.Fatalf("control reply lost timeout summary: %q", summary)
	}
}
