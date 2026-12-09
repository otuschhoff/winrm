package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

func TestCIMSymlinkAndFlagsValidation(t *testing.T) {
	var stderr bytes.Buffer

	for _, prog := range []string{"cimsh", "/usr/local/bin/cimsh", "winrm-cim", `C:\bin\cimsh.exe`, "CIMSH"} {
		o, err := parseOptionsForProgram(prog, []string{"-F", "none", "-l", "alice", "host.example", "SELECT * FROM Win32_Service"}, &stderr)
		if err != nil {
			t.Fatalf("parseOptionsForProgram(%q): %v", prog, err)
		}
		if o.shell != shellCIM || o.command != "SELECT * FROM Win32_Service" {
			t.Fatalf("prog %q: shell=%q cmd=%q", prog, o.shell, o.command)
		}
	}

	// Explicit -shell psrp overrides cimsh symlink.
	oOverride, err := parseOptionsForProgram("cimsh", []string{"-F", "none", "-shell", "psrp", "-l", "alice", "host.example"}, &stderr)
	if err != nil || oOverride.shell != shellPSRP {
		t.Fatalf("cimsh -shell psrp override = %q, %v", oOverride.shell, err)
	}

	// Full CIM invoke flags + -G config output.
	oInv, err := parseOptionsForProgram("cimsh", []string{
		"-F", "none",
		"-namespace", cim.StandardNamespace,
		"-op", "invoke",
		"-class", "Win32_Service",
		"-method", "StartService",
		"-key-selector", "Name=WinRM",
		"-param", "Wait=true",
		"-format", "text",
		"-l", "alice",
		"host.example",
	}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if oInv.cimNamespace != cim.StandardNamespace || oInv.cimKeys["Name"] != "WinRM" || oInv.psrpParams["Wait"] != "true" || oInv.cimFormat != "text" {
		t.Fatalf("unexpected CIM options: %+v", oInv)
	}
	var cfgOut bytes.Buffer
	if err := printEffectiveConfig(&cfgOut, oInv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfgOut.String(), "shell cim\n") || !strings.Contains(cfgOut.String(), "namespace root/standardcimv2\n") {
		t.Fatalf("-G missing CIM config:\n%s", cfgOut.String())
	}

	// Invalid combinations rejected.
	for _, tc := range []struct {
		prog string
		args []string
	}{
		{"winrm", []string{"-F", "none", "-op", "dsc-test", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-op", "query", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-op", "get", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-op", "invoke", "-class", "Win32_Service", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-op", "badop", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-format", "yaml", "-l", "alice", "host.example"}},
		{"cimsh", []string{"-F", "none", "-key-selector", "bad", "-l", "alice", "host.example"}},
	} {
		if _, err := parseOptionsForProgram(tc.prog, tc.args, &stderr); err == nil {
			t.Fatalf("expected error for %s %v", tc.prog, tc.args)
		}
	}
}

func cimSoapWrap(body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Response</a:Action></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func newFakeCIMHTTPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionGet):
			_, _ = io.WriteString(w, cimSoapWrap(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State></p:Win32_Service>`))
		case strings.Contains(body, wsman.ActionEnumerate):
			_, _ = io.WriteString(w, cimSoapWrap(`<n:EnumerateResponse><w:Items><p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State></p:Win32_Service></w:Items><w:EndOfSequence/></n:EnumerateResponse>`))
		case strings.Contains(body, "/StartService"):
			_, _ = io.WriteString(w, cimSoapWrap(`<p:StartService_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:ReturnValue>0</p:ReturnValue></p:StartService_OUTPUT>`))
		case strings.Contains(body, "/TestConfiguration"):
			_, _ = io.WriteString(w, cimSoapWrap(`<p:TestConfiguration_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager"><p:InDesiredState>true</p:InDesiredState><p:ReturnValue>0</p:ReturnValue></p:TestConfiguration_OUTPUT>`))
		case strings.Contains(body, "/GetConfigurationStatus"):
			_, _ = io.WriteString(w, cimSoapWrap(`<p:GetConfigurationStatus_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager"><p:Status>Success</p:Status><p:ReturnValue>0</p:ReturnValue></p:GetConfigurationStatus_OUTPUT>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func TestCIMOperationsREPLAndControlMaster(t *testing.T) {
	srv := newFakeCIMHTTPServer(t)
	defer srv.Close()
	client := newFakeCLIClient(t, srv)
	ctx := context.Background()

	// 1. Direct one-shot WQL query (JSON).
	var stdout, stderr bytes.Buffer
	code, err := runClientShell(ctx, client, options{
		host:    "win.example",
		shell:   shellCIM,
		command: "SELECT Name, State FROM Win32_Service",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("CIM query failed: code=%d err=%v", code, err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &decoded); err != nil {
		t.Fatalf("invalid CIM JSON %q: %v", stdout.String(), err)
	}
	if decoded["Name"] != "WinRM" || decoded["__class"] != "Win32_Service" {
		t.Fatalf("unexpected CIM JSON: %+v", decoded)
	}

	// 2. Invoke, dsc-test, dsc-status.
	stdout.Reset()
	code, err = runClientShell(ctx, client, options{
		host:      "win.example",
		shell:     shellCIM,
		cimOp:     "invoke",
		cimClass:  "Win32_Service",
		cimMethod: "StartService",
		cimKeys:   map[string]string{"Name": "WinRM"},
		cimFormat: "text",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 || strings.TrimSpace(stdout.String()) != "ReturnValue=0" {
		t.Fatalf("CIM invoke failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	stdout.Reset()
	code, err = runClientShell(ctx, client, options{host: "win.example", shell: shellCIM, cimOp: "dsc-test"}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 || !strings.Contains(stdout.String(), `"in_desired_state":true`) {
		t.Fatalf("CIM dsc-test failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	stdout.Reset()
	code, err = runClientShell(ctx, client, options{host: "win.example", shell: shellCIM, cimOp: "dsc-status"}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	if err != nil || code != 0 || !strings.Contains(stdout.String(), `"Status":"Success"`) {
		t.Fatalf("CIM dsc-status failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	// 3. Interactive cimsh REPL (\help, \ns, \format text, \enum, \get, WQL, exit).
	replInput := strings.Join([]string{
		`\help`,
		`\ns root/standardcimv2`,
		`\format text`,
		`\enum Win32_Service`,
		`\get Win32_Service Name=WinRM`,
		`SELECT * FROM Win32_Service`,
		`exit`,
	}, "\n") + "\n"
	stdout.Reset()
	stderr.Reset()
	code, err = runClientShell(ctx, client, options{
		host:  "win.example",
		shell: shellCIM,
	}, io.NopCloser(strings.NewReader(replInput)), &stdout, &stderr, nil)
	if err != nil || code != 0 {
		t.Fatalf("cimsh REPL failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}
	if strings.Count(stdout.String(), "[Win32_Service] Name=WinRM State=Running") != 3 {
		t.Fatalf("expected 3 text CIM outputs from REPL, got:\n%s", stdout.String())
	}
	if p := formatCIMPrompt(options{host: "dc01"}); p != "[dc01 (root/cimv2)]: CIM> " {
		t.Fatalf("formatCIMPrompt = %q", p)
	}

	// 4. ControlMaster multiplexing for cimsh.
	sock := filepath.Join(t.TempDir(), "cim.sock")
	master, err := startControlMaster(ctx, client, options{host: "win.example", user: "alice"}, sock)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code, err = runViaControlSocket(ctx, sock, options{
		host:      "win.example",
		shell:     shellCIM,
		cimOp:     "get",
		cimClass:  "Win32_Service",
		cimKeys:   map[string]string{"Name": "WinRM"},
		cimFormat: "text",
	}, io.NopCloser(strings.NewReader("")), &stdout, &stderr, nil)
	master.stop()
	master.wait()
	if err != nil || code != 0 || strings.TrimSpace(stdout.String()) != "[Win32_Service] Name=WinRM State=Running" {
		t.Fatalf("multiplexed cimsh failed: code=%d err=%v out=%q", code, err, stdout.String())
	}

	// 5. flattenCIMValue edge cases.
	if flattenCIMValue(cimxml.Value{IsNull: true}) != nil {
		t.Fatal("expected nil for IsNull")
	}
	if arr, ok := flattenCIMValue(cimxml.Value{Array: []cimxml.Value{{Scalar: "a"}}}).([]any); !ok || len(arr) != 1 {
		t.Fatalf("unexpected flattened array: %v", arr)
	}
	if nested, ok := flattenCIMValue(cimxml.Value{Instance: &cimxml.Instance{Properties: map[string]cimxml.Value{"K": {Scalar: "V"}}}}).(map[string]any); !ok || nested["K"] != "V" {
		t.Fatalf("unexpected flattened nested instance: %v", nested)
	}
	if ref := flattenCIMValue(cimxml.Value{Reference: &cimxml.EndpointReference{ResourceURI: "urn:ref"}}); ref != "urn:ref" {
		t.Fatalf("unexpected flattened reference: %v", ref)
	}
}
