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
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

func TestParseCLIOptionsValidation(t *testing.T) {
	var stderr bytes.Buffer
	for _, args := range [][]string{
		{},
		{"-host", "win.example", "-auth", "basic"},
		{"-host", "win.example", "-op", "query"},
		{"-host", "win.example", "-op", "get"},
		{"-host", "win.example", "-op", "invoke", "-class", "Win32_Service"},
		{"-host", "win.example", "-op", "badop"},
		{"-host", "win.example", "-op", "dsc-test", "-format", "yaml"},
		{"-host", "win.example", "-op", "dsc-test", "-key-selector", "noequals"},
	} {
		if _, err := parseCLIOptions(args, &stderr); err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}

	o, err := parseCLIOptions([]string{
		"-host", "win.example",
		"-https",
		"-auth", "basic",
		"-op", "invoke",
		"-class", "Win32_Service",
		"-method", "StartService",
		"-key-selector", "Name=WinRM",
		"-param", "Wait=true",
		"-format", "text",
	}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if o.port != defaultHTTPSPort || o.keys["Name"] != "WinRM" || o.params["Wait"] != "true" || o.keys.String() != "Name=WinRM" {
		t.Fatalf("unexpected parsed options: %+v", o)
	}
}

func soapWrap(body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Response</a:Action></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func newFakeCIMClient(t *testing.T, srv *httptest.Server) *cim.Client {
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
	t.Cleanup(func() { _ = base.Close() })
	return cim.NewClient(wsman.NewClient(base))
}

func TestExecuteCIMOperations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionGet):
			_, _ = io.WriteString(w, soapWrap(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State></p:Win32_Service>`))
		case strings.Contains(body, wsman.ActionEnumerate):
			_, _ = io.WriteString(w, soapWrap(`<n:EnumerateResponse><w:Items><p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State></p:Win32_Service></w:Items><w:EndOfSequence/></n:EnumerateResponse>`))
		case strings.Contains(body, "/StartService"):
			_, _ = io.WriteString(w, soapWrap(`<p:StartService_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:ReturnValue>0</p:ReturnValue></p:StartService_OUTPUT>`))
		case strings.Contains(body, "/TestConfiguration"):
			_, _ = io.WriteString(w, soapWrap(`<p:TestConfiguration_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager"><p:InDesiredState>true</p:InDesiredState><p:ReturnValue>0</p:ReturnValue></p:TestConfiguration_OUTPUT>`))
		case strings.Contains(body, "/GetConfigurationStatus"):
			_, _ = io.WriteString(w, soapWrap(`<p:GetConfigurationStatus_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager"><p:Status>Success</p:Status><p:ReturnValue>0</p:ReturnValue></p:GetConfigurationStatus_OUTPUT>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client := newFakeCIMClient(t, srv)
	ctx := context.Background()

	// 1. query (JSON).
	var out bytes.Buffer
	if err := executeCIM(ctx, client, cliOptions{operation: "query", namespace: cim.DefaultNamespace, wql: "SELECT * FROM Win32_Service", outputFormat: "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if m["Name"] != "WinRM" || m["__class"] != "Win32_Service" {
		t.Fatalf("unexpected query JSON: %+v", m)
	}

	// 2. enumerate (text).
	out.Reset()
	if err := executeCIM(ctx, client, cliOptions{operation: "enumerate", namespace: cim.DefaultNamespace, className: "Win32_Service", outputFormat: "text"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "[Win32_Service] Name=WinRM State=Running") {
		t.Fatalf("unexpected enumerate text: %q", out.String())
	}

	// 3. get (JSON).
	out.Reset()
	if err := executeCIM(ctx, client, cliOptions{operation: "get", namespace: cim.DefaultNamespace, className: "Win32_Service", keys: keyValueFlags{"Name": "WinRM"}, outputFormat: "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"State":"Running"`) {
		t.Fatalf("unexpected get output: %q", out.String())
	}

	// 4. invoke (text & JSON).
	out.Reset()
	if err := executeCIM(ctx, client, cliOptions{operation: "invoke", namespace: cim.DefaultNamespace, className: "Win32_Service", keys: keyValueFlags{"Name": "WinRM"}, method: "StartService", outputFormat: "text"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "ReturnValue=0" {
		t.Fatalf("unexpected invoke text: %q", out.String())
	}

	// 5. dsc-test.
	out.Reset()
	if err := executeCIM(ctx, client, cliOptions{operation: "dsc-test", outputFormat: "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"in_desired_state":true`) {
		t.Fatalf("unexpected dsc-test output: %q", out.String())
	}

	// 6. dsc-status.
	out.Reset()
	if err := executeCIM(ctx, client, cliOptions{operation: "dsc-status", outputFormat: "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"Status":"Success"`) {
		t.Fatalf("unexpected dsc-status output: %q", out.String())
	}

	// Flatten helpers coverage (null, array, nested instance, reference).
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

func TestRunAndBuildClient(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code, err := run(context.Background(), []string{"-h"}, &stdout, &stderr); err != nil || code != 0 {
		t.Fatalf("run(-h) = %d, %v", code, err)
	}
	if code, err := run(context.Background(), []string{}, &stdout, &stderr); err == nil || code != exitCodeUsage {
		t.Fatalf("run() = %d, %v", code, err)
	}
	if code, err := run(context.Background(), []string{"-host", "win.example", "-op", "dsc-test", "-password-file", filepath.Join(t.TempDir(), "missing.pw")}, &stdout, &stderr); err == nil || code != exitCodeGeneral {
		t.Fatalf("run(missing pw) = %d, %v", code, err)
	}

	krbPath := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(krbPath, []byte("[libdefaults]\n  default_realm = EXAMPLE.COM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := buildWinRMClient(cliOptions{
		host:      "win.example",
		port:      5985,
		auth:      "kerberos",
		user:      "alice@EXAMPLE.COM",
		krbConfig: krbPath,
		timeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}
