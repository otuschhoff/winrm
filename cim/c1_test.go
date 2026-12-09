package cim

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

func newTestCIMClient(t *testing.T, srv *httptest.Server) *Client {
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
	return NewClient(wsman.NewClient(base))
}

func wrapSOAP(body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Response</a:Action></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func TestClientCRUDAndInvoke(t *testing.T) {
	var mu sync.Mutex
	var lastReq string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		lastReq = body
		mu.Unlock()

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionGet):
			_, _ = io.WriteString(w, wrapSOAP(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State><p:ProcessId>1234</p:ProcessId></p:Win32_Service>`))
		case strings.Contains(body, wsman.ActionPut):
			_, _ = io.WriteString(w, wrapSOAP(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:StartMode>Auto</p:StartMode></p:Win32_Service>`))
		case strings.Contains(body, wsman.ActionCreate):
			_, _ = io.WriteString(w, wrapSOAP(`<x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Environment</w:ResourceURI><w:SelectorSet><w:Selector Name="Name">FOO</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated>`))
		case strings.Contains(body, wsman.ActionDelete):
			_, _ = io.WriteString(w, wrapSOAP(``))
		case strings.Contains(body, "/StartService"):
			_, _ = io.WriteString(w, wrapSOAP(`<p:StartService_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:ReturnValue>0</p:ReturnValue></p:StartService_OUTPUT>`))
		case strings.Contains(body, "/Win32_Process/Create"):
			_, _ = io.WriteString(w, wrapSOAP(`<p:Create_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process"><p:ProcessId>4321</p:ProcessId><p:ReturnValue>0</p:ReturnValue></p:Create_OUTPUT>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	ctx := context.Background()

	// 1. Get with default namespace and sorted selectors.
	inst, err := c.Get(ctx, "", "Win32_Service", map[string]string{"ZKey": "2", "Name": "WinRM"})
	if err != nil {
		t.Fatal(err)
	}
	if inst.ClassName != "Win32_Service" || inst.Properties["State"].String() != "Running" {
		t.Fatalf("unexpected Get instance: %+v", inst)
	}
	mu.Lock()
	getReq := lastReq
	mu.Unlock()
	if strings.Index(getReq, `Name="Name"`) > strings.Index(getReq, `Name="ZKey"`) {
		t.Fatalf("expected deterministic alphabetical selector ordering:\n%s", getReq)
	}

	// 2. PutFragment.
	updated, err := c.PutFragment(ctx, DefaultNamespace, "Win32_Service", map[string]string{"Name": "WinRM"}, "StartMode", map[string]any{"StartMode": "Auto"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Properties["StartMode"].String() != "Auto" {
		t.Fatalf("unexpected Put instance: %+v", updated)
	}
	mu.Lock()
	putReq := lastReq
	mu.Unlock()
	if !strings.Contains(putReq, "FragmentTransfer") || !strings.Contains(putReq, "StartMode") {
		t.Fatalf("PutFragment missing FragmentTransfer header:\n%s", putReq)
	}

	// 3. Create.
	epr, err := c.Create(ctx, DefaultNamespace, "Win32_Environment", map[string]any{"Name": "FOO", "VariableValue": "BAR"})
	if err != nil {
		t.Fatal(err)
	}
	if epr.ResourceURI != cimxml.ResourceURI(DefaultNamespace, "Win32_Environment") || len(epr.Selectors) != 1 || epr.Selectors[0].Value != "FOO" {
		t.Fatalf("unexpected Create EPR: %+v", epr)
	}

	// 4. Delete.
	if delErr := c.Delete(ctx, DefaultNamespace, "Win32_Environment", map[string]string{"Name": "FOO"}); delErr != nil {
		t.Fatal(delErr)
	}

	// 5. Instance Invoke (Win32_Service.StartService).
	res, err := c.Invoke(ctx, DefaultNamespace, "Win32_Service", map[string]string{"Name": "WinRM"}, "StartService", nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, codeErr := res.ReturnCode(); codeErr != nil || code != 0 {
		t.Fatalf("StartService ReturnCode = %d, %v", code, codeErr)
	}

	// 6. Static Invoke (Win32_Process.Create) with UnmarshalOut.
	res2, err := c.Invoke(ctx, DefaultNamespace, "Win32_Process", nil, "Create", map[string]any{"CommandLine": "cmd.exe"})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		ProcessID uint32 `cim:"ProcessId"`
	}
	if err := res2.UnmarshalOut(&out); err != nil {
		t.Fatal(err)
	}
	if out.ProcessID != 4321 {
		t.Fatalf("UnmarshalOut ProcessID = %d, want 4321", out.ProcessID)
	}
}

func TestClientSOAPFaultPropagation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:DestinationUnreachable</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">WBEM_E_NOT_FOUND</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858752" Machine="win.example"/></s:Detail></s:Fault></s:Body></s:Envelope>`)
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	_, err := c.Get(context.Background(), DefaultNamespace, "Win32_Service", map[string]string{"Name": "NoSuchSvc"})
	if err == nil {
		t.Fatal("expected SOAP fault error")
	}
	var fault *winrm.SOAPFaultError
	if !errors.As(err, &fault) {
		t.Fatalf("expected wrapped *winrm.SOAPFaultError, got %T: %v", err, err)
	}
	if fault.WSManCode != "2150858752" || !strings.Contains(fault.Reason, "WBEM_E_NOT_FOUND") {
		t.Fatalf("unexpected fault details: %+v", fault)
	}
}
