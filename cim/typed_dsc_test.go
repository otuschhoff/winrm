package cim

import (
	"context"
	"encoding/base64"
	"fmt"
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
	"github.com/otuschhoff/winrm/wsman"
)

type win32Service struct {
	Name      string `cim:"Name"`
	State     string `cim:"State"`
	StartMode string `cim:"StartMode"`
	ProcessID uint32 `cim:"ProcessId"`
}

func TestGetIntoQueryIntoAndEnumerateInto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionGet):
			_, _ = io.WriteString(w, wrapSOAP(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State><p:StartMode>Auto</p:StartMode><p:ProcessId>1040</p:ProcessId></p:Win32_Service>`))
		case strings.Contains(body, wsman.ActionEnumerate):
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:EnumerateResponse>
  <w:Items>
    <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name><p:State>Running</p:State><p:StartMode>Auto</p:StartMode><p:ProcessId>1040</p:ProcessId></p:Win32_Service>
    <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>EventLog</p:Name><p:State>Running</p:State><p:StartMode>Auto</p:StartMode><p:ProcessId>2080</p:ProcessId></p:Win32_Service>
  </w:Items>
  <w:EndOfSequence/>
</n:EnumerateResponse>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	ctx := context.Background()

	svc, err := GetInto[win32Service](ctx, c, DefaultNamespace, "Win32_Service", map[string]string{"Name": "WinRM"})
	if err != nil {
		t.Fatal(err)
	}
	if svc.Name != "WinRM" || svc.State != "Running" || svc.StartMode != "Auto" || svc.ProcessID != 1040 {
		t.Fatalf("unexpected GetInto result: %+v", svc)
	}

	queried, err := QueryInto[win32Service](ctx, c, DefaultNamespace, "SELECT Name, State, StartMode, ProcessId FROM Win32_Service WHERE State = 'Running'", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(queried) != 2 || queried[0].Name != "WinRM" || queried[1].Name != "EventLog" || queried[1].ProcessID != 2080 {
		t.Fatalf("unexpected QueryInto results: %+v", queried)
	}

	enumerated, err := EnumerateInto[win32Service](ctx, c, DefaultNamespace, "Win32_Service", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(enumerated) != 2 || enumerated[0].Name != "WinRM" {
		t.Fatalf("unexpected EnumerateInto results: %+v", enumerated)
	}
}

func TestDSCLCMHelpers(t *testing.T) {
	var mu sync.Mutex
	var lastApplyReq string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "/MSFT_DSCLocalConfigurationManager/TestConfiguration"):
			_, _ = io.WriteString(w, wrapSOAP(`<p:TestConfiguration_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager">
  <p:InDesiredState>false</p:InDesiredState>
  <p:ResourcesInDesiredState><p:ResourceId>[Service]WinRM</p:ResourceId></p:ResourcesInDesiredState>
  <p:ResourcesNotInDesiredState><p:ResourceId>[File]ConfigFile</p:ResourceId></p:ResourcesNotInDesiredState>
  <p:ReturnValue>0</p:ReturnValue>
</p:TestConfiguration_OUTPUT>`))
		case strings.Contains(body, "/MSFT_DSCLocalConfigurationManager/GetConfigurationStatus"):
			_, _ = io.WriteString(w, wrapSOAP(`<p:GetConfigurationStatus_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager">
  <p:Status>Success</p:Status>
  <p:ReturnValue>0</p:ReturnValue>
</p:GetConfigurationStatus_OUTPUT>`))
		case strings.Contains(body, "/MSFT_DSCLocalConfigurationManager/SendConfigurationApply"):
			mu.Lock()
			lastApplyReq = body
			mu.Unlock()
			_, _ = io.WriteString(w, wrapSOAP(`<p:SendConfigurationApply_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/Microsoft/Windows/DesiredStateConfiguration/MSFT_DSCLocalConfigurationManager">
  <p:ReturnValue>0</p:ReturnValue>
</p:SendConfigurationApply_OUTPUT>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	ctx := context.Background()

	testRes, err := c.DSCTestConfiguration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if testRes.InDesiredState || testRes.ReturnValue != "0" || len(testRes.ResourcesInDesiredState) != 1 || len(testRes.ResourcesNotInDesiredState) != 1 {
		t.Fatalf("unexpected DSCTestConfiguration result: %+v", testRes)
	}

	statusRes, err := c.DSCGetConfigurationStatus(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if statusRes.OutParams["Status"].String() != "Success" {
		t.Fatalf("unexpected DSCGetConfigurationStatus result: %+v", statusRes)
	}

	if _, emptyErr := c.DSCSendConfigurationApply(ctx, nil, false); emptyErr == nil {
		t.Fatal("expected error for empty MOF data")
	}

	mof := []byte("instance of MSFT_FileDirectoryConfiguration { DestinationPath = \"C:\\\\test\"; };")
	applyRes, err := c.DSCSendConfigurationApply(ctx, mof, true)
	if err != nil {
		t.Fatal(err)
	}
	if code, codeErr := applyRes.ReturnCode(); codeErr != nil || code != 0 {
		t.Fatalf("DSCSendConfigurationApply ReturnCode = %d, %v", code, codeErr)
	}

	mu.Lock()
	req := lastApplyReq
	mu.Unlock()
	if !strings.Contains(req, base64.StdEncoding.EncodeToString(mof)) || !strings.Contains(req, "true") {
		t.Fatalf("SendConfigurationApply request missing base64 MOF or force=true:\n%s", req)
	}
}

func BenchmarkQueryInto100Services(b *testing.B) {
	var items strings.Builder
	for i := range 100 {
		_, _ = fmt.Fprintf(&items, `<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>Svc%03d</p:Name><p:State>Running</p:State><p:StartMode>Auto</p:StartMode><p:ProcessId>%d</p:ProcessId></p:Win32_Service>`, i, 1000+i)
	}
	payload := wrapEnumSOAP(`<n:EnumerateResponse><w:Items>` + items.String() + `</w:Items><w:EndOfSequence/></n:EnumerateResponse>`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, payload)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		b.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		b.Fatal(err)
	}
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 10*time.Second)
	base, err := winrm.NewClientWithParameters(ep, "alice", "secret", winrm.DefaultParameters)
	if err != nil {
		b.Fatal(err)
	}
	client := NewClient(wsman.NewClient(base))
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		svcs, qErr := QueryInto[win32Service](ctx, client, DefaultNamespace, "SELECT Name, State, StartMode, ProcessId FROM Win32_Service", nil)
		if qErr != nil || len(svcs) != 100 {
			b.Fatalf("QueryInto failed: len=%d err=%v", len(svcs), qErr)
		}
	}
}
