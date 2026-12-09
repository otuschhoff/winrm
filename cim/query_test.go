package cim

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

func wrapEnumSOAP(body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Response</a:Action></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func TestEnumerateMultiBatchAndIncludeEPR(t *testing.T) {
	var mu sync.Mutex
	var enumReq string
	pullCount := 0
	releaseCount := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, wsman.ActionEnumerate):
			enumReq = body
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:EnumerateResponse>
  <n:EnumerationContext>CTX-1</n:EnumerationContext>
  <w:Items>
    <w:Item>
      <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name></p:Win32_Service>
      <a:EndpointReference><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI><w:SelectorSet><w:Selector Name="Name">WinRM</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference>
    </w:Item>
  </w:Items>
</n:EnumerateResponse>`))
		case strings.Contains(body, wsman.ActionPull):
			pullCount++
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:PullResponse>
  <n:Items>
    <w:Item>
      <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>Spooler</p:Name></p:Win32_Service>
      <a:EndpointReference><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI><w:SelectorSet><w:Selector Name="Name">Spooler</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference>
    </w:Item>
  </n:Items>
  <n:EndOfSequence/>
</n:PullResponse>`))
		case strings.Contains(body, wsman.ActionRelease):
			releaseCount++
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:ReleaseResponse/>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	var names []string
	var eprValues []string
	for inst, err := range c.Enumerate(context.Background(), DefaultNamespace, "Win32_Service", &QueryOptions{
		MaxElements:   1,
		IncludeEPR:    true,
		EstimateTotal: true,
	}) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, inst.Properties["Name"].String())
		if inst.EPR != nil && len(inst.EPR.Selectors) > 0 {
			eprValues = append(eprValues, inst.EPR.Selectors[0].Value)
		}
	}

	if strings.Join(names, ",") != "WinRM,Spooler" {
		t.Fatalf("enumerated names = %v", names)
	}
	if strings.Join(eprValues, ",") != "WinRM,Spooler" {
		t.Fatalf("enumerated EPR values = %v", eprValues)
	}
	if pullCount != 1 || releaseCount != 0 {
		t.Fatalf("pullCount=%d releaseCount=%d, want 1 and 0 (EndOfSequence reached)", pullCount, releaseCount)
	}
	for _, want := range []string{"OptimizeEnumeration", "EnumerateObjectAndEPR", "RequestTotalItemsCountEstimate"} {
		if !strings.Contains(enumReq, want) {
			t.Fatalf("Enumerate request missing %q:\n%s", want, enumReq)
		}
	}
}

func TestQueryEarlyBreakReleasesContextAndQueryCQL(t *testing.T) {
	var mu sync.Mutex
	var dialects []string
	releaseCount := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, wsman.ActionEnumerate):
			if strings.Contains(body, cimxml.DialectWQL) {
				dialects = append(dialects, "WQL")
			}
			if strings.Contains(body, cimxml.DialectCQL) {
				dialects = append(dialects, "CQL")
			}
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:EnumerateResponse>
  <n:EnumerationContext>CTX-OPEN</n:EnumerationContext>
  <w:Items>
    <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>First</p:Name></p:Win32_Service>
    <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>Second</p:Name></p:Win32_Service>
  </w:Items>
</n:EnumerateResponse>`))
		case strings.Contains(body, wsman.ActionRelease):
			releaseCount++
			_, _ = io.WriteString(w, wrapEnumSOAP(`<n:ReleaseResponse/>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)

	// Break after the first yielded item -> must call ws-enumeration:Release.
	seen := 0
	for inst, err := range c.Query(context.Background(), "", "SELECT Name FROM Win32_Service", nil) {
		if err != nil {
			t.Fatal(err)
		}
		if inst.Properties["Name"].String() != "First" {
			t.Fatalf("unexpected first item: %+v", inst)
		}
		seen++
		break
	}
	if seen != 1 {
		t.Fatalf("seen = %d, want 1", seen)
	}

	// QueryCQL also releases on early break.
	for _, err := range c.QueryCQL(context.Background(), DefaultNamespace, "SELECT * FROM CIM_Service", nil) {
		if err != nil {
			t.Fatal(err)
		}
		break
	}

	mu.Lock()
	defer mu.Unlock()
	if releaseCount != 2 {
		t.Fatalf("releaseCount = %d, want 2 after early breaks", releaseCount)
	}
	if strings.Join(dialects, ",") != "WQL,CQL" {
		t.Fatalf("dialects = %v, want [WQL CQL]", dialects)
	}
}

func TestAssociatorsAndReferences(t *testing.T) {
	var mu sync.Mutex
	var reqBodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		reqBodies = append(reqBodies, body)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, wrapEnumSOAP(`<n:EnumerateResponse>
  <w:Items>
    <p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>RPCSS</p:Name></p:Win32_Service>
  </w:Items>
  <w:EndOfSequence/>
</n:EnumerateResponse>`))
	}))
	defer srv.Close()

	c := newTestCIMClient(t, srv)
	ref := cimxml.EndpointReference{
		ResourceURI: cimxml.ResourceURI(DefaultNamespace, "Win32_Service"),
		Selectors:   []wsman.Selector{{Name: "Name", Value: "WinRM"}},
	}

	assocOpts := &AssociationOptions{
		AssociationClass: "Win32_DependentService",
		ResultClass:      "Win32_Service",
		Role:             "Dependent",
		ResultRole:       "Antecedent",
	}

	var assocNames []string
	for inst, err := range c.Associators(context.Background(), ref, assocOpts) {
		if err != nil {
			t.Fatal(err)
		}
		assocNames = append(assocNames, inst.Properties["Name"].String())
	}
	if strings.Join(assocNames, ",") != "RPCSS" {
		t.Fatalf("Associators = %v", assocNames)
	}

	var refNames []string
	for inst, err := range c.References(context.Background(), ref, assocOpts) {
		if err != nil {
			t.Fatal(err)
		}
		refNames = append(refNames, inst.Properties["Name"].String())
	}
	if strings.Join(refNames, ",") != "RPCSS" {
		t.Fatalf("References = %v", refNames)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqBodies) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(reqBodies))
	}
	if !strings.Contains(reqBodies[0], cimxml.DialectAssociation) || !strings.Contains(reqBodies[0], "AssociatedInstances") {
		t.Fatalf("Associators request missing expected dialect/element:\n%s", reqBodies[0])
	}
	if !strings.Contains(reqBodies[1], cimxml.DialectAssociation) || !strings.Contains(reqBodies[1], "AssociationInstances") {
		t.Fatalf("References request missing expected dialect/element:\n%s", reqBodies[1])
	}
}
