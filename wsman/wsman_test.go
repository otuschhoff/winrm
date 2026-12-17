package wsman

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
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/soap"
)

func newTestWSManClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 0)
	base, err := winrm.NewClient(ep, "user", "pass")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	return NewClient(base), srv
}

func TestParseEnvelopeSuccessAndBookmark(t *testing.T) {
	raw := `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</a:Action>
    <a:MessageID>uuid:11111111-1111-1111-1111-111111111111</a:MessageID>
    <a:RelatesTo>uuid:22222222-2222-2222-2222-222222222222</a:RelatesTo>
    <w:Bookmark><BookmarkList><Bookmark Channel="System" RecordId="42" IsCurrent="true"/></BookmarkList></w:Bookmark>
  </s:Header>
  <s:Body><p:Win32_Service xmlns:p="urn:test"><p:Name>WinRM</p:Name></p:Win32_Service></s:Body>
</s:Envelope>`

	resp, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Action != "http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse" {
		t.Fatalf("Action = %q", resp.Action)
	}
	if resp.MessageID != "uuid:11111111-1111-1111-1111-111111111111" {
		t.Fatalf("MessageID = %q", resp.MessageID)
	}
	if resp.RelatesTo != "uuid:22222222-2222-2222-2222-222222222222" {
		t.Fatalf("RelatesTo = %q", resp.RelatesTo)
	}
	wantBM := `<BookmarkList><Bookmark Channel="System" RecordId="42" IsCurrent="true"/></BookmarkList>`
	if resp.Bookmark != wantBM {
		t.Fatalf("Bookmark = %q, want %q", resp.Bookmark, wantBM)
	}
	wantBody := `<p:Win32_Service xmlns:p="urn:test"><p:Name>WinRM</p:Name></p:Win32_Service>`
	if string(resp.Body) != wantBody {
		t.Fatalf("Body = %q, want %q", string(resp.Body), wantBody)
	}
}

func TestParseEnvelopeSelfClosingBody(t *testing.T) {
	raw := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`
	resp, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 0 {
		t.Fatalf("Body = %q, want empty", string(resp.Body))
	}
}

func TestParseEnvelopeFaultAndErrors(t *testing.T) {
	faultXML := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault">
  <s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header>
  <s:Body>
    <s:Fault>
      <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>
      <s:Reason><s:Text xml:lang="en-US">Operation timed out</s:Text></s:Reason>
      <s:Detail><f:WSManFault Code="2150858793"/></s:Detail>
    </s:Fault>
  </s:Body>
</s:Envelope>`

	_, err := ParseEnvelope(faultXML)
	var fault *winrm.SOAPFaultError
	if !errors.As(err, &fault) {
		t.Fatalf("err = %v, want *winrm.SOAPFaultError", err)
	}
	if !errors.Is(err, winrm.ErrOperationTimeout) {
		t.Fatalf("expected ErrOperationTimeout, got %+v", fault)
	}
	if fault.Code != "s:Receiver" || fault.Subcode != "w:TimedOut" || fault.Reason != "Operation timed out" || fault.WSManCode != "2150858793" {
		t.Fatalf("unexpected fault fields: %+v", fault)
	}

	for _, bad := range []string{
		"<not-closed",
		"<Other/>",
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/></s:Envelope>`,
	} {
		if _, err := ParseEnvelope(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestClientIdentify(t *testing.T) {
	var captured string
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		captured = string(b)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0.20348 SP: 0.0 Stack: 3.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>`)
	})

	id, err := client.Identify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured, "wsmid:Identify") || !strings.Contains(captured, "<env:Header") || strings.Contains(captured, "a:Action") {
		t.Fatalf("Identify request should have empty env:Header and wsmid:Identify without a:Action, got:\n%s", captured)
	}
	if id.ProductVendor != "Microsoft Corporation" || !strings.Contains(id.ProductVersion, "Stack: 3.0") || id.ProtocolVersion != soap.NS_WSMAN_DMTF {
		t.Fatalf("unexpected Identity: %+v", id)
	}
}

func TestClientCRUDAndInvoke(t *testing.T) {
	var requests []string
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		requests = append(requests, body)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, ActionGet):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</a:Action></s:Header><s:Body><Result>got</Result></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionPut):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/PutResponse</a:Action></s:Header><s:Body><Result>put</Result></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionCreate):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><Result>created</Result></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionDelete):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>urn:test/StartServiceResponse</a:Action></s:Header><s:Body><StartService_OUTPUT><ReturnValue>0</ReturnValue></StartService_OUTPUT></s:Body></s:Envelope>`)
		}
	})

	ctx := context.Background()
	extra := soap.CreateElement("RequestTotalItemsCountEstimate")
	soap.DOM_NS_WSMAN_DMTF.SetTo(extra)
	opts := RequestOptions{
		ResourceURI: "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service",
		Selectors: []Selector{
			{Name: "Name", Value: "WinRM"},
			{Name: "Ref", EPR: &EndpointReference{
				ResourceURI: "urn:ref",
				Selectors:   []Selector{{Name: "ID", Value: "1"}},
			}},
		},
		Options:          []Option{{Name: "protocolversion", Value: "2.3", MustComply: true}},
		FragmentTransfer: "State",
		SessionID:        "uuid:sess-1",
		OperationID:      "uuid:op-1",
		SequenceID:       7,
		ExtraHeaders:     []*soap.Element{extra},
	}

	got, err := client.Get(ctx, opts)
	if err != nil || string(got) != "<Result>got</Result>" {
		t.Fatalf("Get() = %q, %v", string(got), err)
	}
	if len(requests) == 0 {
		t.Fatal("expected at least one captured request")
	}
	for _, want := range []string{
		`Name="Name">WinRM</w:Selector>`,
		`a:EndpointReference`,
		`MustComply="true"`,
		`w:FragmentTransfer`,
		`p:SessionId`,
		`p:OperationID`,
		`p:SequenceId`,
		`>7<`,
		`w:RequestTotalItemsCountEstimate`,
	} {
		if !strings.Contains(requests[0], want) {
			t.Fatalf("Get request missing %q:\n%s", want, requests[0])
		}
	}

	putResp, err := client.Put(ctx, opts, []byte("<Win32_Service><State>Running</State></Win32_Service>"))
	if err != nil || string(putResp) != "<Result>put</Result>" {
		t.Fatalf("Put() = %q, %v", string(putResp), err)
	}
	createResp, err := client.Create(ctx, opts, []byte("<Shell/>"))
	if err != nil || string(createResp) != "<Result>created</Result>" {
		t.Fatalf("Create() = %q, %v", string(createResp), err)
	}
	if err := client.Delete(ctx, opts); err != nil {
		t.Fatalf("Delete() = %v", err)
	}

	invokeOpts := opts
	invokeOpts.Action = "urn:test/StartService"
	invokeResp, err := client.Invoke(ctx, invokeOpts, []byte("<StartService_INPUT/>"))
	if err != nil || !strings.Contains(string(invokeResp), "<ReturnValue>0</ReturnValue>") {
		t.Fatalf("Invoke() = %q, %v", string(invokeResp), err)
	}

	// Nil client and missing Action guards.
	var nilClient *Client
	if _, err := nilClient.Identify(ctx); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := client.Invoke(ctx, RequestOptions{}, nil); err == nil {
		t.Fatal("expected error for Invoke without Action")
	}
}

func TestIdentifyCoalescesAndCaches(t *testing.T) {
	var hits atomic.Int32
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><wsmid:IdentifyResponse xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>`)
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := client.Identify(context.Background())
			if err != nil {
				t.Errorf("Identify: %v", err)
				return
			}
			if id.ProductVendor != "Microsoft Corporation" {
				t.Errorf("ProductVendor = %q", id.ProductVendor)
			}
		}()
	}
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("Identify round trips = %d, want 1 (coalesced + cached)", got)
	}
}

func TestIsOperationTimeoutAndResponseSizeCap(t *testing.T) {
	if !IsOperationTimeout(&winrm.SOAPFaultError{WSManCode: CodeOperationTimeout}) {
		t.Fatal("expected IsOperationTimeout true for WSManCode 2150858793")
	}
	if !IsOperationTimeout(&winrm.SOAPFaultError{Subcode: "w:TimedOut"}) {
		t.Fatal("expected IsOperationTimeout true for w:TimedOut subcode")
	}
	if IsOperationTimeout(&winrm.SOAPFaultError{WSManCode: "5"}) {
		t.Fatal("expected IsOperationTimeout false for unrelated fault")
	}

	// Oversized SOAP response exceeding client EnvelopeSize must be rejected.
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, strings.Repeat("A", winrm.DefaultParameters.EnvelopeSize+1024))
	})
	if _, err := client.Identify(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected response body limit error, got %v", err)
	}
}

func FuzzParseEnvelope(f *testing.F) {
	f.Add(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><X/></s:Body></s:Envelope>`)
	f.Add(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
	f.Add(`<not-closed`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _ = ParseEnvelope(raw)
	})
}
