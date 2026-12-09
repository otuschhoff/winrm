package eventing

import (
	"context"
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

func newTestWSManClient(t *testing.T, srv *httptest.Server) *wsman.Client {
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

func wrapSOAP(headerExtra, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/Response</a:Action>` + headerExtra + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func soapTimeoutFault() string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858793" Machine="win.example"/></s:Detail></s:Fault></s:Body></s:Envelope>`
}

func TestSubscribePullRenewStatusUnsubscribeLifecycle(t *testing.T) {
	var mu sync.Mutex
	var subscribeBody string
	var pullCalls, renewCalls, statusCalls, unsubCalls int
	var sawIdentifierOnPull bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, wsman.ActionSubscribe):
			subscribeBody = body
			_, _ = io.WriteString(w, wrapSOAP("", `<e:SubscribeResponse>
  <e:SubscriptionManager>
    <a:ReferenceParameters><e:Identifier>uuid:SUB-1234</e:Identifier></a:ReferenceParameters>
  </e:SubscriptionManager>
  <e:Expires>PT600S</e:Expires>
  <n:EnumerationContext>ENUM-1</n:EnumerationContext>
</e:SubscribeResponse>`))
		case strings.Contains(body, wsman.ActionPull):
			pullCalls++
			if strings.Contains(body, "uuid:SUB-1234") {
				sawIdentifierOnPull = true
			}
			switch pullCalls {
			case 1:
				bmHeader := `<w:Bookmark><BookmarkList><Bookmark Channel="Security" RecordId="500" IsCurrent="true"/></BookmarkList></w:Bookmark>`
				_, _ = io.WriteString(w, wrapSOAP(bmHeader, `<n:PullResponse>
  <n:EnumerationContext>ENUM-2</n:EnumerationContext>
  <n:Items>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Security"/><EventID>4624</EventID><EventRecordID>500</EventRecordID><Channel>Security</Channel></System>
      <RenderingInfo Culture="en-US"><Message>Logon OK</Message></RenderingInfo>
    </Event>
  </n:Items>
</n:PullResponse>`))
			case 2:
				// Simulate WS-Man OperationTimeout -> Heartbeat.
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, soapTimeoutFault())
			default:
				_, _ = io.WriteString(w, wrapSOAP("", `<n:PullResponse><n:EndOfSequence/></n:PullResponse>`))
			}
		case strings.Contains(body, wsman.ActionEventRenew):
			renewCalls++
			_, _ = io.WriteString(w, wrapSOAP("", `<e:RenewResponse><e:Expires>PT900S</e:Expires></e:RenewResponse>`))
		case strings.Contains(body, wsman.ActionEventGetStatus):
			statusCalls++
			_, _ = io.WriteString(w, wrapSOAP("", `<e:GetStatusResponse><e:Expires>2026-12-09T18:00:00Z</e:Expires></e:GetStatusResponse>`))
		case strings.Contains(body, wsman.ActionUnsubscribe):
			unsubCalls++
			_, _ = io.WriteString(w, wrapSOAP("", `<e:UnsubscribeResponse/>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	baseTime := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)
	client := NewClient(newTestWSManClient(t, srv))
	client.now = func() time.Time { return baseTime }

	sub, err := client.Subscribe(context.Background(), SubscribeOptions{
		Queries:            []Query{{Path: "Security", Select: []string{"*[System[(EventID=4624)]]"}}},
		Bookmark:           `<BookmarkList><Bookmark Channel="Security" RecordId="499" IsCurrent="true"/></BookmarkList>`,
		ReadExistingEvents: true,
		ContentFormat:      FormatRenderedText,
		Expires:            10 * time.Minute,
		HeartbeatInterval:  30 * time.Second,
		MaxElements:        50,
		PullTimeout:        15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sub.Identifier() != "uuid:SUB-1234" {
		t.Fatalf("Identifier = %q, want uuid:SUB-1234", sub.Identifier())
	}
	if !sub.ExpiresAt().Equal(baseTime.Add(10 * time.Minute)) {
		t.Fatalf("ExpiresAt = %v, want %v", sub.ExpiresAt(), baseTime.Add(10*time.Minute))
	}

	for _, want := range []string{
		ResourceURIEventLog,
		DeliveryModePull,
		FilterDialectEventQuery,
		"RenderedText",
		"ReadExistingEvents",
		`RecordId="499"`,
	} {
		if !strings.Contains(subscribeBody, want) {
			t.Fatalf("Subscribe request missing %q:\n%s", want, subscribeBody)
		}
	}

	// Pull 1: event + updated bookmark from header.
	b1, err := sub.Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sawIdentifierOnPull {
		t.Fatal("expected Pull request to include e:Identifier header")
	}
	if len(b1.Events) != 1 || b1.Events[0].System.EventID != 4624 || b1.Events[0].RenderingInfo == nil || b1.Events[0].RenderingInfo.Message != "Logon OK" {
		t.Fatalf("unexpected batch 1: %+v", b1)
	}
	if !strings.Contains(b1.Bookmark, `RecordId="500"`) || sub.Bookmark() != b1.Bookmark {
		t.Fatalf("bookmark not updated: %q", b1.Bookmark)
	}

	// Pull 2: OperationTimeout -> Heartbeat without error.
	b2, err := sub.Pull(context.Background())
	if err != nil {
		t.Fatalf("expected OperationTimeout to return Heartbeat, got err: %v", err)
	}
	if !b2.Heartbeat || len(b2.Events) != 0 || b2.Bookmark != b1.Bookmark {
		t.Fatalf("unexpected heartbeat batch: %+v", b2)
	}

	// Renew & GetStatus.
	renewedAt, err := sub.Renew(context.Background(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !renewedAt.Equal(baseTime.Add(15 * time.Minute)) {
		t.Fatalf("RenewedAt = %v", renewedAt)
	}
	statusAt, err := sub.GetStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantStatus := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	if !statusAt.Equal(wantStatus) {
		t.Fatalf("GetStatus = %v, want %v", statusAt, wantStatus)
	}

	// Pull 3: EndOfSequence.
	b3, err := sub.Pull(context.Background())
	if err != nil || !b3.EndOfSequence {
		t.Fatalf("expected EndOfSequence, got %+v, err=%v", b3, err)
	}

	// Unsubscribe is idempotent.
	if err := sub.Unsubscribe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sub.Unsubscribe(context.Background()); err != nil {
		t.Fatalf("second Unsubscribe should be no-op: %v", err)
	}
	if renewCalls != 1 || statusCalls != 1 || unsubCalls != 1 {
		t.Fatalf("unexpected call counts: renew=%d status=%d unsub=%d", renewCalls, statusCalls, unsubCalls)
	}
}

func TestAutoRenewBeforePull(t *testing.T) {
	var mu sync.Mutex
	var order []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, wsman.ActionSubscribe):
			order = append(order, "subscribe")
			_, _ = io.WriteString(w, wrapSOAP("", `<e:SubscribeResponse><e:Expires>PT90S</e:Expires><n:EnumerationContext>E1</n:EnumerationContext></e:SubscribeResponse>`))
		case strings.Contains(body, wsman.ActionEventRenew):
			order = append(order, "renew")
			_, _ = io.WriteString(w, wrapSOAP("", `<e:RenewResponse><e:Expires>PT90S</e:Expires></e:RenewResponse>`))
		case strings.Contains(body, wsman.ActionPull):
			order = append(order, "pull")
			_, _ = io.WriteString(w, wrapSOAP("", `<n:PullResponse><n:EnumerationContext>E2</n:EnumerationContext><n:Items/></n:PullResponse>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)
	client := NewClient(newTestWSManClient(t, srv))
	client.now = func() time.Time { return now }

	sub, err := client.Subscribe(context.Background(), SubscribeOptions{
		Queries:   []Query{{Path: "System"}},
		Expires:   90 * time.Second,
		AutoRenew: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock by 70s (remaining 20s < 90s/3 = 30s) -> AutoRenew must run before Pull.
	now = now.Add(70 * time.Second)
	batch, err := sub.Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Heartbeat {
		t.Fatalf("expected Heartbeat for empty non-EOS pull response")
	}

	want := "subscribe,renew,pull"
	if got := strings.Join(order, ","); got != want {
		t.Fatalf("operation order = %q, want %q", got, want)
	}
}

func TestResolveRawQueryListXMLValidation(t *testing.T) {
	if _, err := resolveQueryListXML(SubscribeOptions{RawQueryListXML: "<QueryList><broken"}); err == nil {
		t.Fatal("expected error for malformed RawQueryListXML")
	}
	if _, err := resolveQueryListXML(SubscribeOptions{RawQueryListXML: "plain text only"}); err == nil {
		t.Fatal("expected error for element-free RawQueryListXML")
	}
	valid := `<QueryList><Query Id="0" Path="System"><Select Path="System">*</Select></Query></QueryList>`
	got, err := resolveQueryListXML(SubscribeOptions{RawQueryListXML: valid})
	if err != nil || got != valid {
		t.Fatalf("resolveQueryListXML valid = %q, %v", got, err)
	}
}

func FuzzParsePullResponse(f *testing.F) {
	f.Add([]byte(`<n:PullResponse><n:EnumerationContext>E1</n:EnumerationContext><n:Items><Event><System><EventID>1</EventID></System></Event></n:Items></n:PullResponse>`))
	f.Add([]byte(`<n:PullResponse><n:EndOfSequence/></n:PullResponse>`))
	f.Add([]byte(`<broken`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _ = parsePullResponse(raw)
	})
}
