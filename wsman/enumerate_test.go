package wsman

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/otuschhoff/winrm"
)

func TestEnumerateMultiBatchPullAndAutoEnd(t *testing.T) {
	var requests []string
	pullCount := 0
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		requests = append(requests, body)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, ActionEnumerate):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse</a:Action></s:Header><s:Body><n:EnumerateResponse><n:EnumerationContext>uuid:ctx-1</n:EnumerationContext></n:EnumerateResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionPull):
			pullCount++
			if pullCount == 1 {
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/PullResponse</a:Action></s:Header><s:Body><n:PullResponse><n:EnumerationContext>uuid:ctx-2</n:EnumerationContext><n:Items><Svc><Name>WinRM</Name></Svc><Svc><Name>DNS</Name></Svc></n:Items></n:PullResponse></s:Body></s:Envelope>`)
			} else {
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/PullResponse</a:Action></s:Header><s:Body><n:PullResponse><n:Items><Svc><Name>Spooler</Name></Svc></n:Items><n:EndOfSequence/></n:PullResponse></s:Body></s:Envelope>`)
			}
		case strings.Contains(body, ActionRelease):
			t.Error("Release should not be called after EndOfSequence")
			w.WriteHeader(http.StatusInternalServerError)
		}
	})

	ctx := context.Background()
	enum, err := client.Enumerate(ctx, EnumerateOptions{
		RequestOptions: RequestOptions{
			ResourceURI: "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*",
		},
		FilterDialect:   "http://schemas.microsoft.com/wbem/wsman/1/WQL",
		Filter:          "SELECT Name FROM Win32_Service WHERE State='Running' AND ProcessId > 0",
		EnumerationMode: EnumerationModeObjectAndEPR,
		MaxElements:     2,
		MaxCharacters:   32768,
		EstimateTotal:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if enum.Context() != "uuid:ctx-1" {
		t.Fatalf("Context() = %q, want uuid:ctx-1", enum.Context())
	}

	batch1, done, err := enum.NextBatch(ctx)
	if err != nil || done || len(batch1) != 2 {
		t.Fatalf("batch1 = %d items, done=%v, err=%v", len(batch1), done, err)
	}
	if string(batch1[0]) != "<Svc><Name>WinRM</Name></Svc>" || string(batch1[1]) != "<Svc><Name>DNS</Name></Svc>" {
		t.Fatalf("unexpected batch1: %q, %q", string(batch1[0]), string(batch1[1]))
	}
	if enum.Context() != "uuid:ctx-2" {
		t.Fatalf("updated Context() = %q, want uuid:ctx-2", enum.Context())
	}

	batch2, done, err := enum.NextBatch(ctx)
	if err != nil || !done || len(batch2) != 1 || string(batch2[0]) != "<Svc><Name>Spooler</Name></Svc>" {
		t.Fatalf("batch2 = %d items, done=%v, err=%v", len(batch2), done, err)
	}

	// Release after EndOfSequence is an idempotent no-op.
	if err := enum.Release(ctx); err != nil {
		t.Fatalf("Release after EndOfSequence = %v", err)
	}

	// Verify Enumerate request included WQL filter (escaped), EnumerationMode, and EstimateTotal.
	if len(requests) < 2 {
		t.Fatalf("expected >= 2 requests, got %d", len(requests))
	}
	for _, want := range []string{
		`Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL"`,
		`ProcessId &gt; 0`,
		`EnumerateObjectAndEPR`,
		`RequestTotalItemsCountEstimate`,
	} {
		if !strings.Contains(requests[0], want) {
			t.Fatalf("Enumerate request missing %q:\n%s", want, requests[0])
		}
	}
	if !strings.Contains(requests[1], "<n:MaxCharacters>32768</n:MaxCharacters>") {
		t.Fatalf("Pull request missing MaxCharacters:\n%s", requests[1])
	}
}

func TestEnumerateOptimizedInlineAndEarlyRelease(t *testing.T) {
	releaseCalls := 0
	var capturedEnum string
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, ActionEnumerate):
			capturedEnum = body
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse</a:Action></s:Header><s:Body><n:EnumerateResponse><n:EnumerationContext>uuid:opt-1</n:EnumerationContext><w:Items><Item>A</Item></w:Items></n:EnumerateResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionRelease):
			releaseCalls++
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/ReleaseResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		}
	})

	ctx := context.Background()
	enum, err := client.Enumerate(ctx, EnumerateOptions{
		RequestOptions: RequestOptions{ResourceURI: "urn:test"},
		FilterDialect:  "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter",
		Filter:         `<b:AssociatedInstances><b:ResultClassName>Win32_Service</b:ResultClassName></b:AssociatedInstances>`,
		FilterRawXML:   true,
		Optimize:       true,
		MaxElements:    25,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(capturedEnum, "<w:OptimizeEnumeration") || !strings.Contains(capturedEnum, "<b:AssociatedInstances>") {
		t.Fatalf("unexpected optimized Enumerate request:\n%s", capturedEnum)
	}

	// First NextBatch yields the inline optimized batch without issuing Pull.
	items, done, err := enum.NextBatch(ctx)
	if err != nil || done || len(items) != 1 || string(items[0]) != "<Item>A</Item>" {
		t.Fatalf("inline batch = %d items, done=%v, err=%v", len(items), done, err)
	}

	// Early release sends Release once and is idempotent.
	if err := enum.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := enum.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if releaseCalls != 1 {
		t.Fatalf("releaseCalls = %d, want 1", releaseCalls)
	}

	// Subsequent NextBatch reports done without calling Pull.
	items, done, err = enum.NextBatch(ctx)
	if err != nil || !done || len(items) != 0 {
		t.Fatalf("post-release NextBatch = %d, done=%v, err=%v", len(items), done, err)
	}
}

func TestEnumeratePullOperationTimeoutRetry(t *testing.T) {
	pulls := 0
	client, _ := newTestWSManClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, ActionEnumerate):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse</a:Action></s:Header><s:Body><n:EnumerateResponse><n:EnumerationContext>uuid:retry-1</n:EnumerationContext></n:EnumerateResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, ActionPull):
			pulls++
			if pulls == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>Timed out</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858793"/></s:Detail></s:Fault></s:Body></s:Envelope>`)
				return
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/PullResponse</a:Action></s:Header><s:Body><n:PullResponse><n:Items><Item>OK</Item></n:Items><n:EndOfSequence/></n:PullResponse></s:Body></s:Envelope>`)
		}
	})

	ctx := context.Background()
	enum, err := client.Enumerate(ctx, EnumerateOptions{RequestOptions: RequestOptions{ResourceURI: "urn:test"}})
	if err != nil {
		t.Fatal(err)
	}
	_, done, err := enum.NextBatch(ctx)
	if !errors.Is(err, winrm.ErrOperationTimeout) || done {
		t.Fatalf("first Pull = done=%v err=%v, want ErrOperationTimeout", done, err)
	}
	items, done, err := enum.NextBatch(ctx)
	if err != nil || !done || len(items) != 1 || string(items[0]) != "<Item>OK</Item>" {
		t.Fatalf("retry Pull = %d items, done=%v, err=%v", len(items), done, err)
	}
}

func FuzzParseEnumerationBody(f *testing.F) {
	f.Add([]byte(`<n:PullResponse xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><n:EnumerationContext>c1</n:EnumerationContext><n:Items><A>1</A><B/></n:Items><n:EndOfSequence/></n:PullResponse>`))
	f.Add([]byte(`<not-closed`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _ = parseEnumerationBody(raw)
	})
}
