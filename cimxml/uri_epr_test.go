package cimxml

import (
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/wsman"
)

func TestNamespaceAndResourceURI(t *testing.T) {
	ns, err := NormalizeNamespace(` \root\standardcimv2\ `)
	if err != nil || ns != "root/standardcimv2" {
		t.Fatalf("NormalizeNamespace = %q, %v", ns, err)
	}
	if _, err := NormalizeNamespace("root/../cimv2"); err == nil {
		t.Fatal("expected error for path traversal in namespace")
	}
	if _, err := NormalizeNamespace("root/cim v2"); err == nil {
		t.Fatal("expected error for space in namespace")
	}
	if _, err := NormalizeNamespace("root//cimv2"); err == nil {
		t.Fatal("expected error for empty segment in namespace")
	}

	got := ResourceURI(`root\cimv2`, "Win32_Service")
	want := "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"
	if got != want {
		t.Fatalf("ResourceURI = %q, want %q", got, want)
	}
	if gotWild := ResourceURI("", ""); gotWild != "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*" {
		t.Fatalf("default ResourceURI = %q", gotWild)
	}
	if gotWSCIM := WSCIMResourceURI("CIM_ComputerSystem"); gotWSCIM != "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem" {
		t.Fatalf("WSCIMResourceURI = %q", gotWSCIM)
	}
	if gotAct := MethodAction("root/cimv2", "Win32_Service", "StartService"); gotAct != want+"/StartService" {
		t.Fatalf("MethodAction = %q", gotAct)
	}

	parsedNS, parsedCls, err := ParseResourceURI(want)
	if err != nil || parsedNS != "root/cimv2" || parsedCls != "Win32_Service" {
		t.Fatalf("ParseResourceURI = (%q, %q, %v)", parsedNS, parsedCls, err)
	}
	parsedNS2, parsedCls2, err := ParseResourceURI(WSCIMResourceURI("CIM_Process"))
	if err != nil || parsedNS2 != "" || parsedCls2 != "CIM_Process" {
		t.Fatalf("ParseResourceURI(wscim) = (%q, %q, %v)", parsedNS2, parsedCls2, err)
	}
}

func TestEndpointReferenceAndFilters(t *testing.T) {
	ref := EndpointReference{
		ResourceURI: ResourceURI("root/cimv2", "Win32_Service"),
		Selectors: []wsman.Selector{
			{Name: "Name", Value: "WinRM"},
			{
				Name: "Parent",
				EPR: &wsman.EndpointReference{
					ResourceURI: ResourceURI("root/cimv2", "Win32_ComputerSystem"),
					Selectors:   []wsman.Selector{{Name: "Name", Value: "DC01"}},
				},
			},
		},
	}

	rawEPR, err := EncodeEndpointReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeEndpointReference(rawEPR)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Address != wsman.AddressAnonymous || decoded.ResourceURI != ref.ResourceURI || len(decoded.Selectors) != 2 {
		t.Fatalf("unexpected decoded EPR: %+v", decoded)
	}
	if decoded.Selectors[0].Name != "Name" || decoded.Selectors[0].Value != "WinRM" {
		t.Fatalf("unexpected selector[0]: %+v", decoded.Selectors[0])
	}
	if decoded.Selectors[1].EPR == nil || decoded.Selectors[1].EPR.Selectors[0].Value != "DC01" {
		t.Fatalf("unexpected nested EPR selector[1]: %+v", decoded.Selectors[1])
	}

	assocXML, err := EncodeAssociationFilter(false, ref, "Win32_DependentService", "Win32_Service", "Antecedent", "Dependent")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"AssociationInstances",
		"Win32_DependentService",
		"Win32_Service",
		"Antecedent",
		"Dependent",
		"WinRM",
	} {
		if !strings.Contains(string(assocXML), want) {
			t.Fatalf("AssociationFilter missing %q:\n%s", want, string(assocXML))
		}
	}

	associatedXML, err := EncodeAssociationFilter(true, ref, "Win32_DependentService", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(associatedXML), "AssociatedInstances") {
		t.Fatalf("expected AssociatedInstances:\n%s", string(associatedXML))
	}

	selFilter, err := EncodeSelectorFilter([]wsman.Selector{{Name: "State", Value: "Running"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(selFilter), `Name="State"`) || !strings.Contains(string(selFilter), "Running") {
		t.Fatalf("unexpected SelectorFilter:\n%s", string(selFilter))
	}
}

func TestParseCIMDateTimeAndInterval(t *testing.T) {
	// ISO 8601 UTC.
	t1, err := ParseCIMDateTime("2026-12-09T10:30:00Z")
	if err != nil || !t1.Equal(time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)) {
		t.Fatalf("ISO datetime = %v, %v", t1, err)
	}

	// DMTF with positive UTC offset (+060 = UTC+1).
	t2, err := ParseCIMDateTime("20261209113000.500000+060")
	if err != nil {
		t.Fatal(err)
	}
	want2 := time.Date(2026, 12, 9, 10, 30, 0, 500_000_000, time.UTC)
	if !t2.Equal(want2) {
		t.Fatalf("DMTF datetime = %v, want %v", t2, want2)
	}

	// DMTF with wildcards.
	t3, err := ParseCIMDateTime("20261209******.******+000")
	if err != nil || !t3.Equal(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("DMTF wildcard datetime = %v, %v", t3, err)
	}

	if _, err := ParseCIMDateTime("not-a-date"); err == nil {
		t.Fatal("expected error for invalid datetime")
	}
	for _, bad := range []string{
		"20260230000000.000000+000", // Feb 30
		"20260229000000.000000+000", // Feb 29 on non-leap year
		"20260431000000.000000+000", // Apr 31
		"20261209103060.000000+000", // sec 60
	} {
		if _, err := ParseCIMDateTime(bad); err == nil {
			t.Fatalf("expected error for invalid calendar date %q", bad)
		}
	}

	// ISO 8601 interval.
	d1, err := ParseCIMInterval("P2DT3H4M5.5S")
	wantD1 := 2*24*time.Hour + 3*time.Hour + 4*time.Minute + 5500*time.Millisecond
	if err != nil || d1 != wantD1 {
		t.Fatalf("ISO interval = %v, %v (want %v)", d1, err, wantD1)
	}

	// DMTF interval.
	d2, err := ParseCIMInterval("00000001020304.250000:000")
	wantD2 := 24*time.Hour + 2*time.Hour + 3*time.Minute + 4*time.Second + 250*time.Millisecond
	if err != nil || d2 != wantD2 {
		t.Fatalf("DMTF interval = %v, %v (want %v)", d2, err, wantD2)
	}
}

func FuzzParseCIMDateTime(f *testing.F) {
	f.Add("2026-12-09T10:30:00Z")
	f.Add("20261209103000.000000+060")
	f.Add("20261209******.******-300")
	f.Add("invalid")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 256 {
			t.Skip()
		}
		_, _ = ParseCIMDateTime(raw)
		_, _ = ParseCIMInterval(raw)
	})
}
