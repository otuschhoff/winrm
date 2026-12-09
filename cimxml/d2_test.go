package cimxml

import (
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/wsman"
)

func TestDecodeAndEncodeInstance(t *testing.T) {
	sample := `<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"
                 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                 xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common"
                 xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                 xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <p:Name>WinRM</p:Name>
  <p:State>Running</p:State>
  <p:ProcessId>1234</p:ProcessId>
  <p:ExitCode>-1</p:ExitCode>
  <p:AcceptPause>false</p:AcceptPause>
  <p:StartName xsi:nil="true"/>
  <p:InstallDate><cim:Datetime>2026-12-09T10:30:00Z</cim:Datetime></p:InstallDate>
  <p:Uptime><cim:Interval>PT1H30M</cim:Interval></p:Uptime>
  <p:Capabilities>1</p:Capabilities>
  <p:Capabilities>2</p:Capabilities>
  <p:Capabilities>3</p:Capabilities>
  <p:Nested><p:SubKey>sub-val</p:SubKey></p:Nested>
  <p:Antecedent>
    <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
    <a:ReferenceParameters>
      <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>
      <w:SelectorSet><w:Selector Name="Name">RPCSS</w:Selector></w:SelectorSet>
    </a:ReferenceParameters>
  </p:Antecedent>
</p:Win32_Service>`

	inst, err := DecodeInstance([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if inst.Namespace != "root/cimv2" || inst.ClassName != "Win32_Service" {
		t.Fatalf("unexpected header: ns=%q cls=%q", inst.Namespace, inst.ClassName)
	}
	if inst.Properties["Name"].String() != "WinRM" {
		t.Fatalf("Name = %q", inst.Properties["Name"].String())
	}
	if pid, err := inst.Properties["ProcessId"].Uint64(); err != nil || pid != 1234 {
		t.Fatalf("ProcessId = %d, %v", pid, err)
	}
	if ec, err := inst.Properties["ExitCode"].Int64(); err != nil || ec != -1 {
		t.Fatalf("ExitCode = %d, %v", ec, err)
	}
	if ap, err := inst.Properties["AcceptPause"].Bool(); err != nil || ap {
		t.Fatalf("AcceptPause = %v, %v", ap, err)
	}
	if !inst.Properties["StartName"].IsNull {
		t.Fatalf("expected StartName to be null")
	}
	if dt, err := inst.Properties["InstallDate"].Time(); err != nil || !dt.Equal(time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)) {
		t.Fatalf("InstallDate = %v, %v", dt, err)
	}
	if dur, err := inst.Properties["Uptime"].Duration(); err != nil || dur != 90*time.Minute {
		t.Fatalf("Uptime = %v, %v", dur, err)
	}
	caps := inst.Properties["Capabilities"].Array
	if len(caps) != 3 || caps[0].Scalar != "1" || caps[2].Scalar != "3" {
		t.Fatalf("Capabilities = %+v", caps)
	}
	nested := inst.Properties["Nested"].Instance
	if nested == nil || nested.Properties["SubKey"].String() != "sub-val" {
		t.Fatalf("Nested = %+v", nested)
	}
	ant := inst.Properties["Antecedent"].Reference
	if ant == nil || len(ant.Selectors) != 1 || ant.Selectors[0].Value != "RPCSS" {
		t.Fatalf("Antecedent = %+v", ant)
	}

	// Round-trip via EncodeInstance -> DecodeInstance.
	encoded, err := EncodeInstance(inst)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := DecodeInstance(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if rt.ClassName != "Win32_Service" || rt.Properties["Name"].String() != "WinRM" || !rt.Properties["StartName"].IsNull {
		t.Fatalf("round-trip mismatch: %+v", rt)
	}
	if len(rt.Properties["Capabilities"].Array) != 3 {
		t.Fatalf("round-trip array len = %d", len(rt.Properties["Capabilities"].Array))
	}
	if rt.Properties["Antecedent"].Reference == nil || rt.Properties["Antecedent"].Reference.Selectors[0].Value != "RPCSS" {
		t.Fatalf("round-trip reference mismatch: %+v", rt.Properties["Antecedent"].Reference)
	}
}

func TestDecodeItemObjectAndEPR(t *testing.T) {
	itemXML := `<w:Item xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
                xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service">
  <p:Win32_Service><p:Name>WinRM</p:Name><p:State>Running</p:State></p:Win32_Service>
  <a:EndpointReference>
    <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
    <a:ReferenceParameters>
      <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>
      <w:SelectorSet><w:Selector Name="Name">WinRM</w:Selector></w:SelectorSet>
    </a:ReferenceParameters>
  </a:EndpointReference>
</w:Item>`

	inst, err := DecodeItem([]byte(itemXML))
	if err != nil {
		t.Fatal(err)
	}
	if inst.ClassName != "Win32_Service" || inst.Properties["Name"].String() != "WinRM" {
		t.Fatalf("unexpected item instance: %+v", inst)
	}
	if inst.EPR == nil || len(inst.EPR.Selectors) != 1 || inst.EPR.Selectors[0].Value != "WinRM" {
		t.Fatalf("unexpected item EPR: %+v", inst.EPR)
	}

	// Nesting depth guard.
	deep := strings.Repeat(`<p:A>`, maxInstanceDepth+2) + `leaf` + strings.Repeat(`</p:A>`, maxInstanceDepth+2)
	if _, err := DecodeInstance([]byte(deep)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected nesting depth error, got %v", err)
	}
}

func TestEncodeMethodInputAndDecodeMethodOutput(t *testing.T) {
	inXML, err := EncodeMethodInput("root/cimv2", "Win32_Process", "Create", map[string]any{
		"CommandLine":      "notepad.exe",
		"CurrentDirectory": nil,
		"Tags":             []string{"a", "b"},
		"Target": EndpointReference{
			ResourceURI: ResourceURI("root/cimv2", "Win32_Service"),
			Selectors:   []wsman.Selector{{Name: "Name", Value: "WinRM"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(inXML)
	for _, want := range []string{
		"Create_INPUT",
		"notepad.exe",
		`xsi:nil="true"`,
		">a</p:Tags>",
		">b</p:Tags>",
		"EndpointReference",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("method input missing %q:\n%s", want, s)
		}
	}
	parsedIn, err := DecodeInstance(inXML)
	if err != nil {
		t.Fatalf("DecodeInstance(inXML): %v", err)
	}
	if len(parsedIn.Properties["Tags"].Array) != 2 || parsedIn.Properties["Tags"].Array[1].Scalar != "b" {
		t.Fatalf("unexpected decoded Tags: %+v", parsedIn.Properties["Tags"])
	}

	outXML := `<p:Create_OUTPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process">
  <p:ProcessId>4321</p:ProcessId>
  <p:ReturnValue>0</p:ReturnValue>
</p:Create_OUTPUT>`

	retVal, outParams, err := DecodeMethodOutput([]byte(outXML))
	if err != nil {
		t.Fatal(err)
	}
	if retVal != "0" {
		t.Fatalf("ReturnValue = %q, want 0", retVal)
	}
	if _, hasRV := outParams["ReturnValue"]; hasRV {
		t.Fatal("ReturnValue should be separated from outParams")
	}
	if pid, err := outParams["ProcessId"].Uint64(); err != nil || pid != 4321 {
		t.Fatalf("ProcessId = %d, %v", pid, err)
	}
}

func FuzzDecodeInstance(f *testing.F) {
	f.Add([]byte(`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"><p:Name>WinRM</p:Name></p:Win32_Service>`))
	f.Add([]byte(`<w:Item><p:X><p:A>1</p:A></p:X></w:Item>`))
	f.Add([]byte(`<broken`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _ = DecodeInstance(raw)
		_, _ = DecodeItem(raw)
	})
}

func FuzzDecodeMethodOutput(f *testing.F) {
	f.Add([]byte(`<p:Create_OUTPUT><p:ReturnValue>0</p:ReturnValue><p:ProcessId>10</p:ProcessId></p:Create_OUTPUT>`))
	f.Add([]byte(`<broken`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _, _ = DecodeMethodOutput(raw)
	})
}
