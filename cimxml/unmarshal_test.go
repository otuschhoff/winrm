package cimxml

import (
	"testing"
	"time"
)

type baseServiceFields struct {
	Name  string `cim:"Name"`
	State string // matched case-insensitively
}

type nestedInfo struct {
	SubKey string `cim:"SubKey"`
}

type win32ServiceModel struct {
	baseServiceFields
	PID          uint32             `cim:"ProcessId"`
	ExitCode     int32              `cim:"ExitCode"`
	AcceptPause  bool               `cim:"AcceptPause"`
	LoadPct      float64            `cim:"LoadPct"`
	StartName    *string            `cim:"StartName"`
	DisplayName  *string            `cim:"DisplayName"`
	InstallDate  time.Time          `cim:"InstallDate"`
	Uptime       time.Duration      `cim:"Uptime"`
	Capabilities []uint16           `cim:"Capabilities"`
	SingleTag    []string           `cim:"SingleTag"`
	Nested       nestedInfo         `cim:"Nested"`
	NestedPtr    *nestedInfo        `cim:"Nested"`
	Antecedent   *EndpointReference `cim:"Antecedent"`
	RawState     Value              `cim:"State"`
	Skipped      string             `cim:"-"`
	unexported   string
}

func TestInstanceUnmarshalStruct(t *testing.T) {
	sample := `<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"
                 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                 xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common"
                 xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                 xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <p:Name>WinRM</p:Name>
  <p:state>Running</p:state>
  <p:ProcessId>1234</p:ProcessId>
  <p:ExitCode>-7</p:ExitCode>
  <p:AcceptPause>true</p:AcceptPause>
  <p:LoadPct>12.5</p:LoadPct>
  <p:StartName xsi:nil="true"/>
  <p:DisplayName>Windows Remote Management</p:DisplayName>
  <p:InstallDate><cim:Datetime>20261209113000.000000+060</cim:Datetime></p:InstallDate>
  <p:Uptime><cim:Interval>PT2H15M</cim:Interval></p:Uptime>
  <p:Capabilities>1</p:Capabilities>
  <p:Capabilities>4</p:Capabilities>
  <p:SingleTag>solo</p:SingleTag>
  <p:Nested><p:SubKey>sub-val</p:SubKey></p:Nested>
  <p:Antecedent>
    <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
    <a:ReferenceParameters>
      <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>
      <w:SelectorSet><w:Selector Name="Name">RPCSS</w:Selector></w:SelectorSet>
    </a:ReferenceParameters>
  </p:Antecedent>
  <p:Skipped>should-not-set</p:Skipped>
</p:Win32_Service>`

	inst, err := DecodeInstance([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}

	preSet := "existing"
	dst := win32ServiceModel{
		StartName:  &preSet,
		Skipped:    "keep",
		unexported: "private",
	}
	if err := inst.Unmarshal(&dst); err != nil {
		t.Fatal(err)
	}

	if dst.Name != "WinRM" || dst.State != "Running" || dst.PID != 1234 || dst.ExitCode != -7 || !dst.AcceptPause || dst.LoadPct != 12.5 {
		t.Fatalf("scalar fields mismatch: %+v", dst)
	}
	if dst.StartName != nil {
		t.Fatalf("expected nil StartName for xsi:nil, got %q", *dst.StartName)
	}
	if dst.DisplayName == nil || *dst.DisplayName != "Windows Remote Management" {
		t.Fatalf("unexpected DisplayName: %v", dst.DisplayName)
	}
	wantTime := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	if !dst.InstallDate.Equal(wantTime) {
		t.Fatalf("InstallDate = %v, want %v", dst.InstallDate, wantTime)
	}
	if dst.Uptime != 2*time.Hour+15*time.Minute {
		t.Fatalf("Uptime = %v", dst.Uptime)
	}
	if len(dst.Capabilities) != 2 || dst.Capabilities[0] != 1 || dst.Capabilities[1] != 4 {
		t.Fatalf("Capabilities = %v", dst.Capabilities)
	}
	if len(dst.SingleTag) != 1 || dst.SingleTag[0] != "solo" {
		t.Fatalf("SingleTag = %v", dst.SingleTag)
	}
	if dst.Nested.SubKey != "sub-val" || dst.NestedPtr == nil || dst.NestedPtr.SubKey != "sub-val" {
		t.Fatalf("Nested mismatch: %+v / %+v", dst.Nested, dst.NestedPtr)
	}
	if dst.Antecedent == nil || len(dst.Antecedent.Selectors) != 1 || dst.Antecedent.Selectors[0].Value != "RPCSS" {
		t.Fatalf("Antecedent mismatch: %+v", dst.Antecedent)
	}
	if dst.RawState.String() != "Running" {
		t.Fatalf("RawState = %+v", dst.RawState)
	}
	if dst.Skipped != "keep" || dst.unexported != "private" {
		t.Fatalf("skipped/unexported mutated: %q / %q", dst.Skipped, dst.unexported)
	}
}

func TestInstanceUnmarshalErrors(t *testing.T) {
	var nilInst *Instance
	if err := nilInst.Unmarshal(&win32ServiceModel{}); err == nil {
		t.Fatal("expected error for nil Instance")
	}

	inst := &Instance{
		ClassName: "Test",
		Properties: map[string]Value{
			"Num":    {Scalar: "not-a-number"},
			"Flag":   {Scalar: "maybe"},
			"When":   {Scalar: "not-a-date"},
			"Nested": {Scalar: "scalar-not-instance"},
		},
	}

	if err := inst.Unmarshal(nil); err == nil {
		t.Fatal("expected error for nil dst")
	}
	if err := inst.Unmarshal(win32ServiceModel{}); err == nil {
		t.Fatal("expected error for non-pointer dst")
	}
	var x int
	if err := inst.Unmarshal(&x); err == nil {
		t.Fatal("expected error for pointer to non-struct")
	}

	type badNum struct{ Num uint32 }
	if err := inst.Unmarshal(&badNum{}); err == nil {
		t.Fatal("expected error for invalid uint32")
	}
	type badBool struct{ Flag bool }
	if err := inst.Unmarshal(&badBool{}); err == nil {
		t.Fatal("expected error for invalid bool")
	}
	type badTime struct{ When time.Time }
	if err := inst.Unmarshal(&badTime{}); err == nil {
		t.Fatal("expected error for invalid time")
	}
	type badNested struct{ Nested nestedInfo }
	if err := inst.Unmarshal(&badNested{}); err == nil {
		t.Fatal("expected error for scalar assigned to struct")
	}
}

func TestUnmarshalSkipsUnmatchedAnonymousPointerAndValidatesIntervals(t *testing.T) {
	type embedded struct {
		OnlyInEmbedded string `cim:"OnlyInEmbedded"`
	}
	type target struct {
		*embedded
		Name string `cim:"Name"`
	}
	inst := &Instance{
		Properties: map[string]Value{"Name": {Scalar: "WinRM"}},
	}
	var dst target
	if err := inst.Unmarshal(&dst); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if dst.embedded != nil {
		t.Fatal("expected unmatched anonymous pointer field to remain nil")
	}

	for _, bad := range []string{"PTNaNS", "PTInfS", "P+InfD", "99999999235959.000000:000"} {
		if _, err := ParseCIMInterval(bad); err == nil {
			t.Fatalf("ParseCIMInterval(%q) should fail", bad)
		}
	}
	if _, err := EncodeMethodInput("root/cimv2", "Win32_Service", "Bad Method", nil); err == nil {
		t.Fatal("EncodeMethodInput should reject invalid method identifier")
	}
}
