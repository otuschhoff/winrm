package eventing

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func TestBuildQueryList(t *testing.T) {
	if _, err := BuildQueryList(nil); err == nil {
		t.Fatal("expected error for empty query list")
	}
	if _, err := BuildQueryList([]Query{{Path: "   "}}); err == nil {
		t.Fatal("expected error for empty query Path")
	}

	got, err := BuildQueryList([]Query{
		{
			Path:     "Security",
			Select:   []string{"*[System[(EventID=4624 or EventID=4625) and Level<=3]]"},
			Suppress: []string{"*[EventData[Data[@Name='TargetUserName']='ANONYMOUS LOGON']]"},
		},
		{
			Path: "Microsoft-Windows-WinRM/Operational",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify well-formed XML and expected escaping.
	var parsed any
	if unmarshalErr := xml.Unmarshal([]byte(got), &parsed); unmarshalErr != nil {
		t.Fatalf("BuildQueryList produced invalid XML: %v\n%s", unmarshalErr, got)
	}
	for _, want := range []string{
		`<QueryList>`,
		`<Query Id="0" Path="Security">`,
		`Level&lt;=3`,
		`<Suppress Path="Security">`,
		`<Query Id="1" Path="Microsoft-Windows-WinRM/Operational">`,
		`<Select Path="Microsoft-Windows-WinRM/Operational">*</Select>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("QueryList missing %q:\n%s", want, got)
		}
	}
}

func TestParseEventXMLRenderedAndRaw(t *testing.T) {
	sample := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-12-09T14:30:00.1234567Z"/>
    <EventRecordID>98765</EventRecordID>
    <Channel>Security</Channel>
    <Computer>DC01.contoso.local</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="LogonType">3</Data>
    <Data>unnamed-value</Data>
  </EventData>
  <RenderingInfo Culture="en-US">
    <Message>An account was successfully logged on.</Message>
    <Level>Information</Level>
    <Task>Logon</Task>
    <Opcode>Info</Opcode>
    <Channel>Security</Channel>
    <Provider>Microsoft Windows security auditing.</Provider>
    <Keywords>
      <Keyword>Audit Success</Keyword>
    </Keywords>
  </RenderingInfo>
</Event>`

	ev, err := ParseEventXML([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if ev.System.ProviderName != "Microsoft-Windows-Security-Auditing" ||
		ev.System.EventID != 4624 ||
		ev.System.Version != 2 ||
		ev.System.Task != 12544 ||
		ev.System.EventRecordID != 98765 ||
		ev.System.Channel != "Security" ||
		ev.System.Computer != "DC01.contoso.local" ||
		ev.System.SecurityUserID != "S-1-5-18" {
		t.Fatalf("unexpected System: %+v", ev.System)
	}
	wantTime := time.Date(2026, 12, 9, 14, 30, 0, 123456700, time.UTC)
	if !ev.System.TimeCreated.Equal(wantTime) {
		t.Fatalf("TimeCreated = %v, want %v", ev.System.TimeCreated, wantTime)
	}
	m := ev.EventData.Map()
	if m["TargetUserName"] != "alice" || m["LogonType"] != "3" || m["2"] != "unnamed-value" {
		t.Fatalf("unexpected EventData map: %+v", m)
	}
	if ev.RenderingInfo == nil ||
		ev.RenderingInfo.Culture != "en-US" ||
		ev.RenderingInfo.Message != "An account was successfully logged on." ||
		len(ev.RenderingInfo.Keywords) != 1 || ev.RenderingInfo.Keywords[0] != "Audit Success" {
		t.Fatalf("unexpected RenderingInfo: %+v", ev.RenderingInfo)
	}
	if len(ev.RawXML) == 0 {
		t.Fatal("expected RawXML to be preserved")
	}

	// Verify escaped wrapper form (as returned in some WS-Man Pull responses).
	var escaped strings.Builder
	escaped.WriteString(`<s:String xmlns:s="http://www.w3.org/2003/05/soap-envelope">`)
	_ = xml.EscapeText(&escaped, []byte(sample))
	escaped.WriteString(`</s:String>`)

	ev2, err := ParseEventXML([]byte(escaped.String()))
	if err != nil {
		t.Fatalf("ParseEventXML on escaped wrapper failed: %v", err)
	}
	if ev2.System.EventID != 4624 || ev2.System.EventRecordID != 98765 {
		t.Fatalf("unexpected wrapped event: %+v", ev2.System)
	}
}

func TestParseEventXMLUserDataAndErrors(t *testing.T) {
	userDataEvent := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>100</EventID>
    <TimeCreated SystemTime="2026-12-09T14:30:00.5"/>
    <EventRecordID>42</EventRecordID>
    <Channel>Application</Channel>
  </System>
  <UserData><CustomPayload xmlns="urn:custom"><Key>Val</Key></CustomPayload></UserData>
</Event>`

	ev, err := ParseEventXML([]byte(userDataEvent))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ev.UserData), "<Key>Val</Key>") {
		t.Fatalf("UserData = %q", string(ev.UserData))
	}

	// Malformed XML error should include EventRecordID when sniffable.
	malformed := `<Event><System><EventRecordID>777</EventRecordID></System><Broken>`
	if _, err := ParseEventXML([]byte(malformed)); err == nil || !strings.Contains(err.Error(), "777") {
		t.Fatalf("expected error referencing EventRecordID 777, got %v", err)
	}

	// Invalid numeric field should include EventRecordID.
	badID := `<Event><System><EventRecordID>888</EventRecordID><EventID>not-a-num</EventID></System></Event>`
	if _, err := ParseEventXML([]byte(badID)); err == nil || !strings.Contains(err.Error(), "888") {
		t.Fatalf("expected error referencing EventRecordID 888, got %v", err)
	}
}

func TestParseAndExtractBookmark(t *testing.T) {
	wrapped := `<w:Bookmark xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><BookmarkList><Bookmark Channel="Security" RecordId="1050" IsCurrent="true"/><Bookmark Channel="System" RecordId="220"/></BookmarkList></w:Bookmark>`

	bl, err := ParseBookmark(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if len(bl.Entries) != 2 {
		t.Fatalf("expected 2 bookmark entries, got %d", len(bl.Entries))
	}
	if bl.Entries[0].Channel != "Security" || bl.Entries[0].RecordID != 1050 || !bl.Entries[0].IsCurrent {
		t.Fatalf("unexpected entry[0]: %+v", bl.Entries[0])
	}
	if bl.Entries[1].Channel != "System" || bl.Entries[1].RecordID != 220 || bl.Entries[1].IsCurrent {
		t.Fatalf("unexpected entry[1]: %+v", bl.Entries[1])
	}
	if !strings.HasPrefix(bl.RawXML, "<BookmarkList>") || !strings.HasSuffix(bl.RawXML, "</BookmarkList>") {
		t.Fatalf("unexpected canonical RawXML: %q", bl.RawXML)
	}

	// Missing BookmarkList returns ("", nil) from ExtractBookmarkFromXML, error from ParseBookmark.
	empty, err := ExtractBookmarkFromXML([]byte(`<n:PullResponse/>`))
	if err != nil || empty != "" {
		t.Fatalf("expected empty bookmark with nil err, got %q, %v", empty, err)
	}
	if _, err := ParseBookmark(`<w:Bookmark/>`); err == nil {
		t.Fatal("expected error when BookmarkList is absent")
	}
}

func FuzzParseEventXML(f *testing.F) {
	f.Add([]byte(`<Event><System><EventID>4624</EventID><EventRecordID>1</EventRecordID></System></Event>`))
	f.Add([]byte(`<s:String>&lt;Event&gt;&lt;System&gt;&lt;EventID&gt;1&lt;/EventID&gt;&lt;/System&gt;&lt;/Event&gt;</s:String>`))
	f.Add([]byte(`<broken`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _ = ParseEventXML(raw)
	})
}

func FuzzParseBookmark(f *testing.F) {
	f.Add(`<BookmarkList><Bookmark Channel="Security" RecordId="1" IsCurrent="true"/></BookmarkList>`)
	f.Add(`<w:Bookmark><BookmarkList/></w:Bookmark>`)
	f.Add(`<broken`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		_, _ = ParseBookmark(raw)
	})
}

func BenchmarkParseEventXML(b *testing.B) {
	sample := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-12-09T14:30:00.1234567Z"/>
    <EventRecordID>98765</EventRecordID>
    <Channel>Security</Channel>
    <Computer>DC01.contoso.local</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="LogonType">3</Data>
  </EventData>
  <RenderingInfo Culture="en-US">
    <Message>An account was successfully logged on.</Message>
    <Level>Information</Level>
  </RenderingInfo>
</Event>`)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := ParseEventXML(sample); err != nil {
			b.Fatal(err)
		}
	}
}
