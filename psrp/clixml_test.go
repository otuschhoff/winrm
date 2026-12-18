package psrp

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestCLIXMLStringEscaping(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "plain", input: "hello world", want: "hello world"},
		{name: "crlf", input: "a\r\nb", want: "a_x000D__x000A_b"},
		{name: "nul_and_tab", input: "x\x00\ty", want: "x_x0000__x0009_y"},
		{name: "literal_escape_seq", input: "foo_x000A_bar", want: "foo_x005F_x000A_bar"},
		{name: "surrogate_emoji", input: "hi 🚀!", want: "hi _xD83D__xDE80_!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := EncodeCLIXMLString(tc.input)
			if enc != tc.want {
				t.Fatalf("EncodeCLIXMLString(%q) = %q, want %q", tc.input, enc, tc.want)
			}
			dec := DecodeCLIXMLString(enc)
			if dec != tc.input {
				t.Fatalf("DecodeCLIXMLString(%q) = %q, want %q", enc, dec, tc.input)
			}
		})
	}
}

func TestCLIXMLMarshalAndDecodePrimitives(t *testing.T) {
	now := time.Date(2026, 12, 9, 14, 30, 0, 123000000, time.UTC)
	id := NewGUID()
	rawBytes := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	obj := &PSObject{
		TypeNames: []string{"System.Management.Automation.PSCustomObject", "System.Object"},
		ToString:  "custom-obj",
		Extended: map[string]any{
			"str":     "line1\r\nline2",
			"flag":    true,
			"byte":    byte(7),
			"i16":     int16(-12),
			"i32":     int32(42),
			"i64":     int64(9000000000),
			"u32":     uint32(99),
			"u64":     uint64(18000000000),
			"flt":     3.5,
			"dt":      now,
			"guid":    id,
			"bytes":   rawBytes,
			"ver":     PSVersion("2.3"),
			"sec":     SecureString{EncryptedBase64: "QUJD"},
			"nothing": nil,
		},
		List:       []any{"a", int32(2)},
		Dictionary: map[string]any{"k1": "v1", "k2": int32(2)},
	}

	encoded, err := MarshalCLIXML(obj)
	if err != nil {
		t.Fatal(err)
	}
	decodedAny, err := DecodeCLIXML(encoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded, ok := decodedAny.(*PSObject)
	if !ok {
		t.Fatalf("decoded = %T, want *PSObject", decodedAny)
	}
	if decoded.ToString != "custom-obj" || len(decoded.TypeNames) != 2 || decoded.TypeNames[0] != "System.Management.Automation.PSCustomObject" {
		t.Fatalf("header mismatch: %+v", decoded)
	}
	if decoded.StringProperty("str") != "line1\r\nline2" {
		t.Fatalf("str = %q", decoded.StringProperty("str"))
	}
	if v, ok := decoded.IntProperty("i32"); !ok || v != 42 {
		t.Fatalf("i32 = %d, %v", v, ok)
	}
	if decoded.Extended["flag"] != true || decoded.Extended["byte"] != byte(7) || decoded.Extended["i16"] != int16(-12) {
		t.Fatalf("scalar mismatch: %+v", decoded.Extended)
	}
	if decoded.Extended["guid"] != id || decoded.Extended["ver"] != PSVersion("2.3") {
		t.Fatalf("guid/ver mismatch: %+v", decoded.Extended)
	}
	if gotBytes, ok := decoded.Extended["bytes"].([]byte); !ok || !bytes.Equal(gotBytes, rawBytes) {
		t.Fatalf("bytes = %x, %v", gotBytes, ok)
	}
	if decoded.Extended["nothing"] != nil {
		t.Fatalf("nothing = %v, want nil", decoded.Extended["nothing"])
	}
	if gotDT, ok := decoded.Extended["dt"].(time.Time); !ok || !gotDT.Equal(now) {
		t.Fatalf("dt = %v, want %v", gotDT, now)
	}
	if len(decoded.List) != 2 || decoded.List[0] != "a" || decoded.List[1] != int32(2) {
		t.Fatalf("list = %+v", decoded.List)
	}
	if decoded.Dictionary["k1"] != "v1" || decoded.Dictionary["k2"] != int32(2) {
		t.Fatalf("dict = %+v", decoded.Dictionary)
	}
}

func TestCLIXMLRefAndTNRefAndDepthLimit(t *testing.T) {
	xmlWithRefs := `<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">
  <Obj RefId="0">
    <TN RefId="0"><T>My.Type</T><T>System.Object</T></TN>
    <ToString>first</ToString>
    <Props><S N="Name">alpha</S></Props>
  </Obj>
  <Obj RefId="1">
    <TNRef RefId="0"/>
    <MS><Ref N="Link" RefId="0"/></MS>
  </Obj>
</Objs>`

	val, err := DecodeCLIXML([]byte(xmlWithRefs))
	if err != nil {
		t.Fatal(err)
	}
	objs, ok := val.([]any)
	if !ok || len(objs) != 2 {
		t.Fatalf("decoded Objs = %T (%v)", val, val)
	}
	first := objs[0].(*PSObject)
	second := objs[1].(*PSObject)
	if len(second.TypeNames) != 2 || second.TypeNames[0] != "My.Type" {
		t.Fatalf("TNRef not resolved: %+v", second.TypeNames)
	}
	if linked, ok := second.Extended["Link"].(*PSObject); !ok || linked != first {
		t.Fatalf("RefId 0 not resolved to first object: %+v", second.Extended["Link"])
	}

	// Encoder deduplicates repeated/cyclic *PSObject references with <Ref RefId="..."/>.
	shared := &PSObject{ToString: "shared"}
	root := &PSObject{Extended: map[string]any{"A": shared, "B": shared}}
	root.Extended["Self"] = root
	encCyclic, err := MarshalCLIXML(root)
	if err != nil {
		t.Fatalf("MarshalCLIXML cyclic/shared failed: %v", err)
	}
	if !strings.Contains(string(encCyclic), `<Ref N="B" RefId=`) || !strings.Contains(string(encCyclic), `<Ref N="Self" RefId="0"/>`) {
		t.Fatalf("expected <Ref> deduplication in CLIXML:\n%s", string(encCyclic))
	}
	decCyclic, err := DecodeCLIXML(encCyclic)
	if err != nil {
		t.Fatalf("DecodeCLIXML cyclic/shared failed: %v", err)
	}
	decRoot := decCyclic.(*PSObject)
	if decRoot.Extended["Self"] != decRoot || decRoot.Extended["A"] != decRoot.Extended["B"] {
		t.Fatalf("cyclic/shared reference identity not preserved")
	}

	// Nesting depth guard.
	deep := strings.Repeat(`<Obj RefId="x"><LST>`, maxCLIXMLDepth+2) + `<S>leaf</S>` + strings.Repeat(`</LST></Obj>`, maxCLIXMLDepth+2)
	if _, err := DecodeCLIXML([]byte(deep)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected nesting depth error, got %v", err)
	}
}

func TestDecodeTypedRecords(t *testing.T) {
	errXML := `<Obj RefId="0">
  <MS>
    <Obj N="Exception" RefId="1">
      <TN RefId="0"><T>System.UnauthorizedAccessException</T></TN>
      <Props><S N="Message">Access is denied.</S></Props>
    </Obj>
    <S N="FullyQualifiedErrorId">UnauthorizedAccess,Get-Process</S>
    <S N="ErrorCategory_Activity">Get-Process</S>
    <S N="ErrorCategory_Reason">UnauthorizedAccessException</S>
    <S N="ErrorDetails_ScriptStackTrace">at &lt;ScriptBlock&gt;, &lt;No file&gt;: line 1</S>
  </MS>
</Obj>`
	errVal, err := DecodeCLIXML([]byte(errXML))
	if err != nil {
		t.Fatal(err)
	}
	rec := DecodeErrorRecord(errVal.(*PSObject))
	if rec.Message != "Access is denied." || rec.FullyQualifiedErrorID != "UnauthorizedAccess,Get-Process" || rec.ExceptionType != "System.UnauthorizedAccessException" {
		t.Fatalf("unexpected ErrorRecord: %+v", rec)
	}
	if !strings.Contains(rec.Error(), "Access is denied.") || !strings.Contains(rec.Error(), "UnauthorizedAccess,Get-Process") {
		t.Fatalf("Error() = %q", rec.Error())
	}

	progXML := `<Obj RefId="0"><MS><I32 N="ActivityId">1</I32><I32 N="ParentActivityId">-1</I32><S N="Activity">Copying</S><S N="StatusDescription">Halfway</S><I32 N="PercentComplete">50</I32><I32 N="SecondsRemaining">10</I32><S N="Type">Processing</S></MS></Obj>`
	progVal, err := DecodeCLIXML([]byte(progXML))
	if err != nil {
		t.Fatal(err)
	}
	prog := DecodeProgressRecord(progVal.(*PSObject))
	if prog.ActivityID != 1 || prog.PercentComplete != 50 || prog.Activity != "Copying" {
		t.Fatalf("unexpected ProgressRecord: %+v", prog)
	}

	infoXML := `<Obj RefId="0"><MS><S N="MessageData">hello info</S><S N="Source">script</S><Obj N="Tags" RefId="1"><LST><S>PSHOST</S></LST></Obj></MS></Obj>`
	infoVal, err := DecodeCLIXML([]byte(infoXML))
	if err != nil {
		t.Fatal(err)
	}
	info := DecodeInformationRecord(infoVal.(*PSObject))
	if info.Message != "hello info" || len(info.Tags) != 1 || info.Tags[0] != "PSHOST" {
		t.Fatalf("unexpected InformationRecord: %+v", info)
	}

	metaXML := `<Obj RefId="0"><MS><S N="Name">Get-Service</S><S N="CommandType">Cmdlet</S><Obj N="Parameters" RefId="1"><DCT><En><S N="Key">Name</S><Nil N="Value"/></En><En><S N="Key">ComputerName</S><Nil N="Value"/></En></DCT></Obj></MS></Obj>`
	metaVal, err := DecodeCLIXML([]byte(metaXML))
	if err != nil {
		t.Fatal(err)
	}
	meta := DecodeCommandMetadata(metaVal.(*PSObject))
	if meta.Name != "Get-Service" || len(meta.Parameters) != 2 || meta.Parameters[0] != "ComputerName" || meta.Parameters[1] != "Name" {
		t.Fatalf("unexpected CommandMetadata: %+v", meta)
	}

	if _, err := DecodeCLIXML([]byte(`<Objs><S>unterminated</S>`)); err == nil {
		t.Fatal("expected error for unterminated <Objs> wrapper")
	}
	if _, err := DecodeCLIXML([]byte(`<S>first</S><S>trailing</S>`)); err == nil {
		t.Fatal("expected error for trailing XML element")
	}
}

func TestDecodeCLIXMLWrappedPrimitiveObject(t *testing.T) {
	// Matches Get-Content output: <Obj> wrapping a primitive <S> with NoteProperties in <MS>.
	raw := `<Obj RefId="0"><S>[Administrator]</S><MS><S N="PSChildName">users.ini</S><I64 N="ReadCount">1</I64></MS></Obj>`
	val, err := DecodeCLIXML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeCLIXML: %v", err)
	}
	obj, ok := val.(*PSObject)
	if !ok || obj == nil {
		t.Fatalf("expected *PSObject, got %T", val)
	}
	if obj.Value != "[Administrator]" {
		t.Fatalf("obj.Value = %#v, want %q", obj.Value, "[Administrator]")
	}
	if got := obj.StringProperty("PSChildName"); got != "users.ini" {
		t.Fatalf("PSChildName = %q, want users.ini", got)
	}

	// Empty line from Get-Content must preserve non-nil empty string "".
	emptyRaw := `<Obj RefId="1"><S></S><MS><I64 N="ReadCount">2</I64></MS></Obj>`
	emptyVal, err := DecodeCLIXML([]byte(emptyRaw))
	if err != nil {
		t.Fatalf("DecodeCLIXML empty line: %v", err)
	}
	emptyObj, ok := emptyVal.(*PSObject)
	if !ok || emptyObj == nil || emptyObj.Value != "" {
		t.Fatalf("emptyObj.Value = %#v, want empty string", emptyObj)
	}
}

func FuzzDecodeCLIXML(f *testing.F) {
	f.Add([]byte(`<S>hello_x000D__x000A_</S>`))
	f.Add([]byte(`<Obj RefId="0"><MS><I32 N="A">1</I32><Ref N="Self" RefId="0"/></MS></Obj>`))
	f.Add([]byte(`<not-closed`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _ = DecodeCLIXML(raw)
	})
}

func BenchmarkMarshalDecodeCLIXML(b *testing.B) {
	obj := &PSObject{
		TypeNames: []string{"System.Management.Automation.PSCustomObject", "System.Object"},
		ToString:  "WinRM",
		Extended: map[string]any{
			"Name":        "WinRM",
			"DisplayName": "Windows Remote Management (WS-Management)",
			"State":       "Running",
			"ProcessId":   int32(1234),
			"AcceptPause": false,
			"Tags":        []any{"core", "remoting", "kerberos"},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		raw, err := MarshalCLIXML(obj)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := DecodeCLIXML(raw); err != nil {
			b.Fatal(err)
		}
	}
}
