package psrp

import (
	"bytes"
	"strings"
	"testing"
)

func TestGUIDDotNetRoundTrip(t *testing.T) {
	// Well-known RFC 4122 / .NET Guid vector:
	// 01020304-0506-0708-090a-0b0c0d0e0f10
	// .NET ToByteArray(): 04 03 02 01  06 05  08 07  09 0a 0b 0c 0d 0e 0f 10
	g, err := ParseGUID("{01020304-0506-0708-090A-0B0C0D0E0F10}")
	if err != nil {
		t.Fatal(err)
	}
	if g.String() != "01020304-0506-0708-090a-0b0c0d0e0f10" {
		t.Fatalf("String() = %q", g.String())
	}
	wantDotNet := [16]byte{
		0x04, 0x03, 0x02, 0x01,
		0x06, 0x05,
		0x08, 0x07,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	}
	gotDotNet := g.MarshalDotNet()
	if gotDotNet != wantDotNet {
		t.Fatalf("MarshalDotNet() = %x, want %x", gotDotNet, wantDotNet)
	}
	decoded, err := UnmarshalDotNetGUID(gotDotNet[:])
	if err != nil {
		t.Fatal(err)
	}
	if decoded != g {
		t.Fatalf("UnmarshalDotNetGUID() = %s, want %s", decoded, g)
	}

	// Prefix "uuid:" support and NewGUID uniqueness.
	g2, err := ParseGUID("uuid:" + g.String())
	if err != nil || g2 != g {
		t.Fatalf("ParseGUID(uuid:...) = %s, %v", g2, err)
	}
	if !ZeroGUID.IsZero() {
		t.Fatal("ZeroGUID.IsZero() = false")
	}
	randGUID := NewGUID()
	if randGUID.IsZero() || randGUID[6]>>4 != 4 || randGUID[8]>>6 != 2 {
		t.Fatalf("NewGUID() invalid RFC 4122 v4: %s", randGUID)
	}

	// Error cases.
	for _, bad := range []string{"", "not-a-guid", "01020304-0506-0708-090a-0b0c0d0e0fZZ"} {
		if _, err := ParseGUID(bad); err == nil {
			t.Fatalf("ParseGUID(%q) succeeded, want error", bad)
		}
	}
	if _, err := UnmarshalDotNetGUID([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short .NET GUID buffer")
	}
}

func TestFragmenterAndDefragmenterRoundTrip(t *testing.T) {
	f := NewFragmenter(10)
	d := NewDefragmenter(1024)

	// Empty payload -> single fragment with Start|End.
	emptyFrags, err := f.Fragment(nil)
	if err != nil || len(emptyFrags) != 1 {
		t.Fatalf("empty Fragment() = %d frags, %v", len(emptyFrags), err)
	}
	msgs, err := d.Add(emptyFrags[0])
	if err != nil || len(msgs) != 1 || len(msgs[0]) != 0 {
		t.Fatalf("empty Defragment() = %d msgs, %v", len(msgs), err)
	}

	// Multi-fragment payload interleaved with another object.
	payloadA := []byte("abcdefghijklmnopqrstuvwxyz0123456789")
	payloadB := []byte("SECOND-MESSAGE-PAYLOAD")
	fragsA, err := f.Fragment(payloadA)
	if err != nil || len(fragsA) != 4 {
		t.Fatalf("fragsA = %d, %v; want 4", len(fragsA), err)
	}
	fragsB, err := f.Fragment(payloadB)
	if err != nil || len(fragsB) != 3 {
		t.Fatalf("fragsB = %d, %v; want 3", len(fragsB), err)
	}

	// Interleave fragments into concatenated chunks.
	wire1 := make([]byte, 0, len(fragsA[0])+len(fragsB[0])+len(fragsA[1])+len(fragsB[1]))
	wire1 = append(wire1, fragsA[0]...)
	wire1 = append(wire1, fragsB[0]...)
	wire1 = append(wire1, fragsA[1]...)
	wire1 = append(wire1, fragsB[1]...)
	out1, err := d.Add(wire1)
	if err != nil || len(out1) != 0 {
		t.Fatalf("partial Add() = %d msgs, %v", len(out1), err)
	}

	wire2 := make([]byte, 0, len(fragsB[2])+len(fragsA[2])+len(fragsA[3]))
	wire2 = append(wire2, fragsB[2]...)
	wire2 = append(wire2, fragsA[2]...)
	wire2 = append(wire2, fragsA[3]...)
	out2, err := d.Add(wire2)
	if err != nil || len(out2) != 2 {
		t.Fatalf("final Add() = %d msgs, %v", len(out2), err)
	}
	if !bytes.Equal(out2[0], payloadB) || !bytes.Equal(out2[1], payloadA) {
		t.Fatalf("reassembled = (%q, %q), want (%q, %q)", out2[0], out2[1], payloadB, payloadA)
	}
}

func TestDefragmenterValidationAndLimits(t *testing.T) {
	f := NewFragmenter(8)
	frags, err := f.Fragment([]byte("0123456789abcdef"))
	if err != nil || len(frags) != 2 {
		t.Fatalf("Fragment() = %d, %v", len(frags), err)
	}

	// Out-of-order (continuation before start).
	d := NewDefragmenter(1024)
	if _, err := d.Add(frags[1]); err == nil || !strings.Contains(err.Error(), "unknown object") {
		t.Fatalf("expected unknown object error, got %v", err)
	}

	// Duplicate start fragment.
	d = NewDefragmenter(1024)
	if _, err := d.Add(frags[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add(frags[0]); err == nil || !strings.Contains(err.Error(), "duplicate start") {
		t.Fatalf("expected duplicate start error, got %v", err)
	}

	// Oversize message cap.
	d = NewDefragmenter(10)
	if _, err := d.Add(frags[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add(frags[1]); err == nil || !strings.Contains(err.Error(), "max message size") {
		t.Fatalf("expected max message size error, got %v", err)
	}

	// Invalid reserved flags.
	badFlag, err := (Fragment{ObjectID: 1, FragmentID: 0, Flags: 0x80, Blob: []byte("x")}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDefragmenter(1024).Add(badFlag); err == nil || !strings.Contains(err.Error(), "invalid PSRP fragment flags") {
		t.Fatalf("expected invalid flags error, got %v", err)
	}

	// Truncated header and truncated blob.
	if _, err := NewDefragmenter(1024).Add([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected truncated header error")
	}
	if _, err := NewDefragmenter(1024).Add(frags[0][:len(frags[0])-1]); err == nil {
		t.Fatal("expected truncated blob error")
	}
}

func TestMessageMarshalAndDecode(t *testing.T) {
	rpID := NewGUID()
	plID := NewGUID()
	clixml := []byte(`<Obj RefId="0"><MS><S N="Name">WinRM</S></MS></Obj>`)

	msg := Message{
		Destination:    DestinationServer,
		Type:           MessageCreatePipeline,
		RunspacePoolID: rpID,
		PipelineID:     plID,
		Data:           clixml,
	}
	wire, err := msg.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != MessageHeaderLength+len(clixml) {
		t.Fatalf("wire length = %d, want %d", len(wire), MessageHeaderLength+len(clixml))
	}

	decoded, err := DecodeMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Destination != DestinationServer || decoded.Type != MessageCreatePipeline ||
		decoded.RunspacePoolID != rpID || decoded.PipelineID != plID || !bytes.Equal(decoded.Data, clixml) {
		t.Fatalf("decoded mismatch: %+v", decoded)
	}

	// UTF-8 BOM stripped on decode.
	withBOM := append(append([]byte(nil), wire[:MessageHeaderLength]...), 0xEF, 0xBB, 0xBF)
	withBOM = append(withBOM, clixml...)
	decodedBOM, err := DecodeMessage(withBOM)
	if err != nil || !bytes.Equal(decodedBOM.Data, clixml) {
		t.Fatalf("BOM decode = %q, %v; want %q", decodedBOM.Data, err, clixml)
	}

	// End-to-end Message -> Fragment -> Defragment -> DecodeMessage.
	f := NewFragmenter(16)
	d := NewDefragmenter(1024)
	frags, err := f.Fragment(wire)
	if err != nil {
		t.Fatal(err)
	}
	var joined []byte
	for _, fr := range frags {
		joined = append(joined, fr...)
	}
	reassembled, err := d.Add(joined)
	if err != nil || len(reassembled) != 1 {
		t.Fatalf("reassembled = %d, %v", len(reassembled), err)
	}
	finalMsg, err := DecodeMessage(reassembled[0])
	if err != nil || finalMsg.RunspacePoolID != rpID || !bytes.Equal(finalMsg.Data, clixml) {
		t.Fatalf("finalMsg = %+v, %v", finalMsg, err)
	}

	// Invalid destination / type / truncated errors.
	if _, err := (Message{Destination: 99, Type: MessageSessionCapability}).MarshalBinary(); err == nil {
		t.Fatal("expected invalid destination error")
	}
	if _, err := (Message{Destination: DestinationClient}).MarshalBinary(); err == nil {
		t.Fatal("expected missing type error")
	}
	if _, err := DecodeMessage(make([]byte, 10)); err == nil {
		t.Fatal("expected truncated message error")
	}
}

func FuzzDefragment(f *testing.F) {
	frag, _ := NewFragmenter(8).Fragment([]byte("hello world from psrp"))
	var seed []byte
	for _, fr := range frag {
		seed = append(seed, fr...)
	}
	f.Add(seed)
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<18 {
			t.Skip()
		}
		_, _ = NewDefragmenter(64 << 10).Add(data)
	})
}

func FuzzDecodePSRPMessage(f *testing.F) {
	wire, _ := (Message{
		Destination:    DestinationClient,
		Type:           MessageSessionCapability,
		RunspacePoolID: NewGUID(),
		Data:           []byte("<Obj/>"),
	}).MarshalBinary()
	f.Add(wire)
	f.Add([]byte{1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<18 {
			t.Skip()
		}
		_, _ = DecodeMessage(raw)
	})
}
