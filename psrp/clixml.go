package psrp

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// CLIXMLNamespace is the standard MS-PSRP CLIXML namespace URI.
	CLIXMLNamespace = "http://schemas.microsoft.com/powershell/2004/04"

	maxCLIXMLDepth        = 64
	maxCLIXMLRefTable     = 65536
	clixmlEscapeSeqLen    = 7  // length of "_xHHHH_"
	clixmlSurrogateSeqLen = 14 // length of "_xHHHH__xLLLL_"
	asciiControlLimit     = 0x20
	bmpMaxRune            = 0xFFFF
	psrpBufInitCap        = 512
	pooledBufMaxCap       = 64 << 10
)

var psrpBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, psrpBufInitCap))
	},
}

func getPSRPBuf() *bytes.Buffer {
	buf, ok := psrpBufPool.Get().(*bytes.Buffer)
	if !ok || buf == nil {
		return bytes.NewBuffer(make([]byte, 0, psrpBufInitCap))
	}
	buf.Reset()
	return buf
}

func putPSRPBuf(buf *bytes.Buffer) {
	if buf.Cap() <= pooledBufMaxCap {
		psrpBufPool.Put(buf)
	}
}

// SecureString represents an encrypted CLIXML <SS> value (base64-encoded ciphertext).
type SecureString struct {
	EncryptedBase64 string
}

// PSVersion represents a CLIXML <Version> element (e.g. "2.3", "5.1.14393").
type PSVersion string

// PSObject represents a decoded CLIXML <Obj> element with its type hierarchy,
// string representation, adapted properties (<Props>), extended properties (<MS>),
// list elements (<LST>), and dictionary entries (<DCT>).
type PSObject struct {
	TypeNames  []string
	ToString   string
	Value      any
	Props      map[string]any
	Extended   map[string]any
	List       []any
	Dictionary map[string]any
}

// Property looks up name in Extended (<MS>) first, then Props (<Props>).
func (o *PSObject) Property(name string) (any, bool) {
	if o == nil {
		return nil, false
	}
	if v, ok := o.Extended[name]; ok {
		return v, true
	}
	if v, ok := o.Props[name]; ok {
		return v, true
	}
	return nil, false
}

// StringProperty returns the string value of property name, if present.
func (o *PSObject) StringProperty(name string) string {
	v, ok := o.Property(name)
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case *PSObject:
		if t.ToString != "" {
			return t.ToString
		}
		return ""
	case fmt.Stringer:
		return t.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

// IntProperty returns an int64 property value if present and numeric.
func (o *PSObject) IntProperty(name string) (int64, bool) {
	v, ok := o.Property(name)
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	default:
		return 0, false
	}
}

// EncodeCLIXMLString escapes control characters and invalid XML runes using the
// MS-PSRP _xHHHH_ convention (and escapes literal "_xHHHH_" sequences).
func EncodeCLIXMLString(s string) string {
	// Fast path: return s directly when no rune or literal _xHHHH_ sequence needs escaping.
	needsEscape := false
	for i := 0; i < len(s); {
		if s[i] == '_' && isCLIXMLEscapeSeq(s[i:]) {
			needsEscape = true
			break
		}
		r, width := utf8.DecodeRuneInString(s[i:])
		if needsCLIXMLEscape(r) {
			needsEscape = true
			break
		}
		i += width
	}
	if !needsEscape {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + clixmlEscapeSeqLen)
	for i := 0; i < len(s); {
		if s[i] == '_' && isCLIXMLEscapeSeq(s[i:]) {
			b.WriteString("_x005F_")
			i++
			continue
		}
		r, width := utf8.DecodeRuneInString(s[i:])
		if needsCLIXMLEscape(r) {
			writeCLIXMLEscapedRune(&b, r)
		} else {
			b.WriteRune(r)
		}
		i += width
	}
	return b.String()
}

// DecodeCLIXMLString decodes MS-PSRP _xHHHH_ escape sequences back into UTF-8.
func DecodeCLIXMLString(s string) string {
	if !strings.Contains(s, "_x") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if r, consumed, ok := decodeCLIXMLEscapeAt(s[i:]); ok {
			b.WriteRune(r)
			i += consumed
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func decodeCLIXMLEscapeAt(s string) (rune, int, bool) {
	if !isCLIXMLEscapeSeq(s) {
		return 0, 0, false
	}
	code, err := strconv.ParseUint(s[2:6], 16, 16)
	if err != nil {
		return 0, 0, false
	}
	r := rune(code)
	if utf16.IsSurrogate(r) && len(s) >= clixmlSurrogateSeqLen && isCLIXMLEscapeSeq(s[clixmlEscapeSeqLen:]) {
		if low, lowErr := strconv.ParseUint(s[9:13], 16, 16); lowErr == nil {
			return utf16.DecodeRune(r, rune(low)), clixmlSurrogateSeqLen, true
		}
	}
	return r, clixmlEscapeSeqLen, true
}

func isCLIXMLEscapeSeq(s string) bool {
	if len(s) < clixmlEscapeSeqLen || s[0] != '_' || s[1] != 'x' || s[6] != '_' {
		return false
	}
	for i := 2; i < 6; i++ {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func needsCLIXMLEscape(r rune) bool {
	if r < asciiControlLimit {
		return true
	}
	if r == 0x7F || (r >= 0x80 && r <= 0x9F) || r > bmpMaxRune {
		return true
	}
	return false
}

const hexUpperDigits = "0123456789ABCDEF"

func writeCLIXMLCodeUnit(b *strings.Builder, u uint16) {
	var seq [clixmlEscapeSeqLen]byte
	seq[0] = '_'
	seq[1] = 'x'
	seq[2] = hexUpperDigits[(u>>12)&0xF]
	seq[3] = hexUpperDigits[(u>>8)&0xF]
	seq[4] = hexUpperDigits[(u>>4)&0xF]
	seq[5] = hexUpperDigits[u&0xF]
	seq[6] = '_'
	b.Write(seq[:])
}

func writeCLIXMLEscapedRune(b *strings.Builder, r rune) {
	if r <= bmpMaxRune {
		writeCLIXMLCodeUnit(b, uint16(r)) //nolint:gosec // Bounded by r <= bmpMaxRune (0xFFFF).
		return
	}
	r1, r2 := utf16.EncodeRune(r)
	writeCLIXMLCodeUnit(b, uint16(r1)) //nolint:gosec // UTF-16 surrogate fits in uint16.
	writeCLIXMLCodeUnit(b, uint16(r2)) //nolint:gosec // UTF-16 surrogate fits in uint16.
}

// MarshalCLIXML encodes a Go value into a single CLIXML XML element (without
// the outer <Objs> wrapper, matching MS-PSRP message Data payloads).
func MarshalCLIXML(value any) ([]byte, error) {
	buf := getPSRPBuf()
	defer putPSRPBuf(buf)

	enc := clixmlEncoder{
		w:    buf,
		seen: make(map[*PSObject]int),
	}
	if err := enc.encodeValue("", value, 0); err != nil {
		return nil, err
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	return out, nil
}

type clixmlEncoder struct {
	w        *bytes.Buffer
	nextID   int
	nextTNID int
	seen     map[*PSObject]int
}

func (e *clixmlEncoder) encodeValue(name string, value any, depth int) error {
	if depth > maxCLIXMLDepth {
		return fmt.Errorf("CLIXML nesting depth exceeds %d", maxCLIXMLDepth)
	}
	if value == nil {
		e.writeEmptyTag("Nil", name)
		return nil
	}
	if e.encodePrimitive(name, value) {
		return nil
	}
	switch v := value.(type) {
	case *PSObject:
		return e.encodePSObject(name, v, depth)
	case []any:
		return e.encodePSObject(name, &PSObject{List: v}, depth)
	case []string:
		return e.encodeStringList(name, v)
	case map[string]any:
		return e.encodePSObject(name, &PSObject{Dictionary: v}, depth)
	default:
		return fmt.Errorf("unsupported CLIXML value type %T", value)
	}
}

func (e *clixmlEncoder) encodePrimitive(name string, value any) bool {
	switch v := value.(type) {
	case string:
		e.writeTaggedText("S", name, EncodeCLIXMLString(v))
	case bool:
		e.writeTaggedText("B", name, strconv.FormatBool(v))
	case byte:
		e.writeTaggedText("By", name, strconv.FormatUint(uint64(v), 10))
	case int16:
		e.writeTaggedText("I16", name, strconv.FormatInt(int64(v), 10))
	case int32:
		e.writeTaggedText("I32", name, strconv.FormatInt(int64(v), 10))
	case int:
		e.writeTaggedText("I32", name, strconv.Itoa(v))
	case int64:
		e.writeTaggedText("I64", name, strconv.FormatInt(v, 10))
	case uint16:
		e.writeTaggedText("U16", name, strconv.FormatUint(uint64(v), 10))
	case uint32:
		e.writeTaggedText("U32", name, strconv.FormatUint(uint64(v), 10))
	case uint64:
		e.writeTaggedText("U64", name, strconv.FormatUint(v, 10))
	case float64:
		e.writeTaggedText("Db", name, strconv.FormatFloat(v, 'g', -1, 64))
	case time.Time:
		e.writeTaggedText("DT", name, v.UTC().Format(time.RFC3339Nano))
	case GUID:
		e.writeTaggedText("G", name, v.String())
	case []byte:
		e.writeTaggedText("BA", name, base64.StdEncoding.EncodeToString(v))
	case PSVersion:
		e.writeTaggedText("Version", name, string(v))
	case SecureString:
		e.writeTaggedText("SS", name, v.EncryptedBase64)
	default:
		return false
	}
	return true
}

func (e *clixmlEncoder) encodePSObject(name string, obj *PSObject, depth int) error {
	if obj == nil {
		e.writeEmptyTag("Nil", name)
		return nil
	}
	if prevID, ok := e.seen[obj]; ok {
		e.w.WriteString("<Ref")
		e.writeNameAttr(name)
		_, _ = fmt.Fprintf(e.w, ` RefId="%d"/>`, prevID)
		return nil
	}
	refID := e.nextID
	e.nextID++
	e.seen[obj] = refID
	e.w.WriteString("<Obj")
	e.writeNameAttr(name)
	_, _ = fmt.Fprintf(e.w, ` RefId="%d">`, refID)

	e.encodeTypeNames(obj.TypeNames)
	if obj.ToString != "" {
		e.writeTaggedText("ToString", "", EncodeCLIXMLString(obj.ToString))
	}
	if obj.Value != nil {
		if err := e.encodeValue("", obj.Value, depth+1); err != nil {
			return err
		}
	}
	if err := e.encodePSObjectMembers(obj, depth+1); err != nil {
		return err
	}
	e.w.WriteString("</Obj>")
	return nil
}

func (e *clixmlEncoder) encodeTypeNames(typeNames []string) {
	if len(typeNames) == 0 {
		return
	}
	tnID := e.nextTNID
	e.nextTNID++
	_, _ = fmt.Fprintf(e.w, `<TN RefId="%d">`, tnID)
	for _, tn := range typeNames {
		e.writeTaggedText("T", "", tn)
	}
	e.w.WriteString("</TN>")
}

func (e *clixmlEncoder) encodePSObjectMembers(obj *PSObject, depth int) error {
	if len(obj.Props) > 0 {
		if err := e.encodeNamedMap("Props", obj.Props, depth); err != nil {
			return err
		}
	}
	if len(obj.Extended) > 0 {
		if err := e.encodeNamedMap("MS", obj.Extended, depth); err != nil {
			return err
		}
	}
	if obj.List != nil {
		if err := e.encodeListBody(obj.List, depth); err != nil {
			return err
		}
	}
	if obj.Dictionary != nil {
		if err := e.encodeDictBody(obj.Dictionary, depth); err != nil {
			return err
		}
	}
	return nil
}

func (e *clixmlEncoder) encodeListBody(items []any, depth int) error {
	e.w.WriteString("<LST>")
	for _, item := range items {
		if err := e.encodeValue("", item, depth); err != nil {
			return err
		}
	}
	e.w.WriteString("</LST>")
	return nil
}

func (e *clixmlEncoder) encodeStringList(name string, items []string) error {
	refID := e.nextID
	e.nextID++
	e.w.WriteString("<Obj")
	e.writeNameAttr(name)
	e.w.WriteString(` RefId="`)
	e.w.WriteString(strconv.Itoa(refID))
	e.w.WriteString(`"><LST>`)
	for _, s := range items {
		e.writeTaggedText("S", "", EncodeCLIXMLString(s))
	}
	e.w.WriteString("</LST></Obj>")
	return nil
}

func (e *clixmlEncoder) encodeNamedMap(tag string, m map[string]any, depth int) error {
	e.w.WriteByte('<')
	e.w.WriteString(tag)
	e.w.WriteByte('>')
	for _, k := range sortedMapKeys(m) {
		if err := e.encodeValue(k, m[k], depth); err != nil {
			return err
		}
	}
	e.w.WriteString("</")
	e.w.WriteString(tag)
	e.w.WriteByte('>')
	return nil
}

func (e *clixmlEncoder) encodeDictBody(m map[string]any, depth int) error {
	e.w.WriteString("<DCT>")
	for _, k := range sortedMapKeys(m) {
		e.w.WriteString("<En>")
		e.writeTaggedText("S", "Key", EncodeCLIXMLString(k))
		if err := e.encodeValue("Value", m[k], depth); err != nil {
			return err
		}
		e.w.WriteString("</En>")
	}
	e.w.WriteString("</DCT>")
	return nil
}

func (e *clixmlEncoder) writeEmptyTag(tag, name string) {
	e.w.WriteByte('<')
	e.w.WriteString(tag)
	e.writeNameAttr(name)
	e.w.WriteString("/>")
}

func (e *clixmlEncoder) writeTaggedText(tag, name, text string) {
	e.w.WriteByte('<')
	e.w.WriteString(tag)
	e.writeNameAttr(name)
	e.w.WriteByte('>')
	_ = xml.EscapeText(e.w, []byte(text))
	e.w.WriteString("</")
	e.w.WriteString(tag)
	e.w.WriteByte('>')
}

func (e *clixmlEncoder) writeNameAttr(name string) {
	if name == "" {
		return
	}
	e.w.WriteString(` N="`)
	_ = xml.EscapeText(e.w, []byte(name))
	e.w.WriteByte('"')
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
