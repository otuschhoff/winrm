package psrp

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	// CLIXMLNamespace is the standard MS-PSRP CLIXML namespace URI.
	CLIXMLNamespace = "http://schemas.microsoft.com/powershell/2004/04"

	maxCLIXMLDepth    = 64
	maxCLIXMLRefTable = 65536
)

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
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if isCLIXMLEscapeSeq(s[i:]) {
			b.WriteString("_x005F_")
			i++
			continue
		}
		r, width := decodeRuneInString(s[i:])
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
	if utf16.IsSurrogate(r) && len(s) >= 14 && isCLIXMLEscapeSeq(s[7:]) {
		if low, lowErr := strconv.ParseUint(s[9:13], 16, 16); lowErr == nil {
			return utf16.DecodeRune(r, rune(low)), 14, true
		}
	}
	return r, 7, true
}

func isCLIXMLEscapeSeq(s string) bool {
	if len(s) < 7 || s[0] != '_' || s[1] != 'x' || s[6] != '_' {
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

func decodeRuneInString(s string) (rune, int) {
	for _, r := range s {
		return r, len(string(r))
	}
	return 0, 0
}

func needsCLIXMLEscape(r rune) bool {
	if r < 0x20 {
		return true
	}
	if r == 0x7F || (r >= 0x80 && r <= 0x9F) || r > 0xFFFF {
		return true
	}
	return false
}

func writeCLIXMLEscapedRune(b *strings.Builder, r rune) {
	if r <= 0xFFFF {
		_, _ = fmt.Fprintf(b, "_x%04X_", r)
		return
	}
	r1, r2 := utf16.EncodeRune(r)
	_, _ = fmt.Fprintf(b, "_x%04X__x%04X_", r1, r2)
}

// MarshalCLIXML encodes a Go value into a single CLIXML XML element (without
// the outer <Objs> wrapper, matching MS-PSRP message Data payloads).
func MarshalCLIXML(value any) ([]byte, error) {
	var b bytes.Buffer
	enc := clixmlEncoder{
		w:    &b,
		seen: make(map[*PSObject]int),
	}
	if err := enc.encodeValue("", value, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type clixmlEncoder struct {
	w      *bytes.Buffer
	nextID int
	seen   map[*PSObject]int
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
		return e.encodeList(name, v, depth)
	case []string:
		items := make([]any, len(v))
		for i, s := range v {
			items[i] = s
		}
		return e.encodeList(name, items, depth)
	case map[string]any:
		return e.encodeDictionary(name, v, depth)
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
	tnID := e.nextID
	e.nextID++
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
	if len(obj.List) > 0 {
		if err := e.encodeListBody(obj.List, depth); err != nil {
			return err
		}
	}
	if len(obj.Dictionary) > 0 {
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

func (e *clixmlEncoder) encodeList(name string, items []any, depth int) error {
	return e.encodePSObject(name, &PSObject{List: items}, depth)
}

func (e *clixmlEncoder) encodeDictionary(name string, dict map[string]any, depth int) error {
	return e.encodePSObject(name, &PSObject{Dictionary: dict}, depth)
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
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// DecodeCLIXML decodes a CLIXML payload (either a single element or an <Objs>
// wrapper) into Go values (*PSObject, primitives, or nil).
func DecodeCLIXML(raw []byte) (any, error) {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, nil
	}
	dec := &clixmlDecoder{
		xml:     xml.NewDecoder(bytes.NewReader(trimmed)),
		objects: make(map[string]*PSObject),
		types:   make(map[string][]string),
	}
	start, err := dec.nextStartElement()
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if start.Name.Local == "Objs" {
		return dec.decodeObjsWrapper()
	}
	return dec.decodeElement(start, 1)
}

type clixmlDecoder struct {
	xml     *xml.Decoder
	objects map[string]*PSObject
	types   map[string][]string
}

func (d *clixmlDecoder) nextStartElement() (xml.StartElement, error) {
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("read CLIXML root token: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func (d *clixmlDecoder) decodeObjsWrapper() ([]any, error) {
	var out []any
	for {
		tok, err := d.xml.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML Objs: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, decErr := d.decodeElement(t, 1)
			if decErr != nil {
				return nil, decErr
			}
			out = append(out, val)
		case xml.EndElement:
			return out, nil
		}
	}
}

func (d *clixmlDecoder) decodeElement(start xml.StartElement, depth int) (any, error) {
	if depth > maxCLIXMLDepth {
		return nil, errors.New("CLIXML exceeds maximum nesting depth")
	}
	switch start.Name.Local {
	case "Nil":
		return nil, d.skipElement()
	case "Obj":
		return d.decodeObject(start, depth)
	case "Ref":
		return d.decodeRef(start)
	default:
		return d.decodePrimitiveElement(start)
	}
}

func (d *clixmlDecoder) decodeRef(start xml.StartElement) (any, error) {
	refID := attrValue(start.Attr, "RefId")
	if err := d.skipElement(); err != nil {
		return nil, err
	}
	obj, ok := d.objects[refID]
	if !ok {
		return nil, fmt.Errorf("unknown CLIXML RefId %q", refID)
	}
	return obj, nil
}

func (d *clixmlDecoder) decodePrimitiveElement(start xml.StartElement) (any, error) {
	text, err := d.readText()
	if err != nil {
		return nil, err
	}
	return parseCLIXMLPrimitive(start.Name.Local, text)
}

func parseCLIXMLPrimitive(tag, text string) (any, error) {
	trimmed := strings.TrimSpace(text)
	switch tag {
	case "S":
		return DecodeCLIXMLString(text), nil
	case "B":
		v, err := strconv.ParseBool(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse CLIXML bool %q: %w", trimmed, err)
		}
		return v, nil
	case "By", "I16", "I32", "I64", "U16", "U32", "U64", "Db", "Sg":
		return parseCLIXMLNumber(tag, trimmed)
	case "DT":
		v, err := time.Parse(time.RFC3339Nano, trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse CLIXML datetime %q: %w", trimmed, err)
		}
		return v, nil
	case "G":
		return ParseGUID(text)
	case "BA":
		v, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse CLIXML base64: %w", err)
		}
		return v, nil
	case "Version":
		return PSVersion(trimmed), nil
	case "SS":
		return SecureString{EncryptedBase64: trimmed}, nil
	default:
		return DecodeCLIXMLString(text), nil
	}
}

func parseCLIXMLNumber(tag, trimmed string) (any, error) {
	switch tag {
	case "By":
		v, err := strconv.ParseUint(trimmed, 10, 8)
		return byte(v), wrapParseErr("byte", trimmed, err)
	case "I16":
		v, err := strconv.ParseInt(trimmed, 10, 16)
		return int16(v), wrapParseErr("int16", trimmed, err)
	case "I32":
		v, err := strconv.ParseInt(trimmed, 10, 32)
		return int32(v), wrapParseErr("int32", trimmed, err)
	case "I64":
		v, err := strconv.ParseInt(trimmed, 10, 64)
		return v, wrapParseErr("int64", trimmed, err)
	case "U16":
		v, err := strconv.ParseUint(trimmed, 10, 16)
		return uint16(v), wrapParseErr("uint16", trimmed, err)
	case "U32":
		v, err := strconv.ParseUint(trimmed, 10, 32)
		return uint32(v), wrapParseErr("uint32", trimmed, err)
	case "U64":
		v, err := strconv.ParseUint(trimmed, 10, 64)
		return v, wrapParseErr("uint64", trimmed, err)
	default:
		v, err := strconv.ParseFloat(trimmed, 64)
		return v, wrapParseErr("float", trimmed, err)
	}
}

func wrapParseErr(kind, raw string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("parse CLIXML %s %q: %w", kind, raw, err)
}

func (d *clixmlDecoder) decodeObject(start xml.StartElement, depth int) (*PSObject, error) {
	obj := &PSObject{}
	if refID := attrValue(start.Attr, "RefId"); refID != "" {
		if len(d.objects) >= maxCLIXMLRefTable {
			return nil, fmt.Errorf("CLIXML reference table exceeds %d entries", maxCLIXMLRefTable)
		}
		d.objects[refID] = obj
	}
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML Obj: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if childErr := d.decodeObjectChild(obj, t, depth+1); childErr != nil {
				return nil, childErr
			}
		case xml.EndElement:
			return obj, nil
		}
	}
}

func (d *clixmlDecoder) decodeObjectChild(obj *PSObject, start xml.StartElement, depth int) error {
	switch start.Name.Local {
	case "TN":
		return d.assignTypeNames(obj, start)
	case "TNRef":
		return d.assignTypeNameRef(obj, start)
	case "ToString":
		text, err := d.readText()
		if err != nil {
			return err
		}
		obj.ToString = DecodeCLIXMLString(text)
		return nil
	case "Props", "MS":
		m, err := d.decodeNamedChildren(depth)
		if err != nil {
			return err
		}
		if start.Name.Local == "Props" {
			obj.Props = m
		} else {
			obj.Extended = m
		}
		return nil
	case "LST":
		list, err := d.decodeListChildren(depth)
		if err != nil {
			return err
		}
		obj.List = list
		return nil
	case "DCT":
		dict, err := d.decodeDictChildren(depth)
		if err != nil {
			return err
		}
		obj.Dictionary = dict
		return nil
	default:
		return d.skipElement()
	}
}

func (d *clixmlDecoder) assignTypeNames(obj *PSObject, start xml.StartElement) error {
	tns, err := d.decodeTypeNames(start)
	if err != nil {
		return err
	}
	obj.TypeNames = tns
	return nil
}

func (d *clixmlDecoder) assignTypeNameRef(obj *PSObject, start xml.StartElement) error {
	refID := attrValue(start.Attr, "RefId")
	if err := d.skipElement(); err != nil {
		return err
	}
	if tns, ok := d.types[refID]; ok {
		obj.TypeNames = append([]string(nil), tns...)
	}
	return nil
}

func (d *clixmlDecoder) decodeTypeNames(start xml.StartElement) ([]string, error) {
	var names []string
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML TN: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name, ok, childErr := d.decodeTypeNameEntry(t)
			if childErr != nil {
				return nil, childErr
			}
			if ok {
				names = append(names, name)
			}
		case xml.EndElement:
			if refID := attrValue(start.Attr, "RefId"); refID != "" && len(d.types) < maxCLIXMLRefTable {
				d.types[refID] = names
			}
			return names, nil
		}
	}
}

func (d *clixmlDecoder) decodeTypeNameEntry(start xml.StartElement) (string, bool, error) {
	if start.Name.Local != "T" {
		return "", false, d.skipElement()
	}
	text, err := d.readText()
	if err != nil {
		return "", false, err
	}
	return text, true, nil
}

func (d *clixmlDecoder) decodeNamedChildren(depth int) (map[string]any, error) {
	out := make(map[string]any)
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML properties: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := attrValue(t.Attr, "N")
			val, decErr := d.decodeElement(t, depth+1)
			if decErr != nil {
				return nil, decErr
			}
			out[name] = val
		case xml.EndElement:
			return out, nil
		}
	}
}

func (d *clixmlDecoder) decodeListChildren(depth int) ([]any, error) {
	var out []any
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML LST: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, decErr := d.decodeElement(t, depth+1)
			if decErr != nil {
				return nil, decErr
			}
			out = append(out, val)
		case xml.EndElement:
			return out, nil
		}
	}
}

func (d *clixmlDecoder) decodeDictChildren(depth int) (map[string]any, error) {
	out := make(map[string]any)
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, fmt.Errorf("decode CLIXML DCT: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "En" {
				if skipErr := d.skipElement(); skipErr != nil {
					return nil, skipErr
				}
				continue
			}
			k, v, enErr := d.decodeDictEntry(depth + 1)
			if enErr != nil {
				return nil, enErr
			}
			out[k] = v
		case xml.EndElement:
			return out, nil
		}
	}
}

func (d *clixmlDecoder) decodeDictEntry(depth int) (string, any, error) {
	var key string
	var val any
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return "", nil, fmt.Errorf("decode CLIXML En: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attrName := attrValue(t.Attr, "N")
			elemVal, decErr := d.decodeElement(t, depth+1)
			if decErr != nil {
				return "", nil, decErr
			}
			switch attrName {
			case "Key":
				key = fmt.Sprintf("%v", elemVal)
			case "Value":
				val = elemVal
			}
		case xml.EndElement:
			return key, val, nil
		}
	}
}

func (d *clixmlDecoder) readText() (string, error) {
	var b strings.Builder
	depth := 1
	for depth > 0 {
		tok, err := d.xml.Token()
		if err != nil {
			return "", fmt.Errorf("read CLIXML text: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
		case xml.CharData:
			if depth == 1 {
				b.Write(t)
			}
		case xml.EndElement:
			depth--
		}
	}
	return b.String(), nil
}

func (d *clixmlDecoder) skipElement() error {
	depth := 1
	for depth > 0 {
		tok, err := d.xml.Token()
		if err != nil {
			return fmt.Errorf("skip CLIXML element: %w", err)
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return nil
}

func attrValue(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}
