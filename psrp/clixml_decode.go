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
)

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
	var (
		val any
	)
	if start.Name.Local == "Objs" {
		val, err = dec.decodeObjsWrapper()
	} else {
		val, err = dec.decodeElement(start, 1)
	}
	if err != nil {
		return nil, err
	}
	if trailingErr := dec.expectEOF(); trailingErr != nil {
		return nil, trailingErr
	}
	return val, nil
}

type clixmlDecoder struct {
	xml     *xml.Decoder
	objects map[string]*PSObject
	types   map[string][]string
}

func (d *clixmlDecoder) expectEOF() error {
	for {
		tok, err := d.xml.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read trailing CLIXML token: %w", err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return errors.New("unexpected trailing character data in CLIXML")
			}
		case xml.Comment, xml.ProcInst:
			continue
		default:
			return fmt.Errorf("unexpected trailing XML token %T in CLIXML", tok)
		}
	}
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
			return nil, fmt.Errorf("decode CLIXML Objs: %w", io.ErrUnexpectedEOF)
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
	case "S", "B", "By", "I16", "I32", "I64", "U16", "U32", "U64", "Db", "Sg", "DT", "G", "BA", "Version", "SS":
		val, err := d.decodePrimitiveElement(start)
		if err != nil {
			return err
		}
		obj.Value = val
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
