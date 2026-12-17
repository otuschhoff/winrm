package cimxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/winrm/soap"
)

const (
	maxInstanceDepth      = 32
	maxInstanceProperties = 4096
)

// Instance represents a decoded WS-CIM instance (DSP0230).
type Instance struct {
	Namespace  string
	ClassName  string
	EPR        *EndpointReference
	Properties map[string]Value
}

// Value represents a decoded CIM property: null, scalar string, array of values,
// nested Instance, or embedded EndpointReference.
type Value struct {
	IsNull    bool
	Scalar    string
	Array     []Value
	Instance  *Instance
	Reference *EndpointReference
}

// String returns the scalar string representation of v (or empty string if null).
func (v Value) String() string {
	if v.IsNull {
		return ""
	}
	return v.Scalar
}

// Int64 parses v's scalar value as a signed 64-bit integer.
func (v Value) Int64() (int64, error) {
	if v.IsNull {
		return 0, errors.New("CIM value is null")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v.Scalar), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse CIM int64 %q: %w", v.Scalar, err)
	}
	return n, nil
}

// Uint64 parses v's scalar value as an unsigned 64-bit integer.
func (v Value) Uint64() (uint64, error) {
	if v.IsNull {
		return 0, errors.New("CIM value is null")
	}
	n, err := strconv.ParseUint(strings.TrimSpace(v.Scalar), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse CIM uint64 %q: %w", v.Scalar, err)
	}
	return n, nil
}

// Bool parses v's scalar value as a boolean.
func (v Value) Bool() (bool, error) {
	if v.IsNull {
		return false, errors.New("CIM value is null")
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v.Scalar))
	if err != nil {
		return false, fmt.Errorf("parse CIM bool %q: %w", v.Scalar, err)
	}
	return b, nil
}

// Time parses v's scalar value as a CIM_DateTime.
func (v Value) Time() (time.Time, error) {
	if v.IsNull {
		return time.Time{}, errors.New("CIM value is null")
	}
	return ParseCIMDateTime(v.Scalar)
}

// Duration parses v's scalar value as a CIM_Interval.
func (v Value) Duration() (time.Duration, error) {
	if v.IsNull {
		return 0, errors.New("CIM value is null")
	}
	return ParseCIMInterval(v.Scalar)
}

const maxCIMXMLBytes = 16 << 20

// DecodeInstance parses a single WS-CIM instance XML document into *Instance.
func DecodeInstance(rawXML []byte) (*Instance, error) {
	if len(rawXML) > maxCIMXMLBytes {
		return nil, fmt.Errorf("CIM instance XML size %d exceeds maximum %d bytes", len(rawXML), maxCIMXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(rawXML), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, errors.New("empty CIM instance XML")
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	root, err := nextStartElement(dec)
	if err != nil {
		return nil, err
	}
	return decodeInstanceElement(dec, root, 1)
}

// DecodeItem parses either a bare WS-CIM instance or a <w:Item> wrapper
// returned by WS-Management EnumerateObjectAndEPR containing both an instance
// and an <a:EndpointReference>.
func DecodeItem(rawXML []byte) (*Instance, error) {
	if len(rawXML) > maxCIMXMLBytes {
		return nil, fmt.Errorf("CIM item XML size %d exceeds maximum %d bytes", len(rawXML), maxCIMXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(rawXML), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, errors.New("empty CIM item XML")
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	root, err := nextStartElement(dec)
	if err != nil {
		return nil, err
	}
	if root.Name.Local != "Item" {
		return decodeInstanceElement(dec, root, 1)
	}
	return decodeWrappedItem(dec)
}

func decodeWrappedItem(dec *xml.Decoder) (*Instance, error) {
	var inst *Instance
	var epr *EndpointReference
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode CIM Item: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var childErr error
			inst, epr, childErr = handleWrappedItemChild(dec, t, inst, epr)
			if childErr != nil {
				return nil, childErr
			}
		case xml.EndElement:
			return finishWrappedItem(inst, epr)
		}
	}
	return finishWrappedItem(inst, epr)
}

func handleWrappedItemChild(dec *xml.Decoder, se xml.StartElement, inst *Instance, epr *EndpointReference) (*Instance, *EndpointReference, error) {
	if se.Name.Local == "EndpointReference" {
		parsedEPR, err := decodeEPRBody(dec, 2)
		if err != nil {
			return inst, epr, err
		}
		return inst, parsedEPR, nil
	}
	if inst == nil {
		parsedInst, err := decodeInstanceElement(dec, se, 2)
		if err != nil {
			return inst, epr, err
		}
		return parsedInst, epr, nil
	}
	if err := dec.Skip(); err != nil {
		return inst, epr, fmt.Errorf("skip extra Item child: %w", err)
	}
	return inst, epr, nil
}

func finishWrappedItem(inst *Instance, epr *EndpointReference) (*Instance, error) {
	if inst == nil {
		if epr == nil {
			return nil, errors.New("CIM Item contains neither instance nor EndpointReference")
		}
		ns, cls, _ := ParseResourceURI(epr.ResourceURI)
		inst = &Instance{
			Namespace:  ns,
			ClassName:  cls,
			Properties: make(map[string]Value),
		}
	}
	inst.EPR = epr
	return inst, nil
}

func nextStartElement(dec *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("read CIM XML root: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func decodeInstanceElement(dec *xml.Decoder, root xml.StartElement, depth int) (*Instance, error) {
	if depth > maxInstanceDepth {
		return nil, fmt.Errorf("CIM XML nesting depth exceeds %d", maxInstanceDepth)
	}
	ns, cls, _ := ParseResourceURI(root.Name.Space)
	if cls == "" || cls == "*" {
		cls = root.Name.Local
	}
	inst := &Instance{
		Namespace:  ns,
		ClassName:  cls,
		Properties: make(map[string]Value),
	}
	if err := decodePropertyMap(dec, inst.Properties, depth); err != nil {
		return nil, err
	}
	return inst, nil
}

func decodePropertyMap(dec *xml.Decoder, props map[string]Value, depth int) error {
	count := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode CIM properties: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			count++
			if count > maxInstanceProperties {
				return fmt.Errorf("CIM property count exceeds %d", maxInstanceProperties)
			}
			val, valErr := decodePropertyElement(dec, t, depth+1)
			if valErr != nil {
				return valErr
			}
			addPropertyValue(props, t.Name.Local, val)
		case xml.EndElement:
			return nil
		}
	}
}

func addPropertyValue(props map[string]Value, name string, val Value) {
	existing, exists := props[name]
	if !exists {
		props[name] = val
		return
	}
	if len(existing.Array) > 0 {
		next := make([]Value, len(existing.Array)+1)
		copy(next, existing.Array)
		next[len(existing.Array)] = val
		props[name] = Value{Array: next}
		return
	}
	props[name] = Value{Array: []Value{existing, val}}
}

type propertyDecodeState struct {
	textBuf          strings.Builder
	nestedProps      map[string]Value
	epr              *EndpointReference
	cimSpecialScalar string
	hasCIMSpecial    bool
	childCount       int
}

func decodePropertyElement(dec *xml.Decoder, start xml.StartElement, depth int) (Value, error) {
	if depth > maxInstanceDepth {
		return Value{}, fmt.Errorf("CIM XML nesting depth exceeds %d", maxInstanceDepth)
	}
	if isXSINil(start.Attr) {
		if err := dec.Skip(); err != nil {
			return Value{}, fmt.Errorf("skip nil property <%s>: %w", start.Name.Local, err)
		}
		return Value{IsNull: true}, nil
	}

	var st propertyDecodeState
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Value{}, fmt.Errorf("decode CIM property <%s>: %w", start.Name.Local, err)
		}
		done, tokErr := st.handleToken(dec, tok, depth)
		if tokErr != nil {
			return Value{}, tokErr
		}
		if done {
			break
		}
	}
	return st.buildValue(start), nil
}

func (st *propertyDecodeState) handleToken(dec *xml.Decoder, tok xml.Token, depth int) (bool, error) {
	switch t := tok.(type) {
	case xml.CharData:
		st.textBuf.Write(t)
	case xml.StartElement:
		return false, st.handleChildStart(dec, t, depth)
	case xml.EndElement:
		return true, nil
	}
	return false, nil
}

func (st *propertyDecodeState) handleChildStart(dec *xml.Decoder, se xml.StartElement, depth int) error {
	st.childCount++
	if st.childCount > maxInstanceProperties {
		return fmt.Errorf("CIM nested element count exceeds %d", maxInstanceProperties)
	}
	handled, err := st.tryDecodeSpecialChild(dec, se, depth)
	if err != nil || handled {
		return err
	}
	if st.nestedProps == nil {
		st.nestedProps = make(map[string]Value)
	}
	childVal, childErr := decodePropertyElement(dec, se, depth+1)
	if childErr != nil {
		return childErr
	}
	addPropertyValue(st.nestedProps, se.Name.Local, childVal)
	return nil
}

func (st *propertyDecodeState) tryDecodeSpecialChild(dec *xml.Decoder, se xml.StartElement, depth int) (bool, error) {
	switch se.Name.Local {
	case "Datetime", "Interval":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return true, fmt.Errorf("decode CIM <%s>: %w", se.Name.Local, err)
		}
		st.cimSpecialScalar = strings.TrimSpace(text)
		st.hasCIMSpecial = true
		return true, nil
	case "EndpointReference":
		parsed, err := decodeEPRBody(dec, depth+1)
		if err != nil {
			return true, err
		}
		st.epr = parsed
		return true, nil
	case "Address":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return true, fmt.Errorf("decode EPR Address: %w", err)
		}
		st.ensureEPR().Address = strings.TrimSpace(text)
		return true, nil
	case "ReferenceParameters":
		if err := decodeReferenceParameters(dec, st.ensureEPR(), depth+1); err != nil {
			return true, err
		}
		return true, nil
	default:
		return false, nil
	}
}

func (st *propertyDecodeState) ensureEPR() *EndpointReference {
	if st.epr == nil {
		st.epr = &EndpointReference{}
	}
	return st.epr
}

func (st *propertyDecodeState) buildValue(start xml.StartElement) Value {
	if st.hasCIMSpecial {
		return Value{Scalar: st.cimSpecialScalar}
	}
	if st.epr != nil && st.epr.ResourceURI != "" {
		return Value{Reference: st.epr}
	}
	if len(st.nestedProps) > 0 {
		ns, cls, _ := ParseResourceURI(start.Name.Space)
		if cls == "" || cls == "*" {
			cls = start.Name.Local
		}
		return Value{
			Instance: &Instance{
				Namespace:  ns,
				ClassName:  cls,
				Properties: st.nestedProps,
			},
		}
	}
	return Value{Scalar: st.textBuf.String()}
}

func isXSINil(attrs []xml.Attr) bool {
	for _, a := range attrs {
		if a.Name.Local == "nil" && a.Name.Space == soap.NS_SCHEMA_INST && strings.EqualFold(strings.TrimSpace(a.Value), "true") {
			return true
		}
	}
	return false
}

// EncodeInstance serializes inst into a WS-CIM instance XML document.
func EncodeInstance(inst *Instance) ([]byte, error) {
	if inst == nil {
		return nil, errors.New("CIM instance is nil")
	}
	cls := strings.TrimSpace(inst.ClassName)
	if cls == "" {
		return nil, errors.New("CIM instance ClassName is required")
	}
	resURI := ResourceURI(inst.Namespace, cls)
	ns := soap.Namespace{Prefix: "p", Uri: resURI}
	root := soap.CreateElement(cls)
	ns.SetTo(root)
	root.DeclareNamespace(ns)
	root.DeclareNamespace(soap.DOM_NS_SCHEMA_INST)

	if err := appendEncodedProperties(root, ns, inst.Properties, 1); err != nil {
		return nil, err
	}
	return []byte(root.String()), nil
}

func appendEncodedProperties(parent *soap.Element, ns soap.Namespace, props map[string]Value, depth int) error {
	if depth > maxInstanceDepth {
		return fmt.Errorf("CIM encode nesting depth exceeds %d", maxInstanceDepth)
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		if err := appendEncodedValue(parent, ns, k, props[k], depth); err != nil {
			return err
		}
	}
	return nil
}

func appendEncodedValue(parent *soap.Element, ns soap.Namespace, name string, val Value, depth int) error {
	if len(val.Array) > 0 {
		for _, item := range val.Array {
			if err := appendEncodedValue(parent, ns, name, item, depth); err != nil {
				return err
			}
		}
		return nil
	}
	el := soap.CreateElement(name)
	ns.SetTo(el)
	parent.AddChild(el)

	if val.IsNull {
		el.SetAttr("xsi:nil", "true")
		return nil
	}
	if val.Reference != nil {
		el.AddChild(buildEPRElement("EndpointReference", soap.DOM_NS_ADDRESSING, *val.Reference))
		return nil
	}
	if val.Instance != nil {
		return appendEncodedProperties(el, ns, val.Instance.Properties, depth+1)
	}
	el.SetContent(val.Scalar)
	return nil
}
