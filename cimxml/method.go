package cimxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/winrm/soap"
)

func isValidCIMIdentifier(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		if i > 0 && ((r >= '0' && r <= '9') || r == '-' || r == '.') {
			continue
		}
		return false
	}
	return true
}

// EncodeMethodInput builds a DSP0227 §7.4 <p:<method>_INPUT> XML payload for
// invoking a CIM method over WS-Management.
func EncodeMethodInput(namespace, className, method string, params map[string]any) ([]byte, error) {
	cls := strings.TrimSpace(className)
	meth := strings.TrimSpace(method)
	if cls == "" {
		return nil, errors.New("CIM method className is required")
	}
	if !isValidCIMIdentifier(cls) {
		return nil, fmt.Errorf("invalid CIM className %q", cls)
	}
	if meth == "" {
		return nil, errors.New("CIM method name is required")
	}
	if !isValidCIMIdentifier(meth) {
		return nil, fmt.Errorf("invalid CIM method name %q", meth)
	}

	resURI := ResourceURI(namespace, cls)
	ns := soap.Namespace{Prefix: "p", Uri: resURI}
	root := soap.CreateElement(meth + "_INPUT")
	ns.SetTo(root)
	root.DeclareNamespace(ns)
	root.DeclareNamespace(soap.DOM_NS_SCHEMA_INST)

	keys := make([]string, 0, len(params))
	for k := range params {
		if !isValidCIMIdentifier(k) {
			return nil, fmt.Errorf("invalid CIM method parameter name %q", k)
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		val, err := ToValue(params[k])
		if err != nil {
			return nil, fmt.Errorf("encode method parameter %q: %w", k, err)
		}
		if err := appendEncodedValue(root, ns, k, val, 1); err != nil {
			return nil, err
		}
	}
	return []byte(root.String()), nil
}

// DecodeMethodOutput parses a DSP0227 §7.4 <p:<method>_OUTPUT> XML response,
// returning the ReturnValue scalar string (if present) and all remaining output
// parameters.
func DecodeMethodOutput(rawXML []byte) (string, map[string]Value, error) {
	if len(rawXML) > maxCIMXMLBytes {
		return "", nil, fmt.Errorf("CIM method output XML size %d exceeds maximum %d bytes", len(rawXML), maxCIMXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(rawXML), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return "", nil, errors.New("empty CIM method output XML")
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	if _, err := nextStartElement(dec); err != nil {
		return "", nil, err
	}
	props := make(map[string]Value)
	if err := decodePropertyMap(dec, props, 1); err != nil {
		return "", nil, err
	}
	var retVal string
	if rv, ok := props["ReturnValue"]; ok {
		retVal = rv.String()
		delete(props, "ReturnValue")
	}
	return retVal, props, nil
}

// ToValue converts a Go scalar, slice, nil, *Instance, or EndpointReference
// into a cimxml.Value suitable for EncodeInstance or EncodeMethodInput.
func ToValue(v any) (Value, error) {
	if v == nil {
		return Value{IsNull: true}, nil
	}
	if scalar, ok := formatCIMScalar(v); ok {
		return Value{Scalar: scalar}, nil
	}
	return toCIMStructuredValue(v)
}

func formatCIMScalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case int:
		return strconv.Itoa(x), true
	case int8:
		return strconv.FormatInt(int64(x), 10), true
	case int16:
		return strconv.FormatInt(int64(x), 10), true
	case int32:
		return strconv.FormatInt(int64(x), 10), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint:
		return strconv.FormatUint(uint64(x), 10), true
	case uint8:
		return strconv.FormatUint(uint64(x), 10), true
	case uint16:
		return strconv.FormatUint(uint64(x), 10), true
	case uint32:
		return strconv.FormatUint(uint64(x), 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case float32:
		return strconv.FormatFloat(float64(x), 'g', -1, 32), true
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64), true
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano), true
	default:
		return "", false
	}
}

func toCIMStructuredValue(v any) (Value, error) {
	switch x := v.(type) {
	case Value:
		return x, nil
	case *Instance:
		if x == nil {
			return Value{IsNull: true}, nil
		}
		return Value{Instance: x}, nil
	case EndpointReference:
		ref := x
		return Value{Reference: &ref}, nil
	case *EndpointReference:
		if x == nil {
			return Value{IsNull: true}, nil
		}
		return Value{Reference: x}, nil
	case []byte:
		arr := make([]Value, len(x))
		for i, b := range x {
			arr[i] = Value{Scalar: strconv.FormatUint(uint64(b), 10)}
		}
		return Value{Array: arr}, nil
	case []string:
		arr := make([]Value, len(x))
		for i, s := range x {
			arr[i] = Value{Scalar: s}
		}
		return Value{Array: arr}, nil
	case []any:
		arr := make([]Value, len(x))
		for i, item := range x {
			cv, err := ToValue(item)
			if err != nil {
				return Value{}, err
			}
			arr[i] = cv
		}
		return Value{Array: arr}, nil
	default:
		return Value{}, fmt.Errorf("unsupported CIM parameter type %T", v)
	}
}
