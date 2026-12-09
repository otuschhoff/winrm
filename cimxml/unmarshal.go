package cimxml

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Unmarshal maps inst's Properties into the Go struct pointed to by dst using
// `cim:"PropertyName"` struct tags (with case-insensitive field name fallback).
// Fields tagged `cim:"-"` are skipped. Null properties leave pointer fields nil
// and non-pointer fields at their zero value.
func (inst *Instance) Unmarshal(dst any) error {
	if inst == nil {
		return errors.New("cannot unmarshal nil CIM Instance")
	}
	if dst == nil {
		return errors.New("unmarshal destination is nil")
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("unmarshal destination must be a non-nil pointer to struct, got %T", dst)
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return fmt.Errorf("unmarshal destination must point to a struct, got pointer to %s", elem.Kind())
	}

	lowerProps := indexPropertiesLower(inst.Properties)
	return unmarshalStruct(elem, inst.Properties, lowerProps)
}

func indexPropertiesLower(props map[string]Value) map[string]Value {
	lower := make(map[string]Value, len(props))
	for k, v := range props {
		lower[strings.ToLower(k)] = v
	}
	return lower
}

func unmarshalStruct(rv reflect.Value, props, lowerProps map[string]Value) error {
	rt := rv.Type()
	for i := range rt.NumField() {
		if err := unmarshalStructField(rt.Field(i), rv.Field(i), props, lowerProps); err != nil {
			return err
		}
	}
	return nil
}

func unmarshalStructField(field reflect.StructField, fv reflect.Value, props, lowerProps map[string]Value) error {
	if field.Anonymous && field.Tag.Get("cim") == "" {
		return unmarshalAnonymousField(fv, props, lowerProps)
	}
	if !field.IsExported() {
		return nil
	}
	propName, skip := resolveFieldPropName(field)
	if skip {
		return nil
	}
	val, ok := lookupProperty(props, lowerProps, propName)
	if !ok {
		return nil
	}
	if err := assignValue(fv, val); err != nil {
		return fmt.Errorf("field %s (property %q): %w", field.Name, propName, err)
	}
	return nil
}

func unmarshalAnonymousField(fv reflect.Value, props, lowerProps map[string]Value) error {
	if fv.Kind() == reflect.Struct {
		return unmarshalStruct(fv, props, lowerProps)
	}
	if fv.Kind() != reflect.Pointer || fv.Type().Elem().Kind() != reflect.Struct {
		return nil
	}
	if fv.IsNil() {
		if !fv.CanSet() {
			return nil
		}
		fv.Set(reflect.New(fv.Type().Elem()))
	}
	return unmarshalStruct(fv.Elem(), props, lowerProps)
}

func resolveFieldPropName(field reflect.StructField) (string, bool) {
	tag := field.Tag.Get("cim")
	if tag == "-" {
		return "", true
	}
	if tag != "" {
		name, _, _ := strings.Cut(tag, ",")
		if name == "-" {
			return "", true
		}
		if name != "" {
			return name, false
		}
	}
	return field.Name, false
}

func lookupProperty(props, lowerProps map[string]Value, name string) (Value, bool) {
	if v, ok := props[name]; ok {
		return v, true
	}
	v, ok := lowerProps[strings.ToLower(name)]
	return v, ok
}

func assignValue(fv reflect.Value, val Value) error {
	if val.IsNull {
		fv.Set(reflect.Zero(fv.Type()))
		return nil
	}
	if handled, err := assignSpecialType(fv, val); handled {
		return err
	}
	if fv.Kind() == reflect.Pointer {
		ptr := reflect.New(fv.Type().Elem())
		if err := assignValue(ptr.Elem(), val); err != nil {
			return err
		}
		fv.Set(ptr)
		return nil
	}
	if fv.Kind() == reflect.Slice {
		return assignSliceValue(fv, val)
	}
	if fv.Kind() == reflect.Struct {
		if val.Instance == nil {
			return fmt.Errorf("expected nested CIM instance for struct %s", fv.Type())
		}
		return unmarshalStruct(fv, val.Instance.Properties, indexPropertiesLower(val.Instance.Properties))
	}
	return assignScalarValue(fv, val)
}

func assignSpecialType(fv reflect.Value, val Value) (bool, error) {
	switch fv.Type() {
	case reflect.TypeFor[Value]():
		fv.Set(reflect.ValueOf(val))
		return true, nil
	case reflect.TypeFor[*Instance]():
		fv.Set(reflect.ValueOf(val.Instance))
		return true, nil
	case reflect.TypeFor[*EndpointReference]():
		fv.Set(reflect.ValueOf(val.Reference))
		return true, nil
	case reflect.TypeFor[EndpointReference]():
		if val.Reference == nil {
			return true, errors.New("property is not an EndpointReference")
		}
		fv.Set(reflect.ValueOf(*val.Reference))
		return true, nil
	case reflect.TypeFor[time.Time]():
		t, err := val.Time()
		if err != nil {
			return true, err
		}
		fv.Set(reflect.ValueOf(t))
		return true, nil
	case reflect.TypeFor[time.Duration]():
		d, err := val.Duration()
		if err != nil {
			return true, err
		}
		fv.Set(reflect.ValueOf(d))
		return true, nil
	default:
		return false, nil
	}
}

func assignSliceValue(fv reflect.Value, val Value) error {
	items := val.Array
	if len(items) == 0 {
		items = []Value{val}
	}
	slice := reflect.MakeSlice(fv.Type(), len(items), len(items))
	for i, item := range items {
		if err := assignValue(slice.Index(i), item); err != nil {
			return fmt.Errorf("index %d: %w", i, err)
		}
	}
	fv.Set(slice)
	return nil
}

func assignScalarValue(fv reflect.Value, val Value) error {
	//nolint:exhaustive // Only scalar Go reflect.Kinds are assigned here.
	switch fv.Kind() {
	case reflect.String:
		fv.SetString(val.Scalar)
		return nil
	case reflect.Bool:
		b, err := val.Bool()
		if err != nil {
			return err
		}
		fv.SetBool(b)
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(strings.TrimSpace(val.Scalar), 10, fv.Type().Bits())
		if err != nil {
			return fmt.Errorf("parse %s %q: %w", fv.Kind(), val.Scalar, err)
		}
		fv.SetInt(n)
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(strings.TrimSpace(val.Scalar), 10, fv.Type().Bits())
		if err != nil {
			return fmt.Errorf("parse %s %q: %w", fv.Kind(), val.Scalar, err)
		}
		fv.SetUint(n)
		return nil
	case reflect.Float32, reflect.Float64:
		f, err := strconv.ParseFloat(strings.TrimSpace(val.Scalar), fv.Type().Bits())
		if err != nil {
			return fmt.Errorf("parse %s %q: %w", fv.Kind(), val.Scalar, err)
		}
		fv.SetFloat(f)
		return nil
	default:
		return fmt.Errorf("unsupported destination type %s", fv.Type())
	}
}
