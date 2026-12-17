package cimxml

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

type structFieldSpec struct {
	index     int
	name      string
	propName  string
	lowerName string
	anonymous bool
}

type structTypePlan struct {
	fields []structFieldSpec
}

//nolint:gochecknoglobals // Thread-safe read-mostly reflection metadata cache keyed by reflect.Type.
var structPlanCache sync.Map

func getStructPlan(rt reflect.Type) *structTypePlan {
	if cached, ok := structPlanCache.Load(rt); ok {
		if plan, valid := cached.(*structTypePlan); valid {
			return plan
		}
	}
	plan := buildStructPlan(rt)
	actual, _ := structPlanCache.LoadOrStore(rt, plan)
	if existing, valid := actual.(*structTypePlan); valid {
		return existing
	}
	return plan
}

func buildStructPlan(rt reflect.Type) *structTypePlan {
	fields := make([]structFieldSpec, 0, rt.NumField())
	for i := range rt.NumField() {
		field := rt.Field(i)
		if field.Anonymous && field.Tag.Get("cim") == "" {
			fields = append(fields, structFieldSpec{
				index:     i,
				name:      field.Name,
				anonymous: true,
			})
			continue
		}
		if !field.IsExported() {
			continue
		}
		propName, skip := resolveFieldPropName(field)
		if skip {
			continue
		}
		fields = append(fields, structFieldSpec{
			index:     i,
			name:      field.Name,
			propName:  propName,
			lowerName: strings.ToLower(propName),
		})
	}
	return &structTypePlan{fields: fields}
}

type propLookup struct {
	props map[string]Value
	lower map[string]Value
}

func (l *propLookup) get(propName, lowerName string) (Value, bool) {
	if v, ok := l.props[propName]; ok {
		return v, true
	}
	if l.lower == nil && len(l.props) > 0 {
		l.lower = indexPropertiesLower(l.props)
	}
	v, ok := l.lower[lowerName]
	return v, ok
}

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

	lookup := propLookup{props: inst.Properties}
	return unmarshalStruct(elem, &lookup)
}

func indexPropertiesLower(props map[string]Value) map[string]Value {
	lower := make(map[string]Value, len(props))
	for k, v := range props {
		lower[strings.ToLower(k)] = v
	}
	return lower
}

func unmarshalStruct(rv reflect.Value, lookup *propLookup) error {
	plan := getStructPlan(rv.Type())
	for _, spec := range plan.fields {
		fv := rv.Field(spec.index)
		if spec.anonymous {
			if err := unmarshalAnonymousField(fv, lookup); err != nil {
				return err
			}
			continue
		}
		val, ok := lookup.get(spec.propName, spec.lowerName)
		if !ok {
			continue
		}
		if err := assignValue(fv, val); err != nil {
			return fmt.Errorf("field %s (property %q): %w", spec.name, spec.propName, err)
		}
	}
	return nil
}

func unmarshalAnonymousField(fv reflect.Value, lookup *propLookup) error {
	if fv.Kind() == reflect.Struct {
		return unmarshalStruct(fv, lookup)
	}
	if fv.Kind() != reflect.Pointer || fv.Type().Elem().Kind() != reflect.Struct {
		return nil
	}
	if fv.IsNil() {
		if !fv.CanSet() || !hasMatchingStructField(fv.Type().Elem(), lookup) {
			return nil
		}
		fv.Set(reflect.New(fv.Type().Elem()))
	}
	return unmarshalStruct(fv.Elem(), lookup)
}

func hasMatchingStructField(t reflect.Type, lookup *propLookup) bool {
	plan := getStructPlan(t)
	for _, spec := range plan.fields {
		if spec.anonymous {
			ft := t.Field(spec.index).Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && hasMatchingStructField(ft, lookup) {
				return true
			}
			continue
		}
		if _, ok := lookup.get(spec.propName, spec.lowerName); ok {
			return true
		}
	}
	return false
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
		nestedLookup := propLookup{props: val.Instance.Properties}
		return unmarshalStruct(fv, &nestedLookup)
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
