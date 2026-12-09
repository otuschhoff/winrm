package cim

import (
	"context"
	"fmt"
	"iter"

	"github.com/otuschhoff/winrm/cimxml"
)

// GetInto fetches a single CIM instance and unmarshals it into a value of type T
// using `cim:"PropertyName"` struct tags.
//
//nolint:ireturn // Generic helper intentionally returns caller-specified concrete struct type T.
func GetInto[T any](
	ctx context.Context,
	c *Client,
	namespace, class string,
	keys map[string]string,
) (T, error) {
	var zero T
	inst, err := c.Get(ctx, namespace, class, keys)
	if err != nil {
		return zero, err
	}
	var out T
	if unmarshalErr := inst.Unmarshal(&out); unmarshalErr != nil {
		return zero, fmt.Errorf("unmarshal CIM Get %s/%s into %T: %w", namespace, class, out, unmarshalErr)
	}
	return out, nil
}

// QueryInto executes a WQL query and unmarshals all returned CIM instances into []T.
func QueryInto[T any](
	ctx context.Context,
	c *Client,
	namespace, wql string,
	opts *QueryOptions,
) ([]T, error) {
	return collectInto[T](c.Query(ctx, namespace, wql, opts))
}

// EnumerateInto enumerates all instances of class in namespace and unmarshals them into []T.
func EnumerateInto[T any](
	ctx context.Context,
	c *Client,
	namespace, class string,
	opts *QueryOptions,
) ([]T, error) {
	return collectInto[T](c.Enumerate(ctx, namespace, class, opts))
}

func collectInto[T any](seq iter.Seq2[*cimxml.Instance, error]) ([]T, error) {
	var results []T
	for inst, err := range seq {
		if err != nil {
			return results, err
		}
		var item T
		if unmarshalErr := inst.Unmarshal(&item); unmarshalErr != nil {
			return results, fmt.Errorf("unmarshal CIM instance %s into %T: %w", inst.ClassName, item, unmarshalErr)
		}
		results = append(results, item)
	}
	return results, nil
}
