package cim

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	defaultQueryMaxElements = 100
	releaseCleanupTimeout   = 5 * time.Second
)

// QueryOptions configures WS-Management CIM enumeration and query behavior.
type QueryOptions struct {
	MaxElements   int  // batch size per WS-Man Pull (default 100)
	IncludeEPR    bool // request EnumerateObjectAndEPR so instances carry their EPR
	EstimateTotal bool
}

// AssociationOptions configures CIM Associators / References traversal.
type AssociationOptions struct {
	QueryOptions
	AssociationClass string
	ResultClass      string
	Role             string
	ResultRole       string
}

// Enumerate streams all instances of class in namespace using WS-Enumeration
// with OptimizeEnumeration. Breaking out of the range loop early automatically
// releases the server-side EnumerationContext.
func (c *Client) Enumerate(
	ctx context.Context,
	namespace, class string,
	opts *QueryOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return func(yield func(*cimxml.Instance, error) bool) {
		if err := c.validateClassCall(class); err != nil {
			yield(nil, err)
			return
		}
		ns, err := normalizeNamespace(namespace)
		if err != nil {
			yield(nil, err)
			return
		}
		enumOpts := buildBaseEnumerateOptions(cimxml.ResourceURI(ns, class), opts)
		c.streamEnumeration(ctx, enumOpts, yield)
	}
}

// Query streams CIM instances matching a WQL query in namespace. Breaking out
// of the range loop early automatically releases the EnumerationContext.
func (c *Client) Query(
	ctx context.Context,
	namespace, wql string,
	opts *QueryOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return c.queryWithDialect(ctx, namespace, cimxml.DialectWQL, wql, opts)
}

// QueryCQL streams CIM instances matching a DMTF CQL query in namespace.
func (c *Client) QueryCQL(
	ctx context.Context,
	namespace, cql string,
	opts *QueryOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return c.queryWithDialect(ctx, namespace, cimxml.DialectCQL, cql, opts)
}

func (c *Client) queryWithDialect(
	ctx context.Context,
	namespace, dialect, query string,
	opts *QueryOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return func(yield func(*cimxml.Instance, error) bool) {
		if c == nil || c.ws == nil {
			yield(nil, errors.New("CIM client is not initialized"))
			return
		}
		trimmed := strings.TrimSpace(query)
		if trimmed == "" {
			yield(nil, errors.New("CIM query string is required"))
			return
		}
		ns, err := normalizeNamespace(namespace)
		if err != nil {
			yield(nil, err)
			return
		}
		enumOpts := buildBaseEnumerateOptions(cimxml.ResourceURI(ns, "*"), opts)
		enumOpts.FilterDialect = dialect
		enumOpts.Filter = trimmed
		c.streamEnumeration(ctx, enumOpts, yield)
	}
}

// Associators traverses CIM associations from ref and streams the associated
// endpoint instances (DSP0227 §8.2 <b:AssociatedInstances>).
func (c *Client) Associators(
	ctx context.Context,
	ref cimxml.EndpointReference,
	opts *AssociationOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return c.traverseAssociation(ctx, true, ref, opts)
}

// References traverses CIM associations from ref and streams the association
// instances themselves (DSP0227 §8.2 <b:AssociationInstances>).
func (c *Client) References(
	ctx context.Context,
	ref cimxml.EndpointReference,
	opts *AssociationOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return c.traverseAssociation(ctx, false, ref, opts)
}

func (c *Client) traverseAssociation(
	ctx context.Context,
	associated bool,
	ref cimxml.EndpointReference,
	opts *AssociationOptions,
) iter.Seq2[*cimxml.Instance, error] {
	return func(yield func(*cimxml.Instance, error) bool) {
		if c == nil || c.ws == nil {
			yield(nil, errors.New("CIM client is not initialized"))
			return
		}
		var assocOpts AssociationOptions
		if opts != nil {
			assocOpts = *opts
		}
		filterXML, err := cimxml.EncodeAssociationFilter(
			associated,
			ref,
			assocOpts.AssociationClass,
			assocOpts.ResultClass,
			assocOpts.Role,
			assocOpts.ResultRole,
		)
		if err != nil {
			yield(nil, fmt.Errorf("encode CIM association filter: %w", err))
			return
		}
		ns, _, _ := cimxml.ParseResourceURI(ref.ResourceURI)
		normNS, err := normalizeNamespace(ns)
		if err != nil {
			yield(nil, err)
			return
		}
		enumOpts := buildBaseEnumerateOptions(cimxml.ResourceURI(normNS, "*"), &assocOpts.QueryOptions)
		enumOpts.FilterDialect = cimxml.DialectAssociation
		enumOpts.Filter = string(filterXML)
		enumOpts.FilterRawXML = true
		c.streamEnumeration(ctx, enumOpts, yield)
	}
}

func buildBaseEnumerateOptions(resourceURI string, opts *QueryOptions) wsman.EnumerateOptions {
	maxElems := defaultQueryMaxElements
	var includeEPR, estimateTotal bool
	if opts != nil {
		if opts.MaxElements > 0 {
			maxElems = opts.MaxElements
		}
		includeEPR = opts.IncludeEPR
		estimateTotal = opts.EstimateTotal
	}
	mode := wsman.EnumerationModeObject
	if includeEPR {
		mode = wsman.EnumerationModeObjectAndEPR
	}
	return wsman.EnumerateOptions{
		RequestOptions: wsman.RequestOptions{
			ResourceURI: resourceURI,
		},
		EnumerationMode: mode,
		MaxElements:     maxElems,
		Optimize:        true,
		EstimateTotal:   estimateTotal,
	}
}

func (c *Client) streamEnumeration(
	ctx context.Context,
	enumOpts wsman.EnumerateOptions,
	yield func(*cimxml.Instance, error) bool,
) {
	enum, err := c.ws.Enumerate(ctx, enumOpts)
	if err != nil {
		yield(nil, fmt.Errorf("CIM enumerate %s: %w", enumOpts.ResourceURI, err))
		return
	}
	defer releaseEnumerator(ctx, enum)

	for {
		items, done, batchErr := enum.NextBatch(ctx)
		if batchErr != nil {
			yield(nil, fmt.Errorf("CIM pull %s: %w", enumOpts.ResourceURI, batchErr))
			return
		}
		for _, rawItem := range items {
			inst, decErr := cimxml.DecodeItem(rawItem)
			if decErr != nil {
				yield(nil, fmt.Errorf("decode CIM item %s: %w", enumOpts.ResourceURI, decErr))
				return
			}
			if !yield(inst, nil) {
				return
			}
		}
		if done {
			return
		}
	}
}

func releaseEnumerator(ctx context.Context, enum *wsman.Enumerator) {
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseCleanupTimeout)
	defer cancel()
	_ = enum.Release(relCtx)
}
