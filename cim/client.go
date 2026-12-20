// Package cim provides a high-level Go client for CIM / WMI operations over
// WS-Management (WinRM) built on github.com/otuschhoff/winrm/wsman and
// github.com/otuschhoff/winrm/cimxml.
package cim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

// Well-known Windows WMI / CIM namespaces.
var errNilCIMClient = errors.New("CIM client is not initialized")

const (
	DefaultNamespace  = cimxml.DefaultNamespace
	StandardNamespace = "root/standardcimv2"
	DSCNamespace      = "root/Microsoft/Windows/DesiredStateConfiguration"
)

// MethodResult holds the decoded output of a CIM method invocation.
type MethodResult struct {
	ReturnValue string
	OutParams   map[string]cimxml.Value
}

// ReturnCode parses ReturnValue as a signed 64-bit integer.
func (r *MethodResult) ReturnCode() (int64, error) {
	if r == nil {
		return 0, errors.New("CIM method result is nil")
	}
	trimmed := strings.TrimSpace(r.ReturnValue)
	if trimmed == "" {
		return 0, errors.New("CIM method ReturnValue is empty")
	}
	code, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse CIM ReturnValue %q: %w", trimmed, err)
	}
	return code, nil
}

// UnmarshalOut maps OutParams into the Go struct pointed to by dst using
// `cim:"ParamName"` struct tags.
func (r *MethodResult) UnmarshalOut(dst any) error {
	if r == nil {
		return errors.New("CIM method result is nil")
	}
	inst := &cimxml.Instance{
		Properties: r.OutParams,
	}
	if err := inst.Unmarshal(dst); err != nil {
		return fmt.Errorf("unmarshal CIM method out-parameters: %w", err)
	}
	return nil
}

// Client executes CIM / WMI operations over a *wsman.Client.
type Client struct {
	ws *wsman.Client
}

// NewClient creates a new CIM/WMI client backed by w.
func NewClient(w *wsman.Client) *Client {
	return &Client{ws: w}
}

// WSMan returns the underlying *wsman.Client.
func (c *Client) WSMan() *wsman.Client {
	if c == nil {
		return nil
	}
	return c.ws
}

// Get fetches a single CIM instance identified by namespace, class, and key selectors.
func (c *Client) Get(ctx context.Context, namespace, class string, keys map[string]string) (*cimxml.Instance, error) {
	if err := c.validateClassCall(class); err != nil {
		return nil, err
	}
	ns, err := normalizeNamespace(namespace)
	if err != nil {
		return nil, err
	}
	body, err := c.ws.Get(ctx, wsman.RequestOptions{
		ResourceURI: cimxml.ResourceURI(ns, class),
		Selectors:   sortedSelectors(keys),
	})
	if err != nil {
		return nil, fmt.Errorf("CIM Get %s/%s: %w", ns, class, err)
	}
	inst, err := cimxml.DecodeInstance(body)
	if err != nil {
		return nil, fmt.Errorf("decode CIM Get %s/%s: %w", ns, class, err)
	}
	return inst, nil
}

// Put updates modifiable properties on an existing CIM instance and returns the
// updated instance returned by the server.
func (c *Client) Put(ctx context.Context, namespace, class string, keys map[string]string, props map[string]any) (*cimxml.Instance, error) {
	return c.putWithFragment(ctx, namespace, class, keys, props, "")
}

// PutFragment updates a subset of properties on an existing CIM instance using
// a WS-Management FragmentTransfer expression.
func (c *Client) PutFragment(
	ctx context.Context,
	namespace, class string,
	keys map[string]string,
	fragmentTransfer string,
	props map[string]any,
) (*cimxml.Instance, error) {
	return c.putWithFragment(ctx, namespace, class, keys, props, fragmentTransfer)
}

func (c *Client) putWithFragment(
	ctx context.Context,
	namespace, class string,
	keys map[string]string,
	props map[string]any,
	fragmentTransfer string,
) (*cimxml.Instance, error) {
	if err := c.validateClassCall(class); err != nil {
		return nil, err
	}
	ns, err := normalizeNamespace(namespace)
	if err != nil {
		return nil, err
	}
	payload, err := encodePropsInstance(ns, class, props)
	if err != nil {
		return nil, err
	}
	body, err := c.ws.Put(ctx, wsman.RequestOptions{
		ResourceURI:      cimxml.ResourceURI(ns, class),
		Selectors:        sortedSelectors(keys),
		FragmentTransfer: strings.TrimSpace(fragmentTransfer),
	}, payload)
	if err != nil {
		return nil, fmt.Errorf("CIM Put %s/%s: %w", ns, class, err)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return &cimxml.Instance{Namespace: ns, ClassName: class, Properties: make(map[string]cimxml.Value)}, nil
	}
	inst, err := cimxml.DecodeInstance(body)
	if err != nil {
		return nil, fmt.Errorf("decode CIM Put %s/%s: %w", ns, class, err)
	}
	return inst, nil
}

// Create creates a new CIM instance and returns the EndpointReference assigned
// by the server.
func (c *Client) Create(ctx context.Context, namespace, class string, props map[string]any) (*cimxml.EndpointReference, error) {
	if err := c.validateClassCall(class); err != nil {
		return nil, err
	}
	ns, err := normalizeNamespace(namespace)
	if err != nil {
		return nil, err
	}
	payload, err := encodePropsInstance(ns, class, props)
	if err != nil {
		return nil, err
	}
	body, err := c.ws.Create(ctx, wsman.RequestOptions{
		ResourceURI: cimxml.ResourceURI(ns, class),
	}, payload)
	if err != nil {
		return nil, fmt.Errorf("CIM Create %s/%s: %w", ns, class, err)
	}
	epr, err := cimxml.DecodeEndpointReference(body)
	if err != nil {
		return nil, fmt.Errorf("decode CIM Create %s/%s EPR: %w", ns, class, err)
	}
	return epr, nil
}

// Delete removes an existing CIM instance identified by namespace, class, and key selectors.
func (c *Client) Delete(ctx context.Context, namespace, class string, keys map[string]string) error {
	if err := c.validateClassCall(class); err != nil {
		return err
	}
	ns, err := normalizeNamespace(namespace)
	if err != nil {
		return err
	}
	if err := c.ws.Delete(ctx, wsman.RequestOptions{
		ResourceURI: cimxml.ResourceURI(ns, class),
		Selectors:   sortedSelectors(keys),
	}); err != nil {
		return fmt.Errorf("CIM Delete %s/%s: %w", ns, class, err)
	}
	return nil
}

// Invoke invokes a static (when keys is empty/nil) or instance CIM method and
// returns its decoded ReturnValue and output parameters.
func (c *Client) Invoke(
	ctx context.Context,
	namespace, class string,
	keys map[string]string,
	method string,
	params map[string]any,
) (*MethodResult, error) {
	if err := c.validateClassCall(class); err != nil {
		return nil, err
	}
	meth := strings.TrimSpace(method)
	if meth == "" {
		return nil, errors.New("CIM method name is required")
	}
	ns, err := normalizeNamespace(namespace)
	if err != nil {
		return nil, err
	}
	inputXML, err := cimxml.EncodeMethodInput(ns, class, meth, params)
	if err != nil {
		return nil, fmt.Errorf("encode CIM Invoke %s/%s.%s: %w", ns, class, meth, err)
	}
	body, err := c.ws.Invoke(ctx, wsman.RequestOptions{
		ResourceURI: cimxml.ResourceURI(ns, class),
		Action:      cimxml.MethodAction(ns, class, meth),
		Selectors:   sortedSelectors(keys),
	}, inputXML)
	if err != nil {
		return nil, fmt.Errorf("CIM Invoke %s/%s.%s: %w", ns, class, meth, err)
	}
	retVal, outParams, err := cimxml.DecodeMethodOutput(body)
	if err != nil {
		return nil, fmt.Errorf("decode CIM Invoke %s/%s.%s: %w", ns, class, meth, err)
	}
	return &MethodResult{
		ReturnValue: retVal,
		OutParams:   outParams,
	}, nil
}

func normalizeNamespace(namespace string) (string, error) {
	ns, err := cimxml.NormalizeNamespace(namespace)
	if err != nil {
		return "", fmt.Errorf("normalize CIM namespace: %w", err)
	}
	return ns, nil
}

func (c *Client) validateClassCall(class string) error {
	if c == nil || c.ws == nil {
		return errNilCIMClient
	}
	if strings.TrimSpace(class) == "" {
		return errors.New("CIM class name is required")
	}
	return nil
}

func sortedSelectors(keys map[string]string) []wsman.Selector {
	if len(keys) == 0 {
		return nil
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	slices.Sort(names)

	sels := make([]wsman.Selector, 0, len(names))
	for _, k := range names {
		sels = append(sels, wsman.Selector{Name: k, Value: keys[k]})
	}
	return sels
}

func encodePropsInstance(namespace, class string, props map[string]any) ([]byte, error) {
	cimProps := make(map[string]cimxml.Value, len(props))
	for k, v := range props {
		cv, err := cimxml.ToValue(v)
		if err != nil {
			return nil, fmt.Errorf("convert property %q: %w", k, err)
		}
		cimProps[k] = cv
	}
	encoded, err := cimxml.EncodeInstance(&cimxml.Instance{
		Namespace:  namespace,
		ClassName:  class,
		Properties: cimProps,
	})
	if err != nil {
		return nil, fmt.Errorf("encode CIM instance %s/%s: %w", namespace, class, err)
	}
	return encoded, nil
}
