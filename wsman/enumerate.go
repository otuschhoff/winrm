package wsman

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/otuschhoff/winrm/soap"
)

// WS-Management EnumerationMode values (DSP0226 §8.2.3).
const (
	EnumerationModeObject       = ""
	EnumerationModeEPR          = "EnumerateEPR"
	EnumerationModeObjectAndEPR = "EnumerateObjectAndEPR"

	defaultMaxElements = 100
)

// EnumerateOptions configures a WS-Enumeration Enumerate/Pull sequence.
type EnumerateOptions struct {
	RequestOptions
	FilterDialect   string
	Filter          string
	FilterRawXML    bool
	EnumerationMode string
	MaxElements     int
	MaxCharacters   int
	Optimize        bool
	EstimateTotal   bool
}

// Enumerator streams batches of raw XML item elements from a WS-Enumeration
// session and supports idempotent Release cleanup.
type Enumerator struct {
	client        *Client
	opts          RequestOptions
	maxElements   int
	maxCharacters int

	opMu          sync.Mutex
	mu            sync.Mutex
	enumContext   string
	initialItems  [][]byte
	hasInitial    bool
	endOfSequence bool
	released      bool
}

// Enumerate starts a WS-Enumeration session and returns a streaming Enumerator.
func (c *Client) Enumerate(ctx context.Context, opts EnumerateOptions) (*Enumerator, error) {
	if c == nil || c.base == nil {
		return nil, errors.New("wsman client is not initialized")
	}
	maxElements := opts.MaxElements
	if maxElements <= 0 {
		maxElements = defaultMaxElements
	}

	reqOpts := opts.RequestOptions
	reqOpts.Action = ActionEnumerate
	if opts.EstimateTotal {
		est := soap.CreateElement("RequestTotalItemsCountEstimate")
		soap.DOM_NS_WSMAN_DMTF.SetTo(est)
		reqOpts.ExtraHeaders = append(append([]*soap.Element(nil), reqOpts.ExtraHeaders...), est)
	}

	bodyXML := buildEnumerateBody(opts, maxElements)
	resp, err := c.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		return nil, err
	}

	parsed, err := parseEnumerationBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("parse EnumerateResponse: %w", err)
	}

	enum := &Enumerator{
		client:        c,
		opts:          opts.RequestOptions,
		maxElements:   maxElements,
		maxCharacters: opts.MaxCharacters,
		enumContext:   parsed.enumContext,
		endOfSequence: parsed.endOfSequence,
	}
	if len(parsed.items) > 0 {
		enum.initialItems = parsed.items
		enum.hasInitial = true
	}
	return enum, nil
}

// Context returns the server-assigned EnumerationContext string, if any.
func (e *Enumerator) Context() string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.enumContext
}

// NextBatch returns the next batch of raw XML items and a boolean indicating
// whether the enumeration has reached EndOfSequence.
func (e *Enumerator) NextBatch(ctx context.Context) ([][]byte, bool, error) {
	if e == nil || e.client == nil {
		return nil, true, errors.New("enumerator is not initialized")
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.hasInitial {
		items := e.initialItems
		e.initialItems = nil
		e.hasInitial = false
		done := e.endOfSequence || e.enumContext == ""
		e.mu.Unlock()
		return items, done, nil
	}
	if e.released || e.endOfSequence || e.enumContext == "" {
		e.mu.Unlock()
		return nil, true, nil
	}
	enumCtx := e.enumContext
	e.mu.Unlock()

	reqOpts := e.opts
	reqOpts.Action = ActionPull
	bodyXML := buildPullBody(enumCtx, e.maxElements, e.maxCharacters)
	resp, err := e.client.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		return nil, false, err
	}

	parsed, err := parseEnumerationBody(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("parse PullResponse: %w", err)
	}

	e.mu.Lock()
	if parsed.enumContext != "" {
		e.enumContext = parsed.enumContext
	}
	if parsed.endOfSequence || parsed.enumContext == "" {
		e.endOfSequence = true
	}
	done := e.endOfSequence
	e.mu.Unlock()

	return parsed.items, done, nil
}

// Release releases the server-side EnumerationContext. It is idempotent and
// a no-op once EndOfSequence has been observed.
func (e *Enumerator) Release(ctx context.Context) error {
	if e == nil || e.client == nil {
		return nil
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.released || e.endOfSequence || e.enumContext == "" {
		e.released = true
		e.mu.Unlock()
		return nil
	}
	enumCtx := e.enumContext
	e.released = true
	e.mu.Unlock()

	reqOpts := e.opts
	reqOpts.Action = ActionRelease
	_, err := e.client.Call(ctx, reqOpts, buildReleaseBody(enumCtx))
	return err
}

const (
	elemEnumerate           = "Enumerate"
	elemPull                = "Pull"
	elemRelease             = "Release"
	elemEnumerationContext  = "EnumerationContext"
	elemItems               = "Items"
	elemEndOfSequence       = "EndOfSequence"
	elemMaxElements         = "MaxElements"
	elemMaxCharacters       = "MaxCharacters"
	elemOptimizeEnumeration = "OptimizeEnumeration"
	elemFilter              = "Filter"
	elemEnumerationMode     = "EnumerationMode"

	maxEnumerationItems = 10000
	maxEnumerationBytes = 16 << 20
)

func addNamespacedChild(parent *soap.Element, name string, ns soap.Namespace, content string) *soap.Element {
	el := soap.CreateElement(name)
	parent.AddChild(el)
	ns.SetTo(el)
	if content != "" {
		el.SetContent(content)
	}
	return el
}

func buildEnumerateBody(opts EnumerateOptions, maxElements int) []byte {
	root := soap.CreateElement(elemEnumerate)
	soap.DOM_NS_ENUM.SetTo(root)

	if opts.Optimize {
		addNamespacedChild(root, elemOptimizeEnumeration, soap.DOM_NS_WSMAN_DMTF, "")
		addNamespacedChild(root, elemMaxElements, soap.DOM_NS_WSMAN_DMTF, strconv.Itoa(maxElements))
	}
	if opts.Filter != "" {
		filterEl := addNamespacedChild(root, elemFilter, soap.DOM_NS_WSMAN_DMTF, "")
		if opts.FilterDialect != "" {
			filterEl.SetAttr("Dialect", opts.FilterDialect)
		}
		if opts.FilterRawXML {
			filterEl.SetRawContent(opts.Filter)
		} else {
			filterEl.SetContent(opts.Filter)
		}
	}
	if opts.EnumerationMode != "" {
		addNamespacedChild(root, elemEnumerationMode, soap.DOM_NS_WSMAN_DMTF, opts.EnumerationMode)
	}

	return []byte(root.String())
}

func buildPullBody(enumContext string, maxElements, maxCharacters int) []byte {
	root := soap.CreateElement(elemPull)
	soap.DOM_NS_ENUM.SetTo(root)

	addNamespacedChild(root, elemEnumerationContext, soap.DOM_NS_ENUM, enumContext)
	if maxElements > 0 {
		addNamespacedChild(root, elemMaxElements, soap.DOM_NS_ENUM, strconv.Itoa(maxElements))
	}
	if maxCharacters > 0 {
		addNamespacedChild(root, elemMaxCharacters, soap.DOM_NS_ENUM, strconv.Itoa(maxCharacters))
	}
	return []byte(root.String())
}

func buildReleaseBody(enumContext string) []byte {
	root := soap.CreateElement(elemRelease)
	soap.DOM_NS_ENUM.SetTo(root)

	addNamespacedChild(root, elemEnumerationContext, soap.DOM_NS_ENUM, enumContext)
	return []byte(root.String())
}

type parsedEnumeration struct {
	enumContext   string
	items         [][]byte
	endOfSequence bool
}

type enumBodyParser struct {
	raw        []byte
	out        parsedEnumeration
	totalBytes int
	depth      int
	inItems    bool
	itemsDepth int
	itemDepth  int
	itemStart  int64
	captureCtx bool
	ctxBuf     []byte
}

func parseEnumerationBody(raw []byte) (*parsedEnumeration, error) {
	if len(raw) == 0 {
		return &parsedEnumeration{endOfSequence: true}, nil
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	p := enumBodyParser{raw: raw}
	for {
		before := decoder.InputOffset()
		tok, err := decoder.RawToken()
		if errors.Is(err, io.EOF) {
			return &p.out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode enumeration XML: %w", err)
		}
		after := decoder.InputOffset()
		if handleErr := p.handleToken(tok, before, after); handleErr != nil {
			return nil, handleErr
		}
	}
}

func (p *enumBodyParser) handleToken(tok xml.Token, before, after int64) error {
	switch t := tok.(type) {
	case xml.StartElement:
		p.depth++
		if p.depth > maxEnvelopeParseDepth {
			return errors.New("WS-Enumeration body exceeds maximum nesting depth")
		}
		p.handleStart(t, before)
	case xml.CharData:
		if p.captureCtx {
			p.ctxBuf = append(p.ctxBuf, t...)
		}
	case xml.EndElement:
		if err := p.handleEnd(t, after); err != nil {
			return err
		}
		if p.depth > 0 {
			p.depth--
		}
	}
	return nil
}

func (p *enumBodyParser) handleStart(start xml.StartElement, before int64) {
	if p.inItems && p.itemDepth == 0 && p.depth == p.itemsDepth+1 {
		p.itemDepth = p.depth
		p.itemStart = before
		return
	}
	if p.itemDepth > 0 || p.depth != 2 {
		return
	}
	switch start.Name.Local {
	case elemEnumerationContext:
		p.captureCtx = true
		p.ctxBuf = p.ctxBuf[:0]
	case elemItems:
		p.inItems = true
		p.itemsDepth = p.depth
	case elemEndOfSequence:
		p.out.endOfSequence = true
	}
}

func (p *enumBodyParser) handleEnd(end xml.EndElement, after int64) error {
	if p.captureCtx {
		p.out.enumContext = strings.TrimSpace(string(p.ctxBuf))
		p.captureCtx = false
	}
	if p.itemDepth > 0 && p.depth == p.itemDepth {
		if after > p.itemStart && p.itemStart >= 0 && int(after) <= len(p.raw) {
			if len(p.out.items) >= maxEnumerationItems {
				return fmt.Errorf("WS-Enumeration response exceeds maximum item count %d", maxEnumerationItems)
			}
			item := p.raw[p.itemStart:after:after]
			p.totalBytes += len(item)
			if p.totalBytes > maxEnumerationBytes {
				return fmt.Errorf("WS-Enumeration items exceed maximum size %d bytes", maxEnumerationBytes)
			}
			p.out.items = append(p.out.items, item)
		}
		p.itemDepth = 0
		return nil
	}
	if p.inItems && p.depth == p.itemsDepth && end.Name.Local == elemItems {
		p.inItems = false
		p.itemsDepth = 0
	}
	return nil
}
