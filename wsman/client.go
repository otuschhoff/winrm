package wsman

import (
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/soap"
)

const (
	uuidVersion4Mask   = 0x0f
	uuidVersion4Bits   = 0x40
	uuidVariantMask    = 0x3f
	uuidVariantRFC4122 = 0x80
)

// EndpointReference represents a WS-Addressing EndpointReference used in
// WS-Management selector values and CIM object references.
type EndpointReference struct {
	Address     string
	ResourceURI string
	Selectors   []Selector
}

// Selector represents a single WS-Management <w:Selector> entry.
// When EPR is non-nil, the selector embeds an <a:EndpointReference> value.
type Selector struct {
	Name  string
	Value string
	EPR   *EndpointReference
}

// Option represents a single WS-Management <w:Option> entry.
type Option struct {
	Name       string
	Value      string
	MustComply bool
}

// RequestOptions configures WS-Management SOAP headers for an operation.
type RequestOptions struct {
	ResourceURI      string
	Action           string
	Selectors        []Selector
	Options          []Option
	FragmentTransfer string
	SessionID        string
	OperationID      string
	SequenceID       uint64
	OperationTimeout string
	MaxEnvelopeSize  int
	Locale           string
	ExtraHeaders     []*soap.Element
}

// Identity holds the fields returned by a WS-Management Identify response.
type Identity struct {
	ProtocolVersion string
	ProductVendor   string
	ProductVersion  string
}

// Client executes WS-Management (DMTF DSP0226 / MS-WSMV) operations over an
// authenticated *winrm.Client transport.
type Client struct {
	base       *winrm.Client
	idMu       sync.Mutex
	cachedID   *Identity
	idInFlight *identifyCall
}

type identifyCall struct {
	done chan struct{}
	id   *Identity
	err  error
}

// NewClient wraps an existing *winrm.Client for general WS-Management operations.
func NewClient(base *winrm.Client) *Client {
	return &Client{base: base}
}

// Base returns the underlying *winrm.Client.
func (c *Client) Base() *winrm.Client {
	if c == nil {
		return nil
	}
	return c.base
}

// Identify queries the WS-Management endpoint's protocol version and product
// metadata. Successful results are cached per Client and concurrent calls
// coalesce onto a single in-flight SOAP round trip.
func (c *Client) Identify(ctx context.Context) (*Identity, error) {
	if c == nil || c.base == nil {
		return nil, errors.New("wsman client is not initialized")
	}
	for {
		c.idMu.Lock()
		if c.cachedID != nil {
			cp := *c.cachedID
			c.idMu.Unlock()
			return &cp, nil
		}
		if call := c.idInFlight; call != nil {
			c.idMu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return nil, call.err
				}
				cp := *call.id
				return &cp, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call := &identifyCall{done: make(chan struct{})}
		c.idInFlight = call
		c.idMu.Unlock()

		id, err := c.fetchIdentify(ctx)
		call.id = id
		call.err = err

		c.idMu.Lock()
		if err == nil && id != nil {
			cp := *id
			c.cachedID = &cp
		}
		c.idInFlight = nil
		close(call.done)
		c.idMu.Unlock()

		if err != nil {
			return nil, err
		}
		cp := *id
		return &cp, nil
	}
}

func (c *Client) fetchIdentify(ctx context.Context) (*Identity, error) {
	msg := soap.NewMessage()
	msg.Header().Build()
	msg.CreateBodyElement("Identify", soap.DOM_NS_WSMAN_ID)

	raw, err := c.base.DoSOAP(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("WS-Man Identify: %w", err)
	}
	resp, err := ParseEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("parse WS-Man Identify response: %w", err)
	}
	return parseIdentifyBody(resp.Body)
}

// Call sends an arbitrary WS-Management SOAP request and returns the parsed envelope.
func (c *Client) Call(ctx context.Context, opts RequestOptions, bodyXML []byte) (*Response, error) {
	if c == nil || c.base == nil {
		return nil, errors.New("wsman client is not initialized")
	}
	if strings.TrimSpace(opts.Action) == "" {
		return nil, errors.New("WS-Man Action is required")
	}
	msg := c.buildMessage(opts, bodyXML)
	raw, err := c.base.DoSOAP(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("WS-Man %s: %w", opts.Action, err)
	}
	resp, err := ParseEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("parse WS-Man %s response: %w", opts.Action, err)
	}
	return resp, nil
}

// Get performs a WS-Transfer Get operation and returns the raw SOAP body XML.
func (c *Client) Get(ctx context.Context, opts RequestOptions) ([]byte, error) {
	opts.Action = ActionGet
	resp, err := c.Call(ctx, opts, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Put performs a WS-Transfer Put operation and returns the raw SOAP body XML.
func (c *Client) Put(ctx context.Context, opts RequestOptions, bodyXML []byte) ([]byte, error) {
	opts.Action = ActionPut
	resp, err := c.Call(ctx, opts, bodyXML)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Create performs a WS-Transfer Create operation and returns the raw SOAP body XML.
func (c *Client) Create(ctx context.Context, opts RequestOptions, bodyXML []byte) ([]byte, error) {
	opts.Action = ActionCreate
	resp, err := c.Call(ctx, opts, bodyXML)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Delete performs a WS-Transfer Delete operation.
func (c *Client) Delete(ctx context.Context, opts RequestOptions) error {
	opts.Action = ActionDelete
	_, err := c.Call(ctx, opts, nil)
	return err
}

// Invoke performs a custom WS-Management action (such as a CIM method invocation)
// and returns the raw SOAP body XML.
func (c *Client) Invoke(ctx context.Context, opts RequestOptions, inputXML []byte) ([]byte, error) {
	if strings.TrimSpace(opts.Action) == "" {
		return nil, errors.New("WS-Man Invoke requires an Action URI")
	}
	resp, err := c.Call(ctx, opts, inputXML)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (c *Client) buildMessage(opts RequestOptions, bodyXML []byte) *soap.SoapMessage {
	msg := soap.NewMessage()
	envelope := msg.Doc().Root()
	header := msg.CreateElement(envelope, "Header", soap.DOM_NS_SOAP_ENV)

	c.writeAddressingHeaders(msg, header, opts)
	c.writeWSManHeaders(msg, header, opts)
	for _, extra := range opts.ExtraHeaders {
		if extra != nil {
			header.AddChild(extra)
		}
	}

	body := msg.NewBody()
	if len(bodyXML) > 0 {
		body.SetRawContent(string(bodyXML))
	}
	return msg
}

func (c *Client) writeAddressingHeaders(msg *soap.SoapMessage, header *soap.Element, opts RequestOptions) {
	to := msg.CreateElement(header, "To", soap.DOM_NS_ADDRESSING)
	to.SetContent(c.base.EndpointURL())

	replyTo := msg.CreateElement(header, "ReplyTo", soap.DOM_NS_ADDRESSING)
	addr := createMUElement(msg, replyTo, "Address", soap.DOM_NS_ADDRESSING, true)
	addr.SetContent(AddressAnonymous)

	maxEnv := opts.MaxEnvelopeSize
	if maxEnv <= 0 {
		maxEnv = c.base.EnvelopeSize
	}
	if maxEnv > 0 {
		envEl := createMUElement(msg, header, "MaxEnvelopeSize", soap.DOM_NS_WSMAN_DMTF, true)
		envEl.SetContent(strconv.Itoa(maxEnv))
	}

	msgID := msg.CreateElement(header, "MessageID", soap.DOM_NS_ADDRESSING)
	msgID.SetContent(genUUID())

	locale := opts.Locale
	if locale == "" {
		locale = c.base.Locale
	}
	if locale != "" {
		locEl := createMUElement(msg, header, "Locale", soap.DOM_NS_WSMAN_DMTF, false)
		locEl.SetAttr("xml:lang", locale)
		dataLocEl := createMUElement(msg, header, "DataLocale", soap.DOM_NS_WSMAN_MSFT, false)
		dataLocEl.SetAttr("xml:lang", locale)
	}

	timeout := opts.OperationTimeout
	if timeout == "" {
		timeout = c.base.Timeout
	}
	if timeout != "" {
		toEl := msg.CreateElement(header, "OperationTimeout", soap.DOM_NS_WSMAN_DMTF)
		toEl.SetContent(timeout)
	}

	actionEl := createMUElement(msg, header, "Action", soap.DOM_NS_ADDRESSING, true)
	actionEl.SetContent(opts.Action)
}

func (c *Client) writeWSManHeaders(msg *soap.SoapMessage, header *soap.Element, opts RequestOptions) {
	if opts.ResourceURI != "" {
		resEl := createMUElement(msg, header, "ResourceURI", soap.DOM_NS_WSMAN_DMTF, true)
		resEl.SetContent(opts.ResourceURI)
	}
	if len(opts.Selectors) > 0 {
		appendSelectorSet(msg, header, opts.Selectors)
	}
	if len(opts.Options) > 0 {
		appendOptionSet(msg, header, opts.Options)
	}
	if opts.FragmentTransfer != "" {
		fragEl := createMUElement(msg, header, "FragmentTransfer", soap.DOM_NS_WSMAN_DMTF, true)
		fragEl.SetContent(opts.FragmentTransfer)
	}
	if opts.SessionID != "" {
		sessEl := createMUElement(msg, header, "SessionId", soap.DOM_NS_WSMAN_MSFT, false)
		sessEl.SetContent(opts.SessionID)
	}
	if opts.OperationID != "" {
		opEl := createMUElement(msg, header, "OperationID", soap.DOM_NS_WSMAN_MSFT, false)
		opEl.SetContent(opts.OperationID)
	}
	if opts.SequenceID > 0 {
		seqEl := createMUElement(msg, header, "SequenceId", soap.DOM_NS_WSMAN_MSFT, false)
		seqEl.SetContent(strconv.FormatUint(opts.SequenceID, 10))
	}
}

func appendSelectorSet(msg *soap.SoapMessage, parent *soap.Element, selectors []Selector) {
	set := msg.CreateElement(parent, "SelectorSet", soap.DOM_NS_WSMAN_DMTF)
	for _, sel := range selectors {
		el := msg.CreateElement(set, "Selector", soap.DOM_NS_WSMAN_DMTF)
		el.SetAttr("Name", sel.Name)
		if sel.EPR != nil {
			appendEPR(msg, el, sel.EPR)
		} else {
			el.SetContent(sel.Value)
		}
	}
}

func appendEPR(msg *soap.SoapMessage, parent *soap.Element, epr *EndpointReference) {
	eprEl := msg.CreateElement(parent, "EndpointReference", soap.DOM_NS_ADDRESSING)
	addr := msg.CreateElement(eprEl, "Address", soap.DOM_NS_ADDRESSING)
	if epr.Address != "" {
		addr.SetContent(epr.Address)
	} else {
		addr.SetContent(AddressAnonymous)
	}
	refParams := msg.CreateElement(eprEl, "ReferenceParameters", soap.DOM_NS_ADDRESSING)
	if epr.ResourceURI != "" {
		res := msg.CreateElement(refParams, "ResourceURI", soap.DOM_NS_WSMAN_DMTF)
		res.SetContent(epr.ResourceURI)
	}
	if len(epr.Selectors) > 0 {
		appendSelectorSet(msg, refParams, epr.Selectors)
	}
}

func appendOptionSet(msg *soap.SoapMessage, header *soap.Element, options []Option) {
	mustUnderstand := false
	for _, opt := range options {
		if opt.MustComply {
			mustUnderstand = true
			break
		}
	}
	var set *soap.Element
	if mustUnderstand {
		set = createMUElement(msg, header, "OptionSet", soap.DOM_NS_WSMAN_DMTF, true)
	} else {
		set = msg.CreateElement(header, "OptionSet", soap.DOM_NS_WSMAN_DMTF)
	}
	for _, opt := range options {
		el := msg.CreateElement(set, "Option", soap.DOM_NS_WSMAN_DMTF)
		el.SetAttr("Name", opt.Name)
		if opt.MustComply {
			el.SetAttr("MustComply", "true")
		}
		if opt.Value != "" {
			el.SetContent(opt.Value)
		}
	}
}

func createMUElement(msg *soap.SoapMessage, parent *soap.Element, name string, ns soap.Namespace, mustUnderstand bool) *soap.Element {
	el := msg.CreateElement(parent, name, ns)
	if mustUnderstand {
		el.SetAttr(soap.NSP_SOAP_ENV+":mustUnderstand", "true")
	} else {
		el.SetAttr(soap.NSP_SOAP_ENV+":mustUnderstand", "false")
	}
	return el
}

func parseIdentifyBody(body []byte) (*Identity, error) {
	type identifyResponse struct {
		XMLName         xml.Name `xml:"IdentifyResponse"`
		ProtocolVersion string   `xml:"ProtocolVersion"`
		ProductVendor   string   `xml:"ProductVendor"`
		ProductVersion  string   `xml:"ProductVersion"`
	}
	var decoded identifyResponse
	if err := xml.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decode IdentifyResponse: %w", err)
	}
	return &Identity{
		ProtocolVersion: strings.TrimSpace(decoded.ProtocolVersion),
		ProductVendor:   strings.TrimSpace(decoded.ProductVendor),
		ProductVersion:  strings.TrimSpace(decoded.ProductVersion),
	}, nil
}

func genUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("generate uuid: %v", err))
	}
	b[6] = (b[6] & uuidVersion4Mask) | uuidVersion4Bits
	b[8] = (b[8] & uuidVariantMask) | uuidVariantRFC4122
	return fmt.Sprintf("uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
