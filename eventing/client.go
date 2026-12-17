package eventing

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
	"time"

	"github.com/otuschhoff/winrm/soap"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	defaultLocale            = "en-US"
	defaultSubscribeExpires  = 10 * time.Minute
	defaultHeartbeatInterval = 60 * time.Second
	defaultMaxElements       = 100
	defaultPullTimeout       = 30 * time.Second
	autoRenewDivisor         = 3

	maxPullParseDepth = 128
)

// SubscribeOptions configures a Pull-mode Windows Event Log subscription.
type SubscribeOptions struct {
	Queries            []Query
	RawQueryListXML    string        // escape hatch for complex MS-EVEN6 QueryList XML
	Bookmark           string        // opaque <BookmarkList>...</BookmarkList> XML to resume from
	ReadExistingEvents bool          // false = live tail from now; true = from beginning / bookmark
	ContentFormat      ContentFormat // default FormatRenderedText
	Locale             string        // default "en-US"
	Expires            time.Duration // subscription lease, default 10m
	HeartbeatInterval  time.Duration // default 60s
	MaxElements        int           // per Pull batch, default 100
	PullTimeout        time.Duration // per Pull MaxTime, default 30s
	AutoRenew          bool          // renew automatically before Expires
	ResourceURI        string        // optional override; default ResourceURIEventLog
}

// EventBatch holds one Pull response's decoded events and bookmark state.
type EventBatch struct {
	Events        []Event
	Bookmark      string
	Heartbeat     bool
	EndOfSequence bool
}

// Client manages WS-Eventing / MS-EVEN6 subscriptions over a *wsman.Client.
type Client struct {
	ws  *wsman.Client
	now func() time.Time
}

// NewClient creates a new MS-EVEN6 eventing Client backed by w.
func NewClient(w *wsman.Client) *Client {
	return &Client{ws: w, now: time.Now}
}

// Subscription represents an active Pull-mode Windows Event Log subscription.
type Subscription struct {
	ws            *wsman.Client
	resourceURI   string
	contentFormat ContentFormat
	locale        string
	maxElements   int
	pullTimeout   time.Duration
	leaseDuration time.Duration
	autoRenew     bool
	now           func() time.Time

	opMu            sync.Mutex
	mu              sync.Mutex
	identifier      string
	enumContext     string
	expiresAt       time.Time
	bookmark        string
	closed          bool
	endOfSequence   bool
	renewInProgress bool
}

// Subscribe creates a new Pull-mode WS-Eventing subscription on the remote host.
func (c *Client) Subscribe(ctx context.Context, opts SubscribeOptions) (*Subscription, error) {
	if c == nil || c.ws == nil {
		return nil, errors.New("eventing client is not initialized")
	}
	queryXML, err := resolveQueryListXML(opts)
	if err != nil {
		return nil, err
	}
	norm := normalizeSubscribeOptions(opts)
	bookmarkXML, err := normalizeOptionalBookmark(norm.Bookmark)
	if err != nil {
		return nil, err
	}

	reqOpts := wsman.RequestOptions{
		ResourceURI: norm.ResourceURI,
		Action:      wsman.ActionSubscribe,
		Locale:      norm.Locale,
		ExtraHeaders: []*soap.Element{
			buildContentFormatHeader(norm.ContentFormat),
		},
	}
	if norm.ReadExistingEvents {
		reqOpts.Options = []wsman.Option{{Name: "ReadExistingEvents"}}
	}

	bodyXML := buildSubscribeBody(norm, queryXML, bookmarkXML)
	resp, err := c.ws.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		return nil, fmt.Errorf("WS-Eventing Subscribe: %w", err)
	}

	parsed, err := parseSubscribeResponse(resp.Body, c.now())
	if err != nil {
		return nil, fmt.Errorf("parse SubscribeResponse: %w", err)
	}
	if parsed.enumContext == "" {
		return nil, errors.New("SubscribeResponse did not contain an EnumerationContext")
	}

	initialBookmark := bookmarkXML
	if resp.Bookmark != "" {
		if extracted, extErr := ExtractBookmarkFromXML([]byte(resp.Bookmark)); extErr == nil && extracted != "" {
			initialBookmark = extracted
		}
	}

	expiresAt := parsed.expiresAt
	if expiresAt.IsZero() && norm.Expires > 0 {
		expiresAt = c.now().Add(norm.Expires)
	}

	return &Subscription{
		ws:            c.ws,
		resourceURI:   norm.ResourceURI,
		contentFormat: norm.ContentFormat,
		locale:        norm.Locale,
		maxElements:   norm.MaxElements,
		pullTimeout:   norm.PullTimeout,
		leaseDuration: norm.Expires,
		autoRenew:     norm.AutoRenew,
		now:           c.now,
		identifier:    parsed.identifier,
		enumContext:   parsed.enumContext,
		expiresAt:     expiresAt,
		bookmark:      initialBookmark,
	}, nil
}

// Bookmark returns the latest opaque <BookmarkList>...</BookmarkList> XML observed.
func (s *Subscription) Bookmark() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bookmark
}

// ExpiresAt returns the current subscription lease expiration time.
func (s *Subscription) ExpiresAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// Identifier returns the server-assigned w:Identifier for the subscription, if any.
func (s *Subscription) Identifier() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identifier
}

// Pull fetches the next batch of Windows Event Log records.
// When AutoRenew is enabled, Pull transparently renews the subscription before
// pulling if less than one-third of the lease duration remains.
// WS-Man OperationTimeout responses are translated into a Heartbeat batch.
func (s *Subscription) Pull(ctx context.Context) (*EventBatch, error) {
	if s == nil || s.ws == nil {
		return nil, errors.New("subscription is not initialized")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if err := s.maybeAutoRenew(ctx); err != nil {
		return nil, err
	}

	enumCtx, bookmark, done, err := s.pullState()
	if err != nil {
		return nil, err
	}
	if done {
		return &EventBatch{Bookmark: bookmark, EndOfSequence: true}, nil
	}

	reqOpts := s.baseRequestOptions(wsman.ActionPull)
	bodyXML := buildEventPullBody(enumCtx, s.maxElements, s.pullTimeout)
	resp, err := s.ws.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		if wsman.IsOperationTimeout(err) {
			return &EventBatch{Bookmark: s.Bookmark(), Heartbeat: true}, nil
		}
		return nil, fmt.Errorf("WS-Eventing Pull: %w", err)
	}

	return s.processPullResponse(resp)
}

func (s *Subscription) maybeAutoRenew(ctx context.Context) error {
	if !s.autoRenew || s.leaseDuration <= 0 {
		return nil
	}
	s.mu.Lock()
	shouldRenew := !s.closed && !s.renewInProgress && !s.expiresAt.IsZero() &&
		s.expiresAt.Sub(s.now()) < s.leaseDuration/autoRenewDivisor
	if shouldRenew {
		s.renewInProgress = true
	}
	s.mu.Unlock()

	if !shouldRenew {
		return nil
	}
	defer func() {
		s.mu.Lock()
		s.renewInProgress = false
		s.mu.Unlock()
	}()

	if _, err := s.Renew(ctx, s.leaseDuration); err != nil {
		return fmt.Errorf("auto-renew subscription: %w", err)
	}
	return nil
}

func (s *Subscription) pullState() (string, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", s.bookmark, true, errors.New("subscription is closed")
	}
	if s.endOfSequence || s.enumContext == "" {
		return "", s.bookmark, true, nil
	}
	return s.enumContext, s.bookmark, false, nil
}

func (s *Subscription) processPullResponse(resp *wsman.Response) (*EventBatch, error) {
	parsed, err := parsePullResponse(resp.Body)
	if err != nil {
		return nil, err
	}

	events := make([]Event, 0, len(parsed.rawItems))
	for _, rawItem := range parsed.rawItems {
		ev, parseErr := ParseEventXML(rawItem)
		if parseErr != nil {
			return nil, parseErr
		}
		events = append(events, *ev)
	}

	newBookmark := parsed.bookmark
	if newBookmark == "" && resp.Bookmark != "" {
		if extracted, extErr := ExtractBookmarkFromXML([]byte(resp.Bookmark)); extErr == nil {
			newBookmark = extracted
		}
	}

	s.mu.Lock()
	if parsed.enumContext != "" {
		s.enumContext = parsed.enumContext
	}
	if newBookmark != "" {
		s.bookmark = newBookmark
	}
	if parsed.endOfSequence {
		s.endOfSequence = true
	}
	currentBookmark := s.bookmark
	eos := s.endOfSequence
	s.mu.Unlock()

	return &EventBatch{
		Events:        events,
		Bookmark:      currentBookmark,
		Heartbeat:     len(events) == 0 && !eos,
		EndOfSequence: eos,
	}, nil
}

// Renew extends the subscription lease by expires (or the subscription's default
// lease duration if expires <= 0) and returns the updated expiration time.
func (s *Subscription) Renew(ctx context.Context, expires time.Duration) (time.Time, error) {
	if s == nil || s.ws == nil {
		return time.Time{}, errors.New("subscription is not initialized")
	}
	if expires <= 0 {
		expires = s.leaseDuration
	}
	if expires <= 0 {
		expires = defaultSubscribeExpires
	}

	reqOpts := s.baseRequestOptions(wsman.ActionEventRenew)
	bodyXML := buildRenewBody(expires)
	resp, err := s.ws.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		return time.Time{}, fmt.Errorf("WS-Eventing Renew: %w", err)
	}

	now := s.now()
	exp, err := parseExpiresFromBody(resp.Body, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse RenewResponse: %w", err)
	}
	if exp.IsZero() {
		exp = now.Add(expires)
	}

	s.mu.Lock()
	s.expiresAt = exp
	s.mu.Unlock()
	return exp, nil
}

// GetStatus queries the server for the subscription's remaining lease expiration.
func (s *Subscription) GetStatus(ctx context.Context) (time.Time, error) {
	if s == nil || s.ws == nil {
		return time.Time{}, errors.New("subscription is not initialized")
	}

	reqOpts := s.baseRequestOptions(wsman.ActionEventGetStatus)
	bodyXML := []byte(`<e:GetStatus xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"/>`)
	resp, err := s.ws.Call(ctx, reqOpts, bodyXML)
	if err != nil {
		return time.Time{}, fmt.Errorf("WS-Eventing GetStatus: %w", err)
	}

	exp, err := parseExpiresFromBody(resp.Body, s.now())
	if err != nil {
		return time.Time{}, fmt.Errorf("parse GetStatusResponse: %w", err)
	}
	if !exp.IsZero() {
		s.mu.Lock()
		s.expiresAt = exp
		s.mu.Unlock()
	}
	return exp, nil
}

// Unsubscribe terminates the subscription on the remote host. It is idempotent.
func (s *Subscription) Unsubscribe(ctx context.Context) error {
	if s == nil || s.ws == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	reqOpts := s.baseRequestOptions(wsman.ActionUnsubscribe)
	bodyXML := []byte(`<e:Unsubscribe xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"/>`)
	if _, err := s.ws.Call(ctx, reqOpts, bodyXML); err != nil {
		return fmt.Errorf("WS-Eventing Unsubscribe: %w", err)
	}
	return nil
}

func (s *Subscription) baseRequestOptions(action string) wsman.RequestOptions {
	s.mu.Lock()
	id := s.identifier
	s.mu.Unlock()

	opts := wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Action:      action,
		Locale:      s.locale,
	}
	if id != "" {
		idEl := soap.CreateElement("Identifier")
		soap.DOM_NS_EVENTING.SetTo(idEl)
		idEl.SetContent(id)
		opts.ExtraHeaders = []*soap.Element{idEl}
	}
	return opts
}

func resolveQueryListXML(opts SubscribeOptions) (string, error) {
	if raw := strings.TrimSpace(opts.RawQueryListXML); raw != "" {
		if err := validateWellFormedXML(raw); err != nil {
			return "", fmt.Errorf("invalid RawQueryListXML: %w", err)
		}
		return raw, nil
	}
	return BuildQueryList(opts.Queries)
}

func validateWellFormedXML(raw string) error {
	dec := xml.NewDecoder(strings.NewReader(raw))
	hasElement := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !hasElement {
				return errors.New("XML document contains no elements")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode XML: %w", err)
		}
		if _, ok := tok.(xml.StartElement); ok {
			hasElement = true
		}
	}
}

func normalizeSubscribeOptions(opts SubscribeOptions) SubscribeOptions {
	if strings.TrimSpace(opts.ResourceURI) == "" {
		opts.ResourceURI = ResourceURIEventLog
	}
	if opts.ContentFormat == "" {
		opts.ContentFormat = FormatRenderedText
	}
	if strings.TrimSpace(opts.Locale) == "" {
		opts.Locale = defaultLocale
	}
	if opts.Expires <= 0 {
		opts.Expires = defaultSubscribeExpires
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = defaultHeartbeatInterval
	}
	if opts.MaxElements <= 0 {
		opts.MaxElements = defaultMaxElements
	}
	if opts.PullTimeout <= 0 {
		opts.PullTimeout = defaultPullTimeout
	}
	return opts
}

func normalizeOptionalBookmark(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	bl, err := ParseBookmark(raw)
	if err != nil {
		return "", fmt.Errorf("invalid resume bookmark: %w", err)
	}
	return bl.RawXML, nil
}

func buildContentFormatHeader(format ContentFormat) *soap.Element {
	el := soap.CreateElement("ContentFormat")
	soap.DOM_NS_WSMAN_DMTF.SetTo(el)
	el.SetContent(string(format))
	return el
}

func buildSubscribeBody(opts SubscribeOptions, queryListXML, bookmarkXML string) []byte {
	root := soap.CreateElement("Subscribe")
	soap.DOM_NS_EVENTING.SetTo(root)

	delivery := soap.CreateElement("Delivery")
	soap.DOM_NS_EVENTING.SetTo(delivery)
	delivery.SetAttr("Mode", DeliveryModePull)
	root.AddChild(delivery)

	hb := soap.CreateElement("Heartbeats")
	soap.DOM_NS_WSMAN_DMTF.SetTo(hb)
	hb.SetContent(formatISO8601Duration(opts.HeartbeatInterval))
	delivery.AddChild(hb)

	loc := soap.CreateElement("Locale")
	soap.DOM_NS_WSMAN_DMTF.SetTo(loc)
	loc.SetAttr("xml:lang", opts.Locale)
	loc.SetAttr("env:mustUnderstand", "false")
	delivery.AddChild(loc)

	enc := soap.CreateElement("ContentEncoding")
	soap.DOM_NS_WSMAN_DMTF.SetTo(enc)
	enc.SetContent("UTF-8")
	delivery.AddChild(enc)

	exp := soap.CreateElement("Expires")
	soap.DOM_NS_EVENTING.SetTo(exp)
	exp.SetContent(formatISO8601Duration(opts.Expires))
	root.AddChild(exp)

	filter := soap.CreateElement("Filter")
	soap.DOM_NS_WSMAN_DMTF.SetTo(filter)
	filter.SetAttr("Dialect", FilterDialectEventQuery)
	filter.SetRawContent(queryListXML)
	root.AddChild(filter)

	sendBM := soap.CreateElement("SendBookmarks")
	soap.DOM_NS_WSMAN_DMTF.SetTo(sendBM)
	root.AddChild(sendBM)

	if bookmarkXML != "" {
		bm := soap.CreateElement("Bookmark")
		soap.DOM_NS_WSMAN_DMTF.SetTo(bm)
		bm.SetRawContent(bookmarkXML)
		root.AddChild(bm)
	}

	return []byte(root.String())
}

func buildEventPullBody(enumContext string, maxElements int, maxTime time.Duration) []byte {
	root := soap.CreateElement("Pull")
	soap.DOM_NS_ENUM.SetTo(root)

	ctxEl := soap.CreateElement("EnumerationContext")
	soap.DOM_NS_ENUM.SetTo(ctxEl)
	ctxEl.SetContent(enumContext)
	root.AddChild(ctxEl)

	if maxTime > 0 {
		mtEl := soap.CreateElement("MaxTime")
		soap.DOM_NS_ENUM.SetTo(mtEl)
		mtEl.SetContent(formatISO8601Duration(maxTime))
		root.AddChild(mtEl)
	}
	if maxElements > 0 {
		maxEl := soap.CreateElement("MaxElements")
		soap.DOM_NS_ENUM.SetTo(maxEl)
		maxEl.SetContent(strconv.Itoa(maxElements))
		root.AddChild(maxEl)
	}
	return []byte(root.String())
}

func buildRenewBody(expires time.Duration) []byte {
	root := soap.CreateElement("Renew")
	soap.DOM_NS_EVENTING.SetTo(root)

	exp := soap.CreateElement("Expires")
	soap.DOM_NS_EVENTING.SetTo(exp)
	exp.SetContent(formatISO8601Duration(expires))
	root.AddChild(exp)

	return []byte(root.String())
}

type subscribeParsed struct {
	identifier  string
	enumContext string
	expiresAt   time.Time
}

func parseSubscribeResponse(body []byte, now time.Time) (*subscribeParsed, error) {
	res := &subscribeParsed{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode SubscribeResponse XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if err := handleSubscribeToken(dec, se, res, now); err != nil {
			return nil, err
		}
	}
}

func handleSubscribeToken(dec *xml.Decoder, se xml.StartElement, res *subscribeParsed, now time.Time) error {
	switch se.Name.Local {
	case "Identifier":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode Identifier: %w", err)
		}
		if res.identifier == "" {
			res.identifier = strings.TrimSpace(text)
		}
	case "EnumerationContext":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode EnumerationContext: %w", err)
		}
		res.enumContext = strings.TrimSpace(text)
	case "Expires":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode Expires: %w", err)
		}
		exp, err := parseExpiresValue(text, now)
		if err != nil {
			return err
		}
		res.expiresAt = exp
	}
	return nil
}

func parseExpiresFromBody(body []byte, now time.Time) (time.Time, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return time.Time{}, nil
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("decode Expires response XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Expires" {
			continue
		}
		var text string
		if decErr := dec.DecodeElement(&text, &se); decErr != nil {
			return time.Time{}, fmt.Errorf("decode Expires: %w", decErr)
		}
		return parseExpiresValue(text, now)
	}
}

type pullParsed struct {
	enumContext   string
	rawItems      [][]byte
	bookmark      string
	endOfSequence bool
}

func parsePullResponse(body []byte) (*pullParsed, error) {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(body), []byte{0xEF, 0xBB, 0xBF})
	res := &pullParsed{}
	if len(trimmed) == 0 {
		return res, nil
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	depth := 0
	for {
		startOffset := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode PullResponse XML: %w", err)
		}
		if handleErr := handlePullToken(dec, trimmed, tok, startOffset, &depth, res); handleErr != nil {
			return nil, handleErr
		}
	}
}

func handlePullToken(
	dec *xml.Decoder,
	raw []byte,
	tok xml.Token,
	startOffset int64,
	depth *int,
	res *pullParsed,
) error {
	switch t := tok.(type) {
	case xml.StartElement:
		*depth++
		if *depth > maxPullParseDepth {
			return errors.New("PullResponse XML exceeds maximum nesting depth")
		}
		return handlePullStartElement(dec, raw, t, startOffset, depth, res)
	case xml.EndElement:
		if *depth > 0 {
			*depth--
		}
	}
	return nil
}

func handlePullStartElement(
	dec *xml.Decoder,
	raw []byte,
	se xml.StartElement,
	startOffset int64,
	depth *int,
	res *pullParsed,
) error {
	switch se.Name.Local {
	case "EnumerationContext":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode Pull EnumerationContext: %w", err)
		}
		*depth--
		res.enumContext = strings.TrimSpace(text)
	case "EndOfSequence":
		if err := dec.Skip(); err != nil {
			return fmt.Errorf("skip EndOfSequence: %w", err)
		}
		*depth--
		res.endOfSequence = true
	case "BookmarkList":
		bm, err := sliceSkippedElement(dec, raw, startOffset)
		if err != nil {
			return err
		}
		*depth--
		res.bookmark = bm
	case "Items":
		items, err := readPullItems(dec, raw)
		if err != nil {
			return err
		}
		*depth--
		res.rawItems = append(res.rawItems, items...)
	}
	return nil
}

const (
	maxPullBatchItems = 10000
	maxPullItemBytes  = 4 << 20
	maxPullBatchBytes = 16 << 20
)

func readPullItems(dec *xml.Decoder, raw []byte) ([][]byte, error) {
	var items [][]byte
	totalBytes := 0
	for {
		startOffset := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return items, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode Pull Items: %w", err)
		}
		switch tok.(type) {
		case xml.StartElement:
			itemXML, sliceErr := sliceSkippedElementBytes(dec, raw, startOffset)
			if sliceErr != nil {
				return nil, sliceErr
			}
			if len(itemXML) > maxPullItemBytes {
				return nil, fmt.Errorf("event Pull item exceeds maximum size %d bytes", maxPullItemBytes)
			}
			if len(items) >= maxPullBatchItems {
				return nil, fmt.Errorf("event Pull batch exceeds maximum item count %d", maxPullBatchItems)
			}
			totalBytes += len(itemXML)
			if totalBytes > maxPullBatchBytes {
				return nil, fmt.Errorf("event Pull batch exceeds maximum size %d bytes", maxPullBatchBytes)
			}
			items = append(items, itemXML)
		case xml.EndElement:
			return items, nil
		}
	}
}

func formatISO8601Duration(d time.Duration) string {
	if d <= 0 {
		return "PT0S"
	}
	secs := float64(d) / float64(time.Second)
	if d%time.Second == 0 {
		return fmt.Sprintf("PT%dS", int64(d/time.Second))
	}
	return fmt.Sprintf("PT%.3fS", secs)
}

func parseExpiresValue(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if strings.HasPrefix(s, "PT") || strings.HasPrefix(s, "P") {
		dur, err := parseISO8601Duration(s)
		if err != nil {
			return time.Time{}, err
		}
		return now.Add(dur), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("unsupported Expires value %q", s)
}

func parseISO8601Duration(s string) (time.Duration, error) {
	rest, ok := strings.CutPrefix(s, "PT")
	if !ok || rest == "" {
		return 0, fmt.Errorf("unsupported ISO 8601 duration %q", s)
	}
	var total time.Duration
	numStart := 0
	for i := range len(rest) {
		switch rest[i] {
		case 'H', 'M', 'S':
			val, err := strconv.ParseFloat(rest[numStart:i], 64)
			if err != nil || val < 0 {
				return 0, fmt.Errorf("invalid ISO 8601 duration %q", s)
			}
			total += durationUnit(rest[i], val)
			numStart = i + 1
		}
	}
	if numStart != len(rest) {
		return 0, fmt.Errorf("invalid ISO 8601 duration %q", s)
	}
	return total, nil
}

func durationUnit(unit byte, val float64) time.Duration {
	switch unit {
	case 'H':
		return time.Duration(val * float64(time.Hour))
	case 'M':
		return time.Duration(val * float64(time.Minute))
	default:
		return time.Duration(val * float64(time.Second))
	}
}
