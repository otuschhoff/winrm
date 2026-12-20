package eventing

import (
	"context"
	"errors"
	"fmt"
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
