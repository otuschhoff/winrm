// Package wsman implements the core WS-Management (DMTF DSP0226) and MS-WSMV
// SOAP protocol operations on top of github.com/otuschhoff/winrm transports.
package wsman

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/soap"
)

// Standard WS-Management and MS-WSMV SOAP Action URIs.
const (
	ActionIdentify        = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity/Identify"
	ActionGet             = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
	ActionPut             = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put"
	ActionCreate          = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	ActionDelete          = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	ActionEnumerate       = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate"
	ActionPull            = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull"
	ActionRelease         = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release"
	ActionEnumRenew       = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Renew"
	ActionEnumGetStatus   = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/GetStatus"
	ActionSubscribe       = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe"
	ActionEventRenew      = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Renew"
	ActionEventGetStatus  = "http://schemas.xmlsoap.org/ws/2004/08/eventing/GetStatus"
	ActionUnsubscribe     = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Unsubscribe"
	ActionFault           = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault"
	AddressAnonymous      = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
	CodeOperationTimeout  = "2150858793"
	maxEnvelopeParseDepth = 256
)

// IsOperationTimeout reports whether err is (or wraps) a WS-Management
// OperationTimeout SOAP fault (WSManCode 2150858793 or Subcode TimedOut).
func IsOperationTimeout(err error) bool {
	var fault *winrm.SOAPFaultError
	if !errors.As(err, &fault) {
		return false
	}
	return fault.WSManCode == CodeOperationTimeout || strings.Contains(fault.Subcode, "TimedOut")
}

// Response represents a parsed WS-Management SOAP 1.2 response envelope.
type Response struct {
	Action    string
	MessageID string
	RelatesTo string
	Bookmark  string
	Body      []byte
}

type envelopeCaptureKind uint8

const (
	envCaptureNone envelopeCaptureKind = iota
	envCaptureAction
	envCaptureMessageID
	envCaptureRelatesTo
	envCaptureFaultCode
	envCaptureFaultSubcode
	envCaptureFaultReason
)

type envelopeParser struct {
	raw            string
	resp           Response
	hasEnvelope    bool
	depth          int
	inHeader       bool
	inBody         bool
	bodyDepth      int
	bodyStart      int64
	bodyEnd        int64
	hasBody        bool
	bookmarkDepth  int
	bookmarkStart  int64
	hasFault       bool
	inFault        int
	inFaultCode    int
	inFaultSubcode int
	inFaultReason  int
	fault          winrm.SOAPFaultError
	captureKind    envelopeCaptureKind
	captureBuf     []byte
}

const maxEnvelopeBytes = 16 << 20

// ParseEnvelope parses a SOAP 1.2 WS-Management response envelope using a
// single-pass streaming XML decoder. If the envelope contains a SOAP Fault or
// fault action, ParseEnvelope returns a *winrm.SOAPFaultError.
func ParseEnvelope(raw string) (*Response, error) {
	if len(raw) > maxEnvelopeBytes {
		return nil, fmt.Errorf("WS-Man SOAP envelope size %d exceeds maximum %d bytes", len(raw), maxEnvelopeBytes)
	}
	decoder := xml.NewDecoder(strings.NewReader(raw))
	p := envelopeParser{raw: raw}
	for {
		before := decoder.InputOffset()
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode WS-Man SOAP envelope: %w", err)
		}
		after := decoder.InputOffset()
		if handleErr := p.handleToken(tok, before, after); handleErr != nil {
			return nil, handleErr
		}
		if p.tryFastFinishBody() {
			break
		}
	}
	if !p.hasEnvelope {
		return nil, errors.New("WS-Man response is missing SOAP Envelope")
	}
	if p.hasFault || p.resp.Action == ActionFault {
		return nil, &p.fault
	}
	if !p.hasBody {
		return nil, errors.New("WS-Man response is missing SOAP Body")
	}
	if p.bodyEnd > p.bodyStart && p.bodyStart >= 0 && int(p.bodyEnd) <= len(raw) {
		p.resp.Body = []byte(strings.TrimSpace(raw[p.bodyStart:p.bodyEnd]))
	}
	return &p.resp, nil
}

// tryFastFinishBody avoids re-tokenizing large non-Fault SOAP Body payloads
// once the first child element of <Body> has been verified not to be <Fault>.
func (p *envelopeParser) tryFastFinishBody() bool {
	if !p.inBody || p.depth != p.bodyDepth+1 || p.hasFault || p.resp.Action == ActionFault || p.bodyStart < 0 {
		return false
	}
	end, ok := findSOAPBodyEnd(p.raw, int(p.bodyStart))
	if !ok {
		return false
	}
	p.bodyEnd = int64(end)
	return true
}

func findSOAPBodyEnd(raw string, bodyStart int) (int, bool) {
	trimmed := strings.TrimRight(raw, " \t\r\n")
	envCloseStart, ok := stripTrailingCloseTag(trimmed, "Envelope")
	if !ok {
		return 0, false
	}
	beforeEnv := strings.TrimRight(trimmed[:envCloseStart], " \t\r\n")
	bodyCloseStart, ok := stripTrailingCloseTag(beforeEnv, "Body")
	if !ok || bodyCloseStart < bodyStart {
		return 0, false
	}
	return bodyCloseStart, true
}

func stripTrailingCloseTag(s, localName string) (int, bool) {
	if !strings.HasSuffix(s, ">") {
		return 0, false
	}
	lt := strings.LastIndexByte(s, '<')
	if lt < 0 || lt+2 >= len(s) || s[lt+1] != '/' {
		return 0, false
	}
	tagName := strings.TrimSpace(s[lt+2 : len(s)-1])
	if colon := strings.LastIndexByte(tagName, ':'); colon >= 0 {
		tagName = tagName[colon+1:]
	}
	if tagName != localName {
		return 0, false
	}
	return lt, true
}

func (p *envelopeParser) handleToken(tok xml.Token, before, after int64) error {
	switch t := tok.(type) {
	case xml.StartElement:
		p.depth++
		if p.depth > maxEnvelopeParseDepth {
			return errors.New("WS-Man SOAP envelope exceeds maximum nesting depth")
		}
		p.handleStart(t, after)
	case xml.CharData:
		if p.captureKind != envCaptureNone {
			p.captureBuf = append(p.captureBuf, t...)
		}
	case xml.EndElement:
		p.handleEnd(t, before)
		if p.depth > 0 {
			p.depth--
		}
	}
	return nil
}

func (p *envelopeParser) handleStart(start xml.StartElement, after int64) {
	if p.depth == 1 && start.Name.Space == soap.NS_SOAP_ENV && start.Name.Local == "Envelope" {
		p.hasEnvelope = true
		return
	}
	if !p.hasEnvelope {
		return
	}
	if p.depth == 2 && start.Name.Space == soap.NS_SOAP_ENV {
		switch start.Name.Local {
		case "Header":
			p.inHeader = true
		case "Body":
			p.inBody = true
			p.hasBody = true
			p.bodyDepth = p.depth
			p.bodyStart = after
		}
		return
	}
	if p.inHeader {
		p.handleHeaderStart(start, after)
		return
	}
	if p.inBody {
		p.handleBodyStart(start)
	}
}

func (p *envelopeParser) handleHeaderStart(start xml.StartElement, after int64) {
	if start.Name.Space == soap.NS_ADDRESSING {
		switch start.Name.Local {
		case "Action":
			if p.resp.Action == "" {
				p.startCapture(envCaptureAction)
			}
		case "MessageID":
			if p.resp.MessageID == "" {
				p.startCapture(envCaptureMessageID)
			}
		case "RelatesTo":
			if p.resp.RelatesTo == "" {
				p.startCapture(envCaptureRelatesTo)
			}
		}
		return
	}
	if start.Name.Space == soap.NS_WSMAN_DMTF && start.Name.Local == "Bookmark" && p.bookmarkDepth == 0 {
		p.bookmarkDepth = p.depth
		p.bookmarkStart = after
	}
}

func (p *envelopeParser) handleBodyStart(start xml.StartElement) {
	if start.Name.Space == soap.NS_WSMAN_FAULT && start.Name.Local == "WSManFault" && p.fault.WSManCode == "" {
		p.captureWSManFaultCode(start.Attr)
		return
	}
	if start.Name.Space == soap.NS_SOAP_ENV {
		p.handleSOAPFaultStart(start.Name.Local)
	}
}

func (p *envelopeParser) captureWSManFaultCode(attrs []xml.Attr) {
	for _, attr := range attrs {
		if attr.Name.Local == "Code" {
			p.fault.WSManCode = strings.TrimSpace(attr.Value)
			return
		}
	}
}

func (p *envelopeParser) handleSOAPFaultStart(local string) {
	switch local {
	case "Fault":
		p.hasFault = true
		p.inFault++
	case "Code":
		if p.inFault > 0 {
			p.inFaultCode++
		}
	case "Subcode":
		if p.inFaultCode > 0 {
			p.inFaultSubcode++
		}
	case "Reason":
		if p.inFault > 0 {
			p.inFaultReason++
		}
	case "Value":
		p.startFaultValueCapture()
	case "Text":
		if p.inFaultReason > 0 && p.fault.Reason == "" {
			p.startCapture(envCaptureFaultReason)
		}
	}
}

func (p *envelopeParser) startFaultValueCapture() {
	if p.inFaultSubcode > 0 && p.fault.Subcode == "" {
		p.startCapture(envCaptureFaultSubcode)
	} else if p.inFaultCode > 0 && p.inFaultSubcode == 0 && p.fault.Code == "" {
		p.startCapture(envCaptureFaultCode)
	}
}

func (p *envelopeParser) startCapture(kind envelopeCaptureKind) {
	p.captureKind = kind
	p.captureBuf = p.captureBuf[:0]
}

func (p *envelopeParser) handleEnd(end xml.EndElement, before int64) {
	if p.captureKind != envCaptureNone {
		p.finishCapture()
	}
	if p.bookmarkDepth > 0 && p.depth == p.bookmarkDepth {
		if before > p.bookmarkStart && p.bookmarkStart >= 0 && int(before) <= len(p.raw) {
			p.resp.Bookmark = strings.TrimSpace(p.raw[p.bookmarkStart:before])
		}
		p.bookmarkDepth = 0
	}
	if p.depth == 2 && end.Name.Space == soap.NS_SOAP_ENV {
		if end.Name.Local == "Header" {
			p.inHeader = false
		} else if end.Name.Local == "Body" && p.inBody {
			p.inBody = false
			p.bodyEnd = before
		}
		return
	}
	if p.inBody && end.Name.Space == soap.NS_SOAP_ENV {
		p.handleBodyFaultEnd(end.Name.Local)
	}
}

func (p *envelopeParser) handleBodyFaultEnd(local string) {
	switch local {
	case "Fault":
		p.inFault = max(0, p.inFault-1)
	case "Code":
		p.inFaultCode = max(0, p.inFaultCode-1)
	case "Subcode":
		p.inFaultSubcode = max(0, p.inFaultSubcode-1)
	case "Reason":
		p.inFaultReason = max(0, p.inFaultReason-1)
	}
}

func (p *envelopeParser) finishCapture() {
	val := strings.TrimSpace(string(p.captureBuf))
	switch p.captureKind {
	case envCaptureNone:
	case envCaptureAction:
		p.resp.Action = val
	case envCaptureMessageID:
		p.resp.MessageID = val
	case envCaptureRelatesTo:
		p.resp.RelatesTo = val
	case envCaptureFaultCode:
		p.fault.Code = val
	case envCaptureFaultSubcode:
		p.fault.Subcode = val
	case envCaptureFaultReason:
		p.fault.Reason = val
	}
	p.captureKind = envCaptureNone
}
