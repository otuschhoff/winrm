package winrm

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/otuschhoff/winrm/soap"
)

// Well-known Windows WS-Management fault codes surfaced in SOAPFaultError.WSManCode.
const (
	WSManCodeOperationTimeout = "2150858793"
	WSManCodeAccessDenied     = "5"
	WSManCodeInvalidSelectors = "2150858843"
)

const (
	faultAction           = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault"
	createResponseAction  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse"
	commandResponseAction = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse"
	receiveResponseAction = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse"
	commandStateDone      = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
	wsmanHRESULTDenied    = "2147942405"
	wsmanHexDenied        = "0x80070005"
	streamNameStdout      = "stdout"
	streamNameStderr      = "stderr"
)

// ErrOperationTimeout indicates a WS-Management Receive idle timeout fault.
var ErrOperationTimeout = errors.New("WS-Management operation timeout")

// SOAPFaultError describes a SOAP/WS-Management fault without retaining the
// complete response, which may contain sensitive endpoint data.
type SOAPFaultError struct {
	Code      string
	Subcode   string
	Reason    string
	WSManCode string
}

func (e *SOAPFaultError) Error() string {
	detail := e.Reason
	if detail == "" {
		detail = e.Subcode
	}
	if detail == "" {
		detail = e.Code
	}
	if detail == "" {
		detail = "unknown fault"
	}
	if e.WSManCode != "" {
		return fmt.Sprintf("WS-Management fault %s: %s", e.WSManCode, detail)
	}
	return "WS-Management fault: " + detail
}

// Is reports whether the SOAP fault matches target (such as ErrOperationTimeout).
func (e *SOAPFaultError) Is(target error) bool {
	return target == ErrOperationTimeout && e.WSManCode == WSManCodeOperationTimeout
}

// IsAccessDenied reports whether err contains a SOAPFaultError indicating
// Windows ERROR_ACCESS_DENIED (WS-Man code 5 / 2147942405 / 0x80070005).
func IsAccessDenied(err error) bool {
	fault, ok := errors.AsType[*SOAPFaultError](err)
	if !ok {
		return false
	}
	return fault.WSManCode == WSManCodeAccessDenied ||
		fault.WSManCode == wsmanHRESULTDenied ||
		strings.EqualFold(fault.WSManCode, wsmanHexDenied)
}

// IsInvalidSelectors reports whether err contains a SOAPFaultError indicating
// WS-Man InvalidSelectors (2150858843), typically meaning a remote shell or
// runspace has expired or been deleted.
func IsInvalidSelectors(err error) bool {
	fault, ok := errors.AsType[*SOAPFaultError](err)
	return ok && fault.WSManCode == WSManCodeInvalidSelectors
}

// HTTPStatusCode extracts the HTTP status code from a WinRM transport error
// (including HTTP status, content-type, and Kerberos transport errors).
func HTTPStatusCode(err error) (int, bool) {
	if statusErr, ok := errors.AsType[interface {
		error
		HTTPStatusCode() int
	}](err); ok && statusErr.HTTPStatusCode() != 0 {
		return statusErr.HTTPStatusCode(), true
	}
	if krbErr, ok := errors.AsType[*KerberosError](err); ok && krbErr.StatusCode != 0 {
		return krbErr.StatusCode, true
	}
	return 0, false
}

// ExecuteCommandError describes a failure parsing a WinRM command or shell response.
type ExecuteCommandError struct {
	Inner error
	Body  string
}

func (e *ExecuteCommandError) Error() string {
	if e.Inner == nil {
		return "error"
	}

	return e.Inner.Error()
}

// Unwrap returns the underlying error.
func (e *ExecuteCommandError) Unwrap() error {
	return e.Inner
}

type parsedOutputStream struct {
	name    string
	encoded []byte
}

type parsedSOAPEnvelope struct {
	hasAction    bool
	action       string
	hasFault     bool
	faultCode    string
	faultSubcode string
	faultReason  string
	wsmanCode    string
	hasShellID   bool
	shellID      string
	hasCommandID bool
	commandID    string
	commandIDs   []string
	streams      []parsedOutputStream
	done         bool
	hasExitCode  bool
	exitCode     string
}

func (env *parsedSOAPEnvelope) faultError() *SOAPFaultError {
	return &SOAPFaultError{
		Code:      strings.TrimSpace(env.faultCode),
		Subcode:   strings.TrimSpace(env.faultSubcode),
		Reason:    strings.TrimSpace(env.faultReason),
		WSManCode: strings.TrimSpace(env.wsmanCode),
	}
}

type soapEnvelopeScanner struct {
	env            parsedSOAPEnvelope
	collectStreams bool
	stack          []xml.Name
	inFault        int
	inFaultCode    int
	inFaultSubcode int
	inFaultReason  int
	inCommandState int
	captureKind    uint8
	captureBuf     []byte
	streamName     string
}

const (
	captureNone uint8 = iota
	captureAction
	captureFaultCode
	captureFaultSubcode
	captureFaultReason
	captureShellID
	captureCommandID
	captureStream
	captureExitCode
)

func parseSOAPEnvelope(response string, collectStreams bool) (*parsedSOAPEnvelope, error) {
	decoder := xml.NewDecoder(strings.NewReader(response))
	scanner := soapEnvelopeScanner{collectStreams: collectStreams}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return &scanner.env, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode soap xml: %w", err)
		}
		switch tok := token.(type) {
		case xml.StartElement:
			scanner.handleStart(tok)
		case xml.CharData:
			if scanner.captureKind != captureNone {
				scanner.captureBuf = append(scanner.captureBuf, tok...)
			}
		case xml.EndElement:
			scanner.handleEnd(tok)
		}
	}
}

func (s *soapEnvelopeScanner) handleStart(start xml.StartElement) {
	s.stack = append(s.stack, start.Name)
	switch start.Name.Space {
	case soap.NS_ADDRESSING:
		if start.Name.Local == "Action" && !s.env.hasAction {
			s.startCapture(captureAction)
		}
	case soap.NS_SOAP_ENV:
		s.handleSOAPEnvStart(start.Name.Local)
	case soap.NS_WSMAN_FAULT:
		s.handleWSManFaultStart(start)
	case soap.NS_WIN_SHELL:
		s.handleWinShellStart(start)
	}
}

func (s *soapEnvelopeScanner) handleWSManFaultStart(start xml.StartElement) {
	switch start.Name.Local {
	case "WSManFault":
		if s.env.wsmanCode == "" {
			if code, ok := findXMLAttr(start.Attr, "Code"); ok {
				s.env.wsmanCode = code
			}
		}
	case "ProviderFault":
		if strings.TrimSpace(s.env.faultReason) == "" {
			s.startCapture(captureFaultReason)
		}
	}
}

func (s *soapEnvelopeScanner) handleSOAPEnvStart(local string) {
	switch local {
	case "Fault":
		s.inFault++
		s.env.hasFault = true
	case "Code":
		if s.inFault > 0 {
			s.inFaultCode++
		}
	case "Subcode":
		if s.inFaultCode > 0 {
			s.inFaultSubcode++
		}
	case "Reason":
		if s.inFault > 0 {
			s.inFaultReason++
		}
	case "Value":
		if s.inFaultSubcode > 0 && s.env.faultSubcode == "" {
			s.startCapture(captureFaultSubcode)
		} else if s.inFaultCode > 0 && s.inFaultSubcode == 0 && s.env.faultCode == "" {
			s.startCapture(captureFaultCode)
		}
	case "Text":
		if s.inFaultReason > 0 && s.env.faultReason == "" {
			s.startCapture(captureFaultReason)
		}
	}
}

func (s *soapEnvelopeScanner) handleWinShellStart(start xml.StartElement) {
	switch start.Name.Local {
	case "ShellId":
		if !s.env.hasShellID {
			s.startCapture(captureShellID)
		}
	case "CommandId":
		if !s.env.hasCommandID {
			s.startCapture(captureCommandID)
		}
	case "Stream":
		s.handleStreamStart(start.Attr)
	case "CommandState":
		s.handleCommandStateStart(start.Attr)
	case "ExitCode":
		if s.inCommandState > 0 && !s.env.hasExitCode {
			s.startCapture(captureExitCode)
		}
	}
}

func (s *soapEnvelopeScanner) handleStreamStart(attrs []xml.Attr) {
	if cmdID, ok := findXMLAttr(attrs, "CommandId"); ok {
		s.env.commandIDs = append(s.env.commandIDs, cmdID)
	}
	if !s.collectStreams {
		return
	}
	if name, ok := findXMLAttr(attrs, "Name"); ok && (name == streamNameStdout || name == streamNameStderr) {
		s.streamName = name
		s.startCapture(captureStream)
	}
}

func (s *soapEnvelopeScanner) handleCommandStateStart(attrs []xml.Attr) {
	s.inCommandState++
	if cmdID, ok := findXMLAttr(attrs, "CommandId"); ok {
		s.env.commandIDs = append(s.env.commandIDs, cmdID)
	}
	if state, ok := findXMLAttr(attrs, "State"); ok && state == commandStateDone {
		s.env.done = true
	}
}

func (s *soapEnvelopeScanner) startCapture(kind uint8) {
	s.captureKind = kind
	s.captureBuf = s.captureBuf[:0]
}

func (s *soapEnvelopeScanner) handleEnd(end xml.EndElement) {
	if s.captureKind != captureNone {
		s.finishCapture()
	}
	if len(s.stack) > 0 {
		s.stack = s.stack[:len(s.stack)-1]
	}
	switch end.Name.Space {
	case soap.NS_SOAP_ENV:
		switch end.Name.Local {
		case "Fault":
			s.inFault = max(0, s.inFault-1)
		case "Code":
			s.inFaultCode = max(0, s.inFaultCode-1)
		case "Subcode":
			s.inFaultSubcode = max(0, s.inFaultSubcode-1)
		case "Reason":
			s.inFaultReason = max(0, s.inFaultReason-1)
		}
	case soap.NS_WIN_SHELL:
		if end.Name.Local == "CommandState" {
			s.inCommandState = max(0, s.inCommandState-1)
		}
	}
}

func (s *soapEnvelopeScanner) finishCapture() {
	switch s.captureKind {
	case captureAction:
		s.env.hasAction = true
		s.env.action = strings.TrimSpace(string(s.captureBuf))
	case captureFaultCode:
		s.env.faultCode = string(s.captureBuf)
	case captureFaultSubcode:
		s.env.faultSubcode = string(s.captureBuf)
	case captureFaultReason:
		s.env.faultReason = string(s.captureBuf)
	case captureShellID:
		s.env.hasShellID = true
		s.env.shellID = strings.TrimSpace(string(s.captureBuf))
	case captureCommandID:
		s.env.hasCommandID = true
		s.env.commandID = strings.TrimSpace(string(s.captureBuf))
	case captureStream:
		encoded := make([]byte, len(s.captureBuf))
		copy(encoded, s.captureBuf)
		s.env.streams = append(s.env.streams, parsedOutputStream{
			name:    s.streamName,
			encoded: encoded,
		})
	case captureExitCode:
		s.env.hasExitCode = true
		s.env.exitCode = strings.TrimSpace(string(s.captureBuf))
	}
	s.captureKind = captureNone
}

func findXMLAttr(attrs []xml.Attr, local string) (string, bool) {
	for _, attr := range attrs {
		if attr.Name.Local == local {
			return attr.Value, true
		}
	}
	return "", false
}

func parseSOAPFaultResponse(response string) (*SOAPFaultError, error) {
	env, err := parseSOAPEnvelope(response, false)
	if err != nil {
		return nil, fmt.Errorf("parse SOAP fault: %w", err)
	}
	if env.hasFault || (env.hasAction && env.action == faultAction) {
		return env.faultError(), nil
	}
	if !env.hasAction {
		return nil, errors.New("parse SOAP fault action: missing required element //a:Action")
	}
	return nil, fmt.Errorf("response action %q is not a SOAP fault", env.action)
}

func parseResponseID(response, expectedAction, idName string, extract func(*parsedSOAPEnvelope) (string, bool)) (string, error) {
	env, err := parseSOAPEnvelope(response, false)
	if err != nil {
		return "", &ExecuteCommandError{Inner: fmt.Errorf("parsing xml response: %w", err), Body: response}
	}
	if !env.hasAction {
		return "", &ExecuteCommandError{Inner: errors.New("getting response action: missing required element //a:Action"), Body: response}
	}
	if env.action == faultAction {
		return "", &ExecuteCommandError{Inner: env.faultError(), Body: response}
	}
	if env.action != expectedAction {
		return "", &ExecuteCommandError{Inner: fmt.Errorf("unsupported action: %v", env.action), Body: response}
	}
	id, present := extract(env)
	if !present {
		return "", &ExecuteCommandError{Inner: fmt.Errorf("finding //rsp:%s: missing required element //rsp:%s", idName, idName), Body: response}
	}
	if id == "" {
		return "", &ExecuteCommandError{Inner: fmt.Errorf("missing required %s", idName), Body: response}
	}
	return id, nil
}

// ParseOpenShellResponse extracts the ShellId from a WS-Transfer CreateResponse envelope.
func ParseOpenShellResponse(response string) (string, error) {
	return parseResponseID(response, createResponseAction, "ShellId", func(env *parsedSOAPEnvelope) (string, bool) {
		return env.shellID, env.hasShellID
	})
}

// ParseExecuteCommandResponse extracts the CommandId from a WS-Man CommandResponse envelope.
func ParseExecuteCommandResponse(response string) (string, error) {
	return parseResponseID(response, commandResponseAction, "CommandId", func(env *parsedSOAPEnvelope) (string, bool) {
		return env.commandID, env.hasCommandID
	})
}

// ParseSlurpOutputErrResponse parses a WinRM ReceiveResponse envelope and writes decoded stdout and stderr streams.
func ParseSlurpOutputErrResponse(response string, stdout, stderr io.Writer) (bool, int, error) {
	return parseSlurpOutputErrResponse(response, stdout, stderr, "")
}

func parseSlurpOutputErrResponse(response string, stdout, stderr io.Writer, expectedCommandID string) (bool, int, error) {
	env, err := parseSOAPEnvelope(response, true)
	if err != nil {
		return false, 0, err
	}
	if validateErr := validateOutputEnvelope(env, expectedCommandID); validateErr != nil {
		return false, 0, validateErr
	}

	var decodeBuf []byte
	for _, stream := range env.streams {
		target := stderr
		if stream.name == streamNameStdout {
			target = stdout
		}
		if target == nil {
			continue
		}
		var writeErr error
		decodeBuf, writeErr = writeOutputStreamBytes(target, stream.name, stream.encoded, decodeBuf)
		if writeErr != nil {
			return false, 0, writeErr
		}
	}

	return outputCompletion(env)
}

// ParseSlurpOutputResponse parses a WinRM ReceiveResponse envelope and writes the requested stream ("stdout" or "stderr").
func ParseSlurpOutputResponse(response string, stream io.Writer, streamType string) (bool, int, error) {
	switch streamType {
	case streamNameStdout:
		return parseSlurpOutputErrResponse(response, stream, nil, "")
	case streamNameStderr:
		return parseSlurpOutputErrResponse(response, nil, stream, "")
	default:
		return false, 0, fmt.Errorf("unsupported stream %q", streamType)
	}
}

func validateOutputEnvelope(env *parsedSOAPEnvelope, expectedCommandID string) error {
	if !env.hasAction {
		return errors.New("getting response action: missing required element //a:Action")
	}
	if env.action == faultAction {
		return env.faultError()
	}
	if env.action != receiveResponseAction {
		return fmt.Errorf("unsupported action: %s", env.action)
	}
	if expectedCommandID == "" {
		return nil
	}
	if len(env.commandIDs) == 0 {
		return errors.New("missing command ID in output response")
	}
	for _, actual := range env.commandIDs {
		if strings.TrimSpace(actual) != expectedCommandID {
			return fmt.Errorf("unexpected command ID %q, expected %q", strings.TrimSpace(actual), expectedCommandID)
		}
	}
	return nil
}

func outputCompletion(env *parsedSOAPEnvelope) (bool, int, error) {
	if !env.done {
		return false, 0, nil
	}
	if !env.hasExitCode {
		return false, 0, errors.New("missing required ExitCode: missing required element //rsp:CommandState/rsp:ExitCode")
	}
	exitCode, err := strconv.Atoi(env.exitCode)
	if err != nil {
		return false, 0, fmt.Errorf("parse command exit code %q: %w", env.exitCode, err)
	}
	return true, exitCode, nil
}

func writeOutputStreamBytes(writer io.Writer, stream string, encoded, decodeBuf []byte) ([]byte, error) {
	needed := base64.StdEncoding.DecodedLen(len(encoded))
	if decodeBuf == nil || cap(decodeBuf) < needed {
		decodeBuf = make([]byte, needed)
	} else {
		decodeBuf = decodeBuf[:needed]
	}
	n, err := base64.StdEncoding.Decode(decodeBuf, encoded)
	if err != nil {
		return decodeBuf, fmt.Errorf("decode %s stream: %w", stream, err)
	}
	written, err := writer.Write(decodeBuf[:n])
	if err != nil {
		return decodeBuf, fmt.Errorf("write %s stream: %w", stream, err)
	}
	if written != n {
		return decodeBuf, fmt.Errorf("write %s stream: %w", stream, io.ErrShortWrite)
	}
	return decodeBuf, nil
}
