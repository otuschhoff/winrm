package winrm

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/winrm/soap"
)

const (
	uuidVersion4Mask   = 0x0f
	uuidVersion4Bits   = 0x40
	uuidVariantMask    = 0x3f
	uuidVariantRFC4122 = 0x80

	wsAddressingAnonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
	winShellResourceURI   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"
	actionTransferCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actionTransferDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	actionShellCommand    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	actionShellReceive    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	actionShellSend       = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send"
	actionShellSignal     = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"
	shellSignalPrefix     = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/"

	shellOptionNoProfile   = "WINRS_NOPROFILE"
	shellOptionCodepage    = "WINRS_CODEPAGE"
	shellOptionConsoleMode = "WINRS_CONSOLEMODE_STDIN"
	shellOptionSkipCmd     = "WINRS_SKIP_CMD_SHELL"
	shellCodepageUTF8      = "65001"
	shellInputStream       = "stdin"
	shellOutputStreams     = "stdout stderr"
)

func wrapCDATA(s string) string {
	return "<![CDATA[" + strings.ReplaceAll(s, "]]>", "]]]]><![CDATA[>") + "]]>"
}

func genUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("generate uuid: %v", err))
	}
	// RFC 4122 section 4.4: version 4, variant 2 (10xx).
	b[6] = (b[6] & uuidVersion4Mask) | uuidVersion4Bits
	b[8] = (b[8] & uuidVariantMask) | uuidVariantRFC4122
	return fmt.Sprintf("uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func defaultHeaders(message *soap.SoapMessage, url string, params *Parameters) *soap.SoapHeader {
	return message.
		Header().
		To(url).
		ReplyTo(wsAddressingAnonymous).
		MaxEnvelopeSize(params.EnvelopeSize).
		Id(genUUID()).
		Locale(params.Locale).
		Timeout(params.Timeout)
}

// ShellOptions configures optional WS-Management Shell creation properties.
type ShellOptions struct {
	// Env sets environment variables on the remote shell via rsp:Environment.
	Env map[string]string
	// WorkingDirectory sets the initial working directory via rsp:WorkingDirectory.
	WorkingDirectory string
	// IdleTimeout sets the shell idle timeout (ISO 8601 duration, e.g. "PT600S") via rsp:IdleTimeOut.
	IdleTimeout string
}

// NewOpenShellRequest constructs a WS-Transfer Create request for a default WinRM shell.
func NewOpenShellRequest(uri string, params *Parameters) *soap.SoapMessage {
	return NewOpenShellRequestWithOptions(uri, params, ShellOptions{})
}

// NewOpenShellRequestWithOptions constructs a WS-Transfer Create request for a WinRM Shell
// with optional environment variables, working directory, and idle timeout.
func NewOpenShellRequestWithOptions(uri string, params *Parameters, opts ShellOptions) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}

	message := soap.NewMessage()
	defaultHeaders(message, uri, params).
		Action(actionTransferCreate).
		ResourceURI(winShellResourceURI).
		AddOption(soap.NewHeaderOption(shellOptionNoProfile, "FALSE")).
		AddOption(soap.NewHeaderOption(shellOptionCodepage, shellCodepageUTF8)).
		Build()

	body := message.CreateBodyElement("Shell", soap.DOM_NS_WIN_SHELL)
	input := message.CreateElement(body, "InputStreams", soap.DOM_NS_WIN_SHELL)
	input.SetContent(shellInputStream)
	output := message.CreateElement(body, "OutputStreams", soap.DOM_NS_WIN_SHELL)
	output.SetContent(shellOutputStreams)
	if opts.IdleTimeout != "" {
		idle := message.CreateElement(body, "IdleTimeOut", soap.DOM_NS_WIN_SHELL)
		idle.SetContent(opts.IdleTimeout)
	}
	if opts.WorkingDirectory != "" {
		wd := message.CreateElement(body, "WorkingDirectory", soap.DOM_NS_WIN_SHELL)
		wd.SetContent(opts.WorkingDirectory)
	}
	if len(opts.Env) > 0 {
		envEl := message.CreateElement(body, "Environment", soap.DOM_NS_WIN_SHELL)
		keys := make([]string, 0, len(opts.Env))
		for k := range opts.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			v := message.CreateElement(envEl, "Variable", soap.DOM_NS_WIN_SHELL)
			v.SetAttr("Name", k)
			v.SetContent(opts.Env[k])
		}
	}

	return message
}

// NewDeleteShellRequest constructs a WS-Transfer Delete request for shellID.
func NewDeleteShellRequest(uri, shellID string, params *Parameters) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}
	message := soap.NewMessage()
	defaultHeaders(message, uri, params).
		Action(actionTransferDelete).
		ShellId(shellID).
		ResourceURI(winShellResourceURI).
		Build()

	message.NewBody()

	return message
}

// NewExecuteCommandRequest constructs a WinRM Command request for shellID.
func NewExecuteCommandRequest(uri, shellID, command string, arguments []string, params *Parameters) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}
	message := soap.NewMessage()
	defaultHeaders(message, uri, params).
		Action(actionShellCommand).
		ResourceURI(winShellResourceURI).
		ShellId(shellID).
		AddOption(soap.NewHeaderOption(shellOptionConsoleMode, "TRUE")).
		AddOption(soap.NewHeaderOption(shellOptionSkipCmd, "FALSE")).
		Build()

	body := message.CreateBodyElement("CommandLine", soap.DOM_NS_WIN_SHELL)

	// Wrap command and arguments in CDATA (escaping any embedded "]]>") so shell metacharacters are preserved.
	commandElement := message.CreateElement(body, "Command", soap.DOM_NS_WIN_SHELL)
	commandElement.SetContent(wrapCDATA(command))

	for _, arg := range arguments {
		argumentsElement := message.CreateElement(body, "Arguments", soap.DOM_NS_WIN_SHELL)
		argumentsElement.SetContent(wrapCDATA(arg))
	}

	return message
}

// NewGetOutputRequest constructs a WinRM Receive request for the specified streams.
func NewGetOutputRequest(uri, shellID, commandID, streams string, params *Parameters) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}
	message := soap.NewMessage()
	defaultHeaders(message, uri, params).
		Action(actionShellReceive).
		ResourceURI(winShellResourceURI).
		ShellId(shellID).
		Build()

	receive := message.CreateBodyElement("Receive", soap.DOM_NS_WIN_SHELL)
	desiredStreams := message.CreateElement(receive, "DesiredStream", soap.DOM_NS_WIN_SHELL)
	desiredStreams.SetAttr("CommandId", commandID)
	desiredStreams.SetContent(streams)

	return message
}

// NewSendInputRequest constructs a WinRM Send request for stdin data.
func NewSendInputRequest(uri, shellID, commandID string, input []byte, eof bool, params *Parameters) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}
	message := soap.NewMessage()

	defaultHeaders(message, uri, params).
		Action(actionShellSend).
		ResourceURI(winShellResourceURI).
		ShellId(shellID).
		Build()

	content := base64.StdEncoding.EncodeToString(input)

	send := message.CreateBodyElement("Send", soap.DOM_NS_WIN_SHELL)
	streams := message.CreateElement(send, "Stream", soap.DOM_NS_WIN_SHELL)
	streams.SetAttr("Name", shellInputStream)
	streams.SetAttr("CommandId", commandID)
	streams.SetContent(content)
	if eof {
		streams.SetAttr("End", "true")
	}
	return message
}

// NewSignalRequest constructs a WinRM Signal terminate request for commandID.
func NewSignalRequest(uri string, shellID string, commandID string, params *Parameters) *soap.SoapMessage {
	return newSignalRequest(uri, shellID, commandID, "terminate", params)
}

// NewCtrlCRequest sends a console interrupt without terminating the WinRM command.
func NewCtrlCRequest(uri, shellID, commandID string, params *Parameters) *soap.SoapMessage {
	return newSignalRequest(uri, shellID, commandID, "ctrl_c", params)
}

func newSignalRequest(uri, shellID, commandID, signalCode string, params *Parameters) *soap.SoapMessage {
	if params == nil {
		params = DefaultParameters
	}
	message := soap.NewMessage()

	defaultHeaders(message, uri, params).
		Action(actionShellSignal).
		ResourceURI(winShellResourceURI).
		ShellId(shellID).
		Build()

	signal := message.CreateBodyElement("Signal", soap.DOM_NS_WIN_SHELL)
	signal.SetAttr("CommandId", commandID)
	code := message.CreateElement(signal, "Code", soap.DOM_NS_WIN_SHELL)
	code.SetContent(shellSignalPrefix + signalCode)

	return message
}
