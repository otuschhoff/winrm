package psrp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/otuschhoff/winrm/wsman"
)

// Well-known PowerShell Remoting session configuration names.
const (
	DefaultConfiguration  = "Microsoft.PowerShell"
	ExchangeConfiguration = "Microsoft.Exchange"
)

const (
	powershellResourcePrefix = "http://schemas.microsoft.com/powershell/"

	actionShellCommand = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	actionShellSend    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send"
	actionShellReceive = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	actionShellSignal  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"

	signalTerminate = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/powershell_terminate"

	commandStateDoneSuffix = "/CommandState/Done"

	psrpSelectorShellID = "ShellId"
	psrpStreamStdout    = "stdout"
	psrpInputStreams    = "stdin pr"

	// soapEnvelopeOverhead reserves space for SOAP headers/body around base64 fragments.
	soapEnvelopeOverhead = 4096
	minFragmentBlobSize  = 1024
	base64RawBytesGroup  = 3
	base64EncCharsGroup  = 4
)

type wsmanShell struct {
	client      *wsman.Client
	resourceURI string
	shellID     string
}

type receiveStreamChunk struct {
	Name      string
	CommandID string
	End       bool
	Data      []byte
}

type receiveResult struct {
	Chunks []receiveStreamChunk
	Done   bool
}

func resolveResourceURI(opts PoolOptions) string {
	if uri := strings.TrimSpace(opts.ResourceURI); uri != "" {
		return uri
	}
	cfg := strings.TrimSpace(opts.ConfigurationName)
	if cfg == "" {
		cfg = DefaultConfiguration
	}
	if strings.HasPrefix(cfg, "http://") || strings.HasPrefix(cfg, "https://") {
		return cfg
	}
	return powershellResourcePrefix + cfg
}

func maxFragmentBlobSize(client *wsman.Client) int {
	if client == nil || client.Base() == nil || client.Base().EnvelopeSize <= soapEnvelopeOverhead {
		return DefaultMaxFragmentSize
	}
	// Account for 4/3 base64 expansion plus SOAP envelope overhead.
	avail := ((client.Base().EnvelopeSize - soapEnvelopeOverhead) * base64RawBytesGroup) / base64EncCharsGroup
	avail -= FragmentHeaderLength
	if avail < minFragmentBlobSize {
		return minFragmentBlobSize
	}
	return min(avail, DefaultMaxFragmentSize)
}

func openWSMANShell(ctx context.Context, client *wsman.Client, resourceURI string, creationFragments []byte) (*wsmanShell, error) {
	if client == nil {
		return nil, errors.New("wsman client is nil")
	}
	encoded := base64.StdEncoding.EncodeToString(creationFragments)
	body := fmt.Sprintf(
		`<rsp:Shell><rsp:InputStreams>%s</rsp:InputStreams><rsp:OutputStreams>%s</rsp:OutputStreams><creationXml xmlns="http://schemas.microsoft.com/powershell">%s</creationXml></rsp:Shell>`,
		psrpInputStreams, psrpStreamStdout, encoded,
	)
	respBody, err := client.Create(ctx, wsman.RequestOptions{
		ResourceURI: resourceURI,
		Options: []wsman.Option{
			{Name: "protocolversion", Value: "2.3", MustComply: true},
		},
	}, []byte(body))
	if err != nil {
		return nil, fmt.Errorf("create PSRP shell: %w", err)
	}
	shellID, err := extractShellID(respBody)
	if err != nil {
		return nil, err
	}
	return &wsmanShell{
		client:      client,
		resourceURI: resourceURI,
		shellID:     shellID,
	}, nil
}

func (s *wsmanShell) delete(ctx context.Context) error {
	if s == nil || s.client == nil || s.shellID == "" {
		return nil
	}
	err := s.client.Delete(ctx, wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Selectors:   []wsman.Selector{{Name: psrpSelectorShellID, Value: s.shellID}},
	})
	if err != nil {
		return fmt.Errorf("delete PSRP shell %s: %w", s.shellID, err)
	}
	return nil
}

func (s *wsmanShell) startCommand(ctx context.Context, commandID string, firstFragment []byte) (string, error) {
	encoded := base64.StdEncoding.EncodeToString(firstFragment)
	body := getPSRPBuf()
	defer putPSRPBuf(body)
	body.WriteString(`<rsp:CommandLine`)
	if commandID != "" {
		body.WriteString(` CommandId="`)
		if err := xml.EscapeText(body, []byte(commandID)); err != nil {
			return "", fmt.Errorf("escape command ID: %w", err)
		}
		body.WriteByte('"')
	}
	body.WriteString(`><rsp:Command></rsp:Command><rsp:Arguments>`)
	body.WriteString(encoded)
	body.WriteString(`</rsp:Arguments></rsp:CommandLine>`)

	resp, err := s.client.Call(ctx, wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Action:      actionShellCommand,
		Selectors:   []wsman.Selector{{Name: psrpSelectorShellID, Value: s.shellID}},
	}, body.Bytes())
	if err != nil {
		return "", fmt.Errorf("start PSRP pipeline command: %w", err)
	}
	if returnedID := extractElementText(resp.Body, "CommandId"); returnedID != "" {
		return returnedID, nil
	}
	return commandID, nil
}

func (s *wsmanShell) send(ctx context.Context, streamName, commandID string, fragment []byte) error {
	encoded := base64.StdEncoding.EncodeToString(fragment)
	body := getPSRPBuf()
	defer putPSRPBuf(body)
	body.WriteString(`<rsp:Send><rsp:Stream Name="`)
	if err := xml.EscapeText(body, []byte(streamName)); err != nil {
		return fmt.Errorf("escape stream name: %w", err)
	}
	body.WriteByte('"')
	if commandID != "" {
		body.WriteString(` CommandId="`)
		if err := xml.EscapeText(body, []byte(commandID)); err != nil {
			return fmt.Errorf("escape command ID: %w", err)
		}
		body.WriteByte('"')
	}
	body.WriteByte('>')
	body.WriteString(encoded)
	body.WriteString(`</rsp:Stream></rsp:Send>`)

	_, err := s.client.Call(ctx, wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Action:      actionShellSend,
		Selectors:   []wsman.Selector{{Name: psrpSelectorShellID, Value: s.shellID}},
	}, body.Bytes())
	if err != nil {
		return fmt.Errorf("send PSRP stream %s: %w", streamName, err)
	}
	return nil
}

func (s *wsmanShell) receive(ctx context.Context, commandID string) (*receiveResult, error) {
	body := getPSRPBuf()
	defer putPSRPBuf(body)
	body.WriteString(`<rsp:Receive><rsp:DesiredStream`)
	if commandID != "" {
		body.WriteString(` CommandId="`)
		if err := xml.EscapeText(body, []byte(commandID)); err != nil {
			return nil, fmt.Errorf("escape command ID: %w", err)
		}
		body.WriteByte('"')
	}
	body.WriteString(`>` + psrpStreamStdout + `</rsp:DesiredStream></rsp:Receive>`)

	resp, err := s.client.Call(ctx, wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Action:      actionShellReceive,
		Selectors:   []wsman.Selector{{Name: psrpSelectorShellID, Value: s.shellID}},
	}, body.Bytes())
	if err != nil {
		if wsman.IsOperationTimeout(err) {
			return &receiveResult{}, nil
		}
		return nil, fmt.Errorf("receive PSRP output: %w", err)
	}
	return parseReceiveResponse(resp.Body)
}

func (s *wsmanShell) signal(ctx context.Context, commandID, code string) error {
	body := getPSRPBuf()
	defer putPSRPBuf(body)
	body.WriteString(`<rsp:Signal`)
	if commandID != "" {
		body.WriteString(` CommandId="`)
		if err := xml.EscapeText(body, []byte(commandID)); err != nil {
			return fmt.Errorf("escape command ID: %w", err)
		}
		body.WriteByte('"')
	}
	body.WriteString(`><rsp:Code>`)
	if err := xml.EscapeText(body, []byte(code)); err != nil {
		return fmt.Errorf("escape signal code: %w", err)
	}
	body.WriteString(`</rsp:Code></rsp:Signal>`)

	_, err := s.client.Call(ctx, wsman.RequestOptions{
		ResourceURI: s.resourceURI,
		Action:      actionShellSignal,
		Selectors:   []wsman.Selector{{Name: psrpSelectorShellID, Value: s.shellID}},
	}, body.Bytes())
	if err != nil {
		return fmt.Errorf("signal PSRP command %s: %w", commandID, err)
	}
	return nil
}

func extractShellID(body []byte) (string, error) {
	if id := extractElementText(body, "ShellId"); id != "" {
		return id, nil
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("parse PSRP shell create response: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Selector" || attrValue(se.Attr, "Name") != "ShellId" {
			continue
		}
		var val string
		if decErr := dec.DecodeElement(&val, &se); decErr != nil {
			return "", fmt.Errorf("decode ShellId selector: %w", decErr)
		}
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			return trimmed, nil
		}
	}
	return "", errors.New("PSRP shell create response did not contain a ShellId")
}

func extractElementText(body []byte, localName string) string {
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != localName {
			continue
		}
		var text string
		if dec.DecodeElement(&text, &se) == nil {
			return strings.TrimSpace(text)
		}
		return ""
	}
}

func parseReceiveResponse(body []byte) (*receiveResult, error) {
	res := &receiveResult{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return nil, fmt.Errorf("parse PSRP Receive response: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if handleErr := handleReceiveElement(dec, se, res); handleErr != nil {
			return nil, handleErr
		}
	}
}

func handleReceiveElement(dec *xml.Decoder, se xml.StartElement, res *receiveResult) error {
	switch se.Name.Local {
	case "Stream":
		return decodeReceiveStream(dec, se, res)
	case "CommandState":
		state := attrValue(se.Attr, "State")
		if strings.HasSuffix(state, commandStateDoneSuffix) {
			res.Done = true
		}
	}
	return nil
}

func decodeReceiveStream(dec *xml.Decoder, se xml.StartElement, res *receiveResult) error {
	var encoded string
	if err := dec.DecodeElement(&encoded, &se); err != nil {
		return fmt.Errorf("decode PSRP Stream element: %w", err)
	}
	chunk := receiveStreamChunk{
		Name:      attrValue(se.Attr, "Name"),
		CommandID: attrValue(se.Attr, "CommandId"),
		End:       strings.EqualFold(attrValue(se.Attr, "End"), "true"),
	}
	trimmed := strings.TrimSpace(encoded)
	if trimmed != "" {
		raw, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return fmt.Errorf("decode PSRP Stream base64: %w", err)
		}
		chunk.Data = raw
	}
	res.Chunks = append(res.Chunks, chunk)
	return nil
}
