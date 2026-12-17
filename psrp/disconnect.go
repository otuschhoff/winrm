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
	"time"

	"github.com/otuschhoff/winrm/wsman"
)

const (
	actionShellDisconnect = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect"
	actionShellReconnect  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Reconnect"
	actionShellConnect    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Connect"

	shellResourceURI = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
)

// ShellInfo describes a remote WS-Man/PSRP shell returned by EnumerateShells.
type ShellInfo struct {
	ShellID      string
	Name         string
	ResourceURI  string
	Owner        string
	ClientIP     string
	State        string
	IdleTimeout  string
	ShellRunTime string
}

// EnumerateShells lists active and disconnected WS-Man/PSRP shells on the remote host.
// If resourceURI is empty, all Windows Remote Shells are enumerated.
func EnumerateShells(ctx context.Context, client *wsman.Client, resourceURI string) ([]ShellInfo, error) {
	if client == nil {
		return nil, errors.New("wsman client is required")
	}
	targetURI := strings.TrimSpace(resourceURI)
	if targetURI == "" {
		targetURI = shellResourceURI
	}
	enum, err := client.Enumerate(ctx, wsman.EnumerateOptions{
		RequestOptions: wsman.RequestOptions{
			ResourceURI: targetURI,
		},
		Optimize: true,
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate remote shells: %w", err)
	}
	defer func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_ = enum.Release(relCtx)
		cancel()
	}()

	var shells []ShellInfo
	for {
		batch, done, pullErr := enum.NextBatch(ctx)
		if pullErr != nil {
			return shells, fmt.Errorf("pull remote shell enumeration: %w", pullErr)
		}
		parsed, parseErr := decodeShellBatch(batch)
		if parseErr != nil {
			return shells, parseErr
		}
		shells = append(shells, parsed...)
		if done {
			break
		}
	}
	return shells, nil
}

func decodeShellBatch(batch [][]byte) ([]ShellInfo, error) {
	out := make([]ShellInfo, 0, len(batch))
	for _, raw := range batch {
		info, err := parseShellInfo(raw)
		if err != nil {
			return nil, err
		}
		if info.ShellID != "" {
			out = append(out, info)
		}
	}
	return out, nil
}

func parseShellInfo(raw []byte) (ShellInfo, error) {
	var info ShellInfo
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return info, nil
		}
		if err != nil {
			return info, fmt.Errorf("parse shell enumeration item: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var text string
		switch se.Name.Local {
		case "ShellId", "Name", "ResourceUri", "Owner", "ClientIP", "State", "IdleTimeOut", "ShellRunTime":
			if err := dec.DecodeElement(&text, &se); err != nil {
				return info, fmt.Errorf("decode shell field %s: %w", se.Name.Local, err)
			}
			assignShellInfoField(&info, se.Name.Local, strings.TrimSpace(text))
		}
	}
}

func assignShellInfoField(info *ShellInfo, field, value string) {
	switch field {
	case "ShellId":
		info.ShellID = value
	case "Name":
		info.Name = value
	case "ResourceUri":
		info.ResourceURI = value
	case "Owner":
		info.Owner = value
	case "ClientIP":
		info.ClientIP = value
	case "State":
		info.State = value
	case "IdleTimeOut":
		info.IdleTimeout = value
	case "ShellRunTime":
		info.ShellRunTime = value
	}
}

// Disconnect detaches from the remote PSRP RunspacePool while keeping it alive
// on the server (MS-WSMV §3.1.4.1.33 / MS-PSRP v2.2+). If idleTimeout > 0, it
// requests that idle timeout on the disconnected shell.
func (p *RunspacePool) Disconnect(ctx context.Context, idleTimeout time.Duration) error {
	if p == nil || p.shell == nil {
		return errors.New("runspace pool is not initialized")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return errors.New("runspace pool is already closed")
	}
	p.state = RunspacePoolDisconnecting
	p.mu.Unlock()

	var body bytes.Buffer
	body.WriteString(`<rsp:Disconnect>`)
	if idleTimeout > 0 {
		secs := max(1, int(idleTimeout/time.Second))
		_, _ = fmt.Fprintf(&body, `<rsp:IdleTimeOut>PT%dS</rsp:IdleTimeOut>`, secs)
	}
	body.WriteString(`</rsp:Disconnect>`)

	_, err := p.shell.client.Call(ctx, wsman.RequestOptions{
		ResourceURI: p.shell.resourceURI,
		Action:      actionShellDisconnect,
		Selectors:   []wsman.Selector{{Name: "ShellId", Value: p.shell.shellID}},
	}, body.Bytes())
	if err != nil {
		return fmt.Errorf("disconnect PSRP shell %s: %w", p.shell.shellID, err)
	}

	p.mu.Lock()
	p.state = RunspacePoolDisconnected
	p.closed = true
	p.mu.Unlock()
	return nil
}

// ReconnectRunspacePool reattaches to a previously disconnected PSRP shell on
// the same client using WS-Man Reconnect (MS-WSMV §3.1.4.1.34).
func ReconnectRunspacePool(ctx context.Context, client *wsman.Client, shellID string, opts PoolOptions) (*RunspacePool, error) {
	if client == nil {
		return nil, errors.New("wsman client is required")
	}
	shellID = strings.TrimSpace(shellID)
	if shellID == "" {
		return nil, errors.New("shell ID is required to reconnect")
	}
	resourceURI := resolveResourceURI(opts)
	_, err := client.Call(ctx, wsman.RequestOptions{
		ResourceURI: resourceURI,
		Action:      actionShellReconnect,
		Selectors:   []wsman.Selector{{Name: "ShellId", Value: shellID}},
	}, []byte(`<rsp:Reconnect/>`))
	if err != nil {
		return nil, fmt.Errorf("reconnect PSRP shell %s: %w", shellID, err)
	}

	poolID, parseErr := ParseGUID(shellID)
	if parseErr != nil {
		poolID = NewGUID()
	}
	pool := &RunspacePool{
		id: poolID,
		shell: &wsmanShell{
			client:      client,
			resourceURI: resourceURI,
			shellID:     shellID,
		},
		fragmenter: NewFragmenter(maxFragmentBlobSize(client)),
		defrag:     NewDefragmenter(DefaultMaxMessageBytes),
		host:       opts.Host,
		state:      RunspacePoolOpened,
	}
	return pool, nil
}

// ConnectRunspacePool connects to an existing disconnected PSRP shell from a
// new client using WS-Man Connect with SESSION_CAPABILITY + CONNECT_RUNSPACEPOOL.
func ConnectRunspacePool(ctx context.Context, client *wsman.Client, shellID string, opts PoolOptions) (*RunspacePool, error) {
	if client == nil {
		return nil, errors.New("wsman client is required")
	}
	shellID = strings.TrimSpace(shellID)
	if shellID == "" {
		return nil, errors.New("shell ID is required to connect")
	}
	poolID, parseErr := ParseGUID(shellID)
	if parseErr != nil {
		poolID = NewGUID()
	}
	frag := NewFragmenter(maxFragmentBlobSize(client))
	connectFrags, err := buildConnectFragments(poolID, frag)
	if err != nil {
		return nil, err
	}
	resourceURI := resolveResourceURI(opts)
	body := fmt.Sprintf(
		`<rsp:Connect><connectXml xmlns="http://schemas.microsoft.com/powershell">%s</connectXml></rsp:Connect>`,
		base64.StdEncoding.EncodeToString(connectFrags),
	)
	resp, err := client.Call(ctx, wsman.RequestOptions{
		ResourceURI: resourceURI,
		Action:      actionShellConnect,
		Selectors:   []wsman.Selector{{Name: "ShellId", Value: shellID}},
	}, []byte(body))
	if err != nil {
		return nil, fmt.Errorf("connect PSRP shell %s: %w", shellID, err)
	}

	pool := &RunspacePool{
		id: poolID,
		shell: &wsmanShell{
			client:      client,
			resourceURI: resourceURI,
			shellID:     shellID,
		},
		fragmenter: frag,
		defrag:     NewDefragmenter(DefaultMaxMessageBytes),
		host:       opts.Host,
		state:      RunspacePoolConnecting,
	}
	if b64 := extractElementText(resp.Body, "connectResponseXml"); b64 != "" {
		raw, decErr := base64.StdEncoding.DecodeString(b64)
		if decErr != nil {
			return nil, fmt.Errorf("decode PSRP connectResponseXml: %w", decErr)
		}
		if procErr := pool.processReceiveChunks(ctx, []receiveStreamChunk{{Name: psrpStreamStdout, Data: raw}}, nil); procErr != nil {
			return nil, fmt.Errorf("process PSRP connectResponseXml: %w", procErr)
		}
	}
	if pool.State() != RunspacePoolOpened {
		if err := pool.waitUntilOpened(ctx); err != nil {
			return nil, err
		}
	}
	return pool, nil
}

func buildConnectFragments(poolID GUID, frag *Fragmenter) ([]byte, error) {
	capPayload, err := MarshalCLIXML(&PSObject{
		Extended: map[string]any{
			"protocolversion":      PSVersion("2.3"),
			"PSVersion":            PSVersion("2.0"),
			"SerializationVersion": PSVersion("1.1.0.1"),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal SESSION_CAPABILITY: %w", err)
	}
	capWire, err := (Message{
		Destination:    DestinationServer,
		Type:           MessageSessionCapability,
		RunspacePoolID: poolID,
		Data:           capPayload,
	}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	connPayload, err := MarshalCLIXML(&PSObject{})
	if err != nil {
		return nil, fmt.Errorf("marshal CONNECT_RUNSPACEPOOL: %w", err)
	}
	connWire, err := (Message{
		Destination:    DestinationServer,
		Type:           MessageConnectRunspacePool,
		RunspacePoolID: poolID,
		Data:           connPayload,
	}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, wire := range [][]byte{capWire, connWire} {
		chunks, fragErr := frag.Fragment(wire)
		if fragErr != nil {
			return nil, fragErr
		}
		for _, ch := range chunks {
			out.Write(ch)
		}
	}
	return out.Bytes(), nil
}
