package psrp

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/winrm/wsman"
)

// RunspacePoolState represents the MS-PSRP §2.2.3.12 RunspacePoolState enum.
type RunspacePoolState int32

// MS-PSRP RunspacePoolState values.
const (
	RunspacePoolBeforeOpen    RunspacePoolState = 0
	RunspacePoolOpening       RunspacePoolState = 1
	RunspacePoolOpened        RunspacePoolState = 2
	RunspacePoolClosed        RunspacePoolState = 3
	RunspacePoolClosing       RunspacePoolState = 4
	RunspacePoolBroken        RunspacePoolState = 5
	RunspacePoolDisconnecting RunspacePoolState = 6
	RunspacePoolDisconnected  RunspacePoolState = 7
	RunspacePoolConnecting    RunspacePoolState = 8
)

const cleanupTimeout = 5 * time.Second

var (
	errNilRunspacePool    = errors.New("runspace pool is nil")
	errRemotePathRequired = errors.New("remote path is required")
)

// PoolOptions configures a PSRP RunspacePool session.
type PoolOptions struct {
	ConfigurationName string // e.g. "Microsoft.PowerShell", "Microsoft.Exchange", or a JEA endpoint
	ResourceURI       string // optional explicit ResourceURI override
	MinRunspaces      int    // default 1
	MaxRunspaces      int    // default 1
	MaxMessageBytes   int    // optional per-message defragmenter cap (default DefaultMaxMessageBytes)
	Host              HostUI // optional interactive callbacks
}

// RunspacePool manages a persistent MS-PSRP RunspacePool backed by a WS-Man Shell.
type RunspacePool struct {
	id         GUID
	shell      *wsmanShell
	fragmenter *Fragmenter
	defrag     *Defragmenter
	host       HostUI

	receiveMu        sync.Mutex
	mu               sync.Mutex
	state            RunspacePoolState
	closed           bool
	closeOnce        sync.Once
	closeDone        chan struct{}
	closeErr         error
	serverCapability *PSObject
	brokenReason     *ErrorRecord
	rsaKey           *rsa.PrivateKey
	sessionKey       []byte
	keyExchangeDone  chan struct{}
	keyExchangeErr   error
}

// OpenRunspacePool creates a WS-Man PowerShell shell, sends SESSION_CAPABILITY
// and INIT_RUNSPACEPOOL in creationXml, and drives the pool handshake to Opened.
func OpenRunspacePool(ctx context.Context, client *wsman.Client, opts PoolOptions) (*RunspacePool, error) {
	if client == nil {
		return nil, errors.New("wsman client is required")
	}
	minRS := opts.MinRunspaces
	if minRS <= 0 {
		minRS = 1
	}
	maxRS := max(opts.MaxRunspaces, minRS)

	poolID := NewGUID()
	frag := NewFragmenter(maxFragmentBlobSize(client))

	creationBytes, err := buildCreationFragments(poolID, frag, minRS, maxRS)
	if err != nil {
		return nil, err
	}
	shell, err := openWSMANShell(ctx, client, resolveResourceURI(opts), creationBytes)
	if err != nil {
		return nil, err
	}

	pool := &RunspacePool{
		id:         poolID,
		shell:      shell,
		fragmenter: frag,
		defrag:     NewDefragmenter(opts.MaxMessageBytes),
		host:       opts.Host,
		state:      RunspacePoolOpening,
	}

	if err := pool.waitUntilOpened(ctx); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_ = pool.Close(cleanupCtx)
		cancel()
		return nil, err
	}
	return pool, nil
}

// ID returns the RunspacePool GUID.
func (p *RunspacePool) ID() GUID {
	if p == nil {
		return ZeroGUID
	}
	return p.id
}

// ShellID returns the underlying WS-Man ShellId.
func (p *RunspacePool) ShellID() string {
	if p == nil || p.shell == nil {
		return ""
	}
	return p.shell.shellID
}

// State returns the current RunspacePoolState.
func (p *RunspacePool) State() RunspacePoolState {
	if p == nil {
		return RunspacePoolClosed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// Close deletes the remote WS-Man shell and marks the RunspacePool closed.
// Calling Close multiple times is safe and idempotent; concurrent callers
// await the same remote deletion result.
func (p *RunspacePool) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closeDone == nil {
		p.closeDone = make(chan struct{})
	}
	done := p.closeDone
	p.mu.Unlock()

	p.closeOnce.Do(func() {
		defer close(done)
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		p.closed = true
		p.state = RunspacePoolClosing
		p.mu.Unlock()

		deleteCtx := ctx
		var cancel context.CancelFunc
		if deleteCtx == nil || deleteCtx.Err() != nil {
			deleteCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
		}
		err := p.shell.delete(deleteCtx)

		p.mu.Lock()
		clear(p.sessionKey)
		p.sessionKey = nil
		p.rsaKey = nil
		p.state = RunspacePoolClosed
		p.closeErr = err
		p.mu.Unlock()
	})

	<-done
	p.mu.Lock()
	err := p.closeErr
	p.mu.Unlock()
	return err
}

// NewPipeline creates a new Pipeline targeting this RunspacePool with cmds.
func (p *RunspacePool) NewPipeline(cmds ...Command) *Pipeline {
	return &Pipeline{
		id:       NewGUID(),
		pool:     p,
		commands: append([]Command(nil), cmds...),
		state:    PipelineNotStarted,
	}
}

// RunScript executes a single PowerShell script block in this RunspacePool.
func (p *RunspacePool) RunScript(ctx context.Context, script string) (*PipelineResult, error) {
	if p == nil {
		return nil, errNilRunspacePool
	}
	pl := p.NewPipeline(Command{Name: script, IsScript: true})
	return pl.Invoke(ctx)
}

func (p *RunspacePool) receiveAndProcess(ctx context.Context, commandID string, onPipeline func(*Message) error) (*receiveResult, error) {
	p.receiveMu.Lock()
	defer p.receiveMu.Unlock()

	res, err := p.shell.receive(ctx, commandID)
	if err != nil {
		return nil, err
	}
	if procErr := p.processReceiveChunks(ctx, res.Chunks, onPipeline); procErr != nil {
		return nil, procErr
	}
	return res, nil
}

func (p *RunspacePool) waitUntilOpened(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err := p.receiveAndProcess(ctx, "", nil)
		if err != nil {
			return fmt.Errorf("open PSRP runspace pool: %w", err)
		}
		state, reason := p.stateSnapshot()
		switch state {
		case RunspacePoolOpened:
			return nil
		case RunspacePoolBroken:
			if reason != nil {
				return fmt.Errorf("PSRP runspace pool broken: %w", reason)
			}
			return errors.New("PSRP runspace pool entered Broken state")
		case RunspacePoolClosed:
			return errors.New("PSRP runspace pool closed during open")
		case RunspacePoolBeforeOpen, RunspacePoolOpening, RunspacePoolClosing,
			RunspacePoolDisconnecting, RunspacePoolDisconnected, RunspacePoolConnecting:
			if res.Done {
				return errors.New("PSRP shell ended before RunspacePool reached Opened state")
			}
		}
	}
}

func (p *RunspacePool) stateSnapshot() (RunspacePoolState, *ErrorRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state, p.brokenReason
}

func (p *RunspacePool) processReceiveChunks(ctx context.Context, chunks []receiveStreamChunk, onPipeline func(*Message) error) error {
	for _, chunk := range chunks {
		if len(chunk.Data) == 0 {
			continue
		}
		payloads, err := p.defrag.Add(chunk.Data)
		if err != nil {
			return fmt.Errorf("defragment PSRP stream: %w", err)
		}
		for _, rawMsg := range payloads {
			msg, decErr := DecodeMessage(rawMsg)
			if decErr != nil {
				return fmt.Errorf("decode PSRP message: %w", decErr)
			}
			if err := p.dispatchMessage(ctx, msg, onPipeline); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *RunspacePool) dispatchMessage(ctx context.Context, msg *Message, onPipeline func(*Message) error) error {
	if msg.PipelineID == ZeroGUID {
		return p.handlePoolMessage(ctx, msg)
	}
	if onPipeline != nil {
		return onPipeline(msg)
	}
	return nil
}

func (p *RunspacePool) handlePoolMessage(ctx context.Context, msg *Message) error {
	//nolint:exhaustive // Only inbound RunspacePool message types are handled here.
	switch msg.Type {
	case MessageSessionCapability:
		if obj, ok := decodeCLIXMLObject(msg.Data); ok {
			p.mu.Lock()
			p.serverCapability = obj
			p.mu.Unlock()
		}
		return nil
	case MessageRunspacePoolState:
		return p.applyPoolStateMessage(msg.Data)
	case MessageRunspacePoolHostCall:
		return p.handlePoolHostCall(ctx, msg.Data)
	case MessageEncryptedSessionKey:
		return p.applyEncryptedSessionKey(msg.Data)
	case MessagePublicKeyRequest:
		return p.ExchangeSessionKey(ctx)
	case MessageApplicationPrivateData, MessageRunspaceAvailability:
		return nil
	default:
		return nil
	}
}

func (p *RunspacePool) applyPoolStateMessage(data []byte) error {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return nil
	}
	stateVal, hasState := obj.IntProperty("RunspaceState")
	if !hasState {
		return nil
	}
	var reason *ErrorRecord
	if exVal, hasEx := obj.Property("ExceptionAsErrorRecord"); hasEx {
		if exObj, isObj := exVal.(*PSObject); isObj && exObj != nil {
			reason = DecodeErrorRecord(exObj)
		}
	}
	p.mu.Lock()
	p.state = RunspacePoolState(stateVal) //nolint:gosec // RunspacePoolState is a small enum 0..5.
	if reason != nil {
		p.brokenReason = reason
	}
	p.mu.Unlock()
	return nil
}

func (p *RunspacePool) handlePoolHostCall(ctx context.Context, data []byte) error {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return nil
	}
	respObj, needsResp := dispatchHostCall(ctx, p.host, obj)
	if !needsResp {
		return nil
	}
	return p.sendMessage(ctx, "pr", "", MessageRunspacePoolHostResponse, ZeroGUID, respObj)
}

func (p *RunspacePool) sendMessage(ctx context.Context, streamName, commandID string, msgType MessageType, pipelineID GUID, payload any) error {
	frags, err := p.encodeFragments(msgType, pipelineID, payload)
	if err != nil {
		return err
	}
	for _, f := range frags {
		if err := p.shell.send(ctx, streamName, commandID, f); err != nil {
			return err
		}
	}
	return nil
}

func (p *RunspacePool) encodeFragments(msgType MessageType, pipelineID GUID, payload any) ([][]byte, error) {
	var data []byte
	if payload != nil {
		var err error
		data, err = MarshalCLIXML(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal PSRP payload: %w", err)
		}
	}
	wire, err := (Message{
		Destination:    DestinationServer,
		Type:           msgType,
		RunspacePoolID: p.id,
		PipelineID:     pipelineID,
		Data:           data,
	}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	return p.fragmenter.Fragment(wire)
}

func buildCreationFragments(poolID GUID, frag *Fragmenter, minRS, maxRS int) ([]byte, error) {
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
	initPayload, err := MarshalCLIXML(&PSObject{
		Extended: map[string]any{
			"MinRunspaces": int32(minRS), //nolint:gosec // Bounded runspace count.
			"MaxRunspaces": int32(maxRS), //nolint:gosec // Bounded runspace count.
			"PSThreadOptions": &PSObject{
				TypeNames: []string{"System.Management.Automation.Runspaces.PSThreadOptions", "System.Enum", "System.ValueType", "System.Object"},
				ToString:  "Default",
				Value:     int32(0),
			},
			"ApartmentState": &PSObject{
				TypeNames: []string{"System.Threading.ApartmentState", "System.Enum", "System.ValueType", "System.Object"},
				ToString:  "Unknown",
				Value:     apartmentStateUnknown,
			},
			"HostInfo": buildDefaultHostInfo(),
			"ApplicationArguments": &PSObject{
				TypeNames: []string{
					"System.Management.Automation.PSPrimitiveDictionary",
					"System.Collections.Hashtable",
					"System.Object",
				},
				Dictionary: map[string]any{},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal INIT_RUNSPACEPOOL: %w", err)
	}

	var out bytes.Buffer
	for _, msg := range []Message{
		{Destination: DestinationServer, Type: MessageSessionCapability, RunspacePoolID: poolID, Data: capPayload},
		{Destination: DestinationServer, Type: MessageInitRunspacePool, RunspacePoolID: poolID, Data: initPayload},
	} {
		wire, wireErr := msg.MarshalBinary()
		if wireErr != nil {
			return nil, wireErr
		}
		frags, fragErr := frag.Fragment(wire)
		if fragErr != nil {
			return nil, fragErr
		}
		for _, f := range frags {
			out.Write(f)
		}
	}
	return out.Bytes(), nil
}

func buildDefaultHostInfo() *PSObject {
	return &PSObject{
		Extended: map[string]any{
			"_isHostNull":      true,
			"_isHostUINull":    true,
			"_isHostRawUINull": true,
			"_useRunspaceHost": false,
		},
	}
}

func decodeCLIXMLObject(data []byte) (*PSObject, bool) {
	val, err := DecodeCLIXML(data)
	if err != nil {
		return nil, false
	}
	obj, ok := val.(*PSObject)
	return obj, ok && obj != nil
}
