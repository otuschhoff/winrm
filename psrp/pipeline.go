package psrp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// PipelineState represents the MS-PSRP §2.2.3.13 PipelineState enum.
type PipelineState int32

// MS-PSRP PipelineState values.
const (
	PipelineNotStarted PipelineState = 0
	PipelineRunning    PipelineState = 3
	PipelineStopping   PipelineState = 4
	PipelineCompleted  PipelineState = 5
	PipelineStopped    PipelineState = 6
	PipelineFailed     PipelineState = 7
)

// Command describes a PowerShell script block or structured cmdlet invocation
// (including JEA / NoLanguage mode cmdlets with named parameters).
type Command struct {
	Name       string
	IsScript   bool
	Parameters []Parameter
	MergeError bool
}

// Parameter is a named (or positional when Name is empty) PowerShell command parameter.
type Parameter struct {
	Name  string
	Value any
}

// StreamHandlers receives PowerShell output and auxiliary stream records as
// they arrive during Pipeline.Wait / Pipeline.Invoke.
type StreamHandlers struct {
	OnOutput      func(value any)
	OnError       func(rec *ErrorRecord)
	OnWarning     func(msg string)
	OnVerbose     func(msg string)
	OnDebug       func(msg string)
	OnInformation func(rec *InformationRecord)
	OnProgress    func(rec *ProgressRecord)
}

// PipelineResult holds the final state and collected stream records of a pipeline.
type PipelineResult struct {
	State       PipelineState
	Output      []any
	Errors      []*ErrorRecord
	Warnings    []string
	Verbose     []string
	Debug       []string
	Information []*InformationRecord
	Progress    []*ProgressRecord
	Reason      *ErrorRecord
}

// Pipeline represents a single PowerShell pipeline running inside a RunspacePool.
type Pipeline struct {
	id       GUID
	pool     *RunspacePool
	commands []Command

	mu        sync.Mutex
	commandID string
	state     PipelineState
	started   bool
	handlers  StreamHandlers
}

// ID returns the Pipeline GUID.
func (pl *Pipeline) ID() GUID {
	if pl == nil {
		return ZeroGUID
	}
	return pl.id
}

// State returns the current PipelineState.
func (pl *Pipeline) State() PipelineState {
	if pl == nil {
		return PipelineNotStarted
	}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	return pl.state
}

// SetHandlers registers real-time stream callbacks on the pipeline and returns pl.
func (pl *Pipeline) SetHandlers(h StreamHandlers) *Pipeline {
	if pl == nil {
		return nil
	}
	pl.mu.Lock()
	pl.handlers = h
	pl.mu.Unlock()
	return pl
}

// Invoke starts the pipeline, closes pipeline input, and waits for completion.
func (pl *Pipeline) Invoke(ctx context.Context) (*PipelineResult, error) {
	if err := pl.Start(ctx); err != nil {
		return nil, err
	}
	if err := pl.CloseInput(ctx); err != nil {
		return nil, err
	}
	return pl.Wait(ctx)
}

// Start sends CREATE_PIPELINE via WS-Man Command (and Send for any extra fragments).
func (pl *Pipeline) Start(ctx context.Context) error {
	if pl == nil || pl.pool == nil {
		return errors.New("pipeline is not attached to a RunspacePool")
	}
	if len(pl.commands) == 0 {
		return errors.New("pipeline has no commands")
	}
	pl.mu.Lock()
	if pl.started {
		pl.mu.Unlock()
		return errors.New("pipeline already started")
	}
	pl.started = true
	pl.state = PipelineRunning
	pl.mu.Unlock()

	payload := buildCreatePipelinePayload(pl.commands)
	frags, err := pl.pool.encodeFragments(MessageCreatePipeline, pl.id, payload)
	if err != nil {
		pl.mu.Lock()
		pl.started = false
		pl.state = PipelineNotStarted
		pl.mu.Unlock()
		return err
	}
	cmdID, err := pl.pool.shell.startCommand(ctx, strings.ToUpper(pl.id.String()), frags[0])
	if err != nil {
		pl.mu.Lock()
		pl.started = false
		pl.state = PipelineNotStarted
		pl.mu.Unlock()
		return err
	}
	pl.mu.Lock()
	pl.commandID = cmdID
	pl.mu.Unlock()

	for _, extra := range frags[1:] {
		if sendErr := pl.pool.shell.send(ctx, "stdin", cmdID, extra); sendErr != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			_ = pl.pool.shell.signal(cleanupCtx, cmdID, signalTerminate)
			cancel()
			pl.mu.Lock()
			pl.state = PipelineFailed
			pl.mu.Unlock()
			return sendErr
		}
	}
	return nil
}

// SendInput sends a single PIPELINE_INPUT object into a running pipeline.
func (pl *Pipeline) SendInput(ctx context.Context, value any) error {
	pool, plID, cmdID, err := pl.activeContext()
	if err != nil {
		return err
	}
	return pool.sendMessage(ctx, "stdin", cmdID, MessagePipelineInput, plID, value)
}

// CloseInput sends END_OF_PIPELINE_INPUT to signal no more input will be written.
func (pl *Pipeline) CloseInput(ctx context.Context) error {
	pool, plID, cmdID, err := pl.activeContext()
	if err != nil {
		return err
	}
	return pool.sendMessage(ctx, "stdin", cmdID, MessageEndOfPipelineInput, plID, nil)
}

// Stop sends a WS-Man powershell_terminate Signal to cancel the remote pipeline.
func (pl *Pipeline) Stop(ctx context.Context) error {
	pool, _, cmdID, err := pl.activeContext()
	if err != nil {
		return err
	}
	pl.setStopping()

	sigCtx := ctx
	var cancel context.CancelFunc
	if sigCtx == nil {
		sigCtx, cancel = context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
	} else if sigCtx.Err() != nil {
		sigCtx, cancel = context.WithTimeout(context.WithoutCancel(sigCtx), cleanupTimeout)
		defer cancel()
	}
	return pool.shell.signal(sigCtx, cmdID, signalTerminate)
}

func (pl *Pipeline) setStopping() {
	if pl == nil {
		return
	}
	pl.mu.Lock()
	if pl.state == PipelineRunning {
		pl.state = PipelineStopping
	}
	pl.mu.Unlock()
}

// Wait drains pipeline output and auxiliary streams until the pipeline reaches
// a terminal state (Completed, Stopped, or Failed) or ctx is canceled.
func (pl *Pipeline) Wait(ctx context.Context) (*PipelineResult, error) {
	pool, _, cmdID, err := pl.activeContext()
	if err != nil {
		return nil, err
	}
	result := &PipelineResult{State: PipelineRunning}
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			pl.signalBestEffort(ctx)
			return result, ctxErr
		}
		res, recvErr := pool.receiveAndProcess(ctx, cmdID, func(msg *Message) error {
			return pl.handlePipelineMessage(ctx, msg, result)
		})
		if recvErr != nil {
			if ctx.Err() != nil {
				pl.signalBestEffort(ctx)
				return result, ctx.Err()
			}
			return result, recvErr
		}
		if isTerminalPipelineState(result.State) {
			return finalizePipelineResult(result)
		}
		if res.Done {
			result.State = PipelineCompleted
			pl.setState(PipelineCompleted)
			return result, nil
		}
	}
}

func (pl *Pipeline) signalBestEffort(ctx context.Context) {
	sigCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	_ = pl.Stop(sigCtx)
}

func (pl *Pipeline) activeContext() (*RunspacePool, GUID, string, error) {
	if pl == nil || pl.pool == nil {
		return nil, ZeroGUID, "", errors.New("pipeline is not attached to a RunspacePool")
	}
	pl.mu.Lock()
	cmdID := pl.commandID
	pl.mu.Unlock()
	if cmdID == "" {
		return nil, ZeroGUID, "", errors.New("pipeline has not been started")
	}
	return pl.pool, pl.id, cmdID, nil
}

func (pl *Pipeline) setState(s PipelineState) {
	if pl == nil {
		return
	}
	pl.mu.Lock()
	pl.state = s
	pl.mu.Unlock()
}

func (pl *Pipeline) handlersSnapshot() StreamHandlers {
	if pl == nil {
		return StreamHandlers{}
	}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	return pl.handlers
}

func (pl *Pipeline) handlePipelineMessage(ctx context.Context, msg *Message, result *PipelineResult) error {
	if msg.PipelineID != pl.id {
		return nil
	}
	h := pl.handlersSnapshot()
	//nolint:exhaustive // Only inbound pipeline message types are handled here.
	switch msg.Type {
	case MessagePipelineOutput:
		return handleOutputMessage(msg.Data, result, h)
	case MessageErrorRecord:
		handleErrorMessage(msg.Data, result, h)
		return nil
	case MessageWarningRecord:
		handleTextStream(msg.Data, &result.Warnings, h.OnWarning)
		return nil
	case MessageVerboseRecord:
		handleTextStream(msg.Data, &result.Verbose, h.OnVerbose)
		return nil
	case MessageDebugRecord:
		handleTextStream(msg.Data, &result.Debug, h.OnDebug)
		return nil
	case MessageInformationRecord:
		handleInformationMessage(msg.Data, result, h)
		return nil
	case MessageProgressRecord:
		handleProgressMessage(msg.Data, result, h)
		return nil
	case MessagePipelineState:
		pl.applyPipelineState(msg.Data, result)
		return nil
	case MessagePipelineHostCall:
		return pl.handlePipelineHostCall(ctx, msg.Data)
	default:
		return nil
	}
}

func handleOutputMessage(data []byte, result *PipelineResult, h StreamHandlers) error {
	val, err := DecodeCLIXML(data)
	if err != nil {
		return fmt.Errorf("decode PIPELINE_OUTPUT: %w", err)
	}
	result.Output = append(result.Output, val)
	if h.OnOutput != nil {
		h.OnOutput(val)
	}
	return nil
}

func handleErrorMessage(data []byte, result *PipelineResult, h StreamHandlers) {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return
	}
	rec := DecodeErrorRecord(obj)
	result.Errors = append(result.Errors, rec)
	if h.OnError != nil {
		h.OnError(rec)
	}
}

func handleTextStream(data []byte, dst *[]string, cb func(string)) {
	val, err := DecodeCLIXML(data)
	if err != nil {
		return
	}
	var text string
	switch v := val.(type) {
	case string:
		text = v
	case *PSObject:
		if v != nil {
			text = v.StringProperty("Message")
			if text == "" {
				text = v.ToString
			}
		}
	default:
		text = fmt.Sprintf("%v", v)
	}
	*dst = append(*dst, text)
	if cb != nil {
		cb(text)
	}
}

func handleInformationMessage(data []byte, result *PipelineResult, h StreamHandlers) {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return
	}
	rec := DecodeInformationRecord(obj)
	result.Information = append(result.Information, rec)
	if h.OnInformation != nil {
		h.OnInformation(rec)
	}
}

func handleProgressMessage(data []byte, result *PipelineResult, h StreamHandlers) {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return
	}
	rec := DecodeProgressRecord(obj)
	result.Progress = append(result.Progress, rec)
	if h.OnProgress != nil {
		h.OnProgress(rec)
	}
}

func (pl *Pipeline) applyPipelineState(data []byte, result *PipelineResult) {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return
	}
	stateVal, hasState := obj.IntProperty("PipelineState")
	if !hasState {
		return
	}
	state := PipelineState(stateVal) //nolint:gosec // PipelineState is a small enum 0..7.
	result.State = state
	pl.setState(state)

	if exVal, hasEx := obj.Property("ExceptionAsErrorRecord"); hasEx {
		if exObj, isObj := exVal.(*PSObject); isObj && exObj != nil {
			result.Reason = DecodeErrorRecord(exObj)
		}
	}
}

func (pl *Pipeline) handlePipelineHostCall(ctx context.Context, data []byte) error {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return nil
	}
	pool, plID, cmdID, err := pl.activeContext()
	if err != nil {
		return err
	}
	respObj, needsResp := dispatchHostCall(ctx, pool.host, obj)
	if !needsResp {
		return nil
	}
	return pool.sendMessage(ctx, "stdin", cmdID, MessagePipelineHostResponse, plID, respObj)
}

func isTerminalPipelineState(s PipelineState) bool {
	return s == PipelineCompleted || s == PipelineStopped || s == PipelineFailed
}

func finalizePipelineResult(result *PipelineResult) (*PipelineResult, error) {
	if result.State == PipelineFailed {
		if result.Reason != nil {
			return result, result.Reason
		}
		return result, errors.New("PowerShell pipeline failed")
	}
	return result, nil
}

func enumPSObject(typeName, label string, val int32) *PSObject {
	return &PSObject{
		TypeNames: []string{typeName, "System.Enum", "System.ValueType", "System.Object"},
		ToString:  label,
		Value:     val,
	}
}

const (
	pipelineResultNone    int32 = 0
	pipelineResultOutput  int32 = 2
	apartmentStateUnknown int32 = 2
)

func pipelineResultEnum(val int32) *PSObject {
	label := "None"
	if val == pipelineResultOutput {
		label = "Output"
	}
	return enumPSObject("System.Management.Automation.Runspaces.PipelineResultTypes", label, val)
}

func buildCreatePipelinePayload(cmds []Command) *PSObject {
	cmdObjs := make([]any, 0, len(cmds))
	for _, c := range cmds {
		argObjs := make([]any, 0, len(c.Parameters))
		for _, p := range c.Parameters {
			argObjs = append(argObjs, &PSObject{
				Extended: map[string]any{
					"N": p.Name,
					"V": p.Value,
				},
			})
		}
		mergeErr := pipelineResultNone
		if c.MergeError {
			mergeErr = pipelineResultOutput
		}
		cmdObjs = append(cmdObjs, &PSObject{
			Extended: map[string]any{
				"Cmd":                  c.Name,
				"IsScript":             c.IsScript,
				"UseLocalScope":        false,
				"MergeMyResult":        pipelineResultEnum(pipelineResultNone),
				"MergeToResult":        pipelineResultEnum(pipelineResultNone),
				"MergePreviousResults": pipelineResultEnum(pipelineResultNone),
				"MergeError":           pipelineResultEnum(mergeErr),
				"MergeWarning":         pipelineResultEnum(pipelineResultNone),
				"MergeVerbose":         pipelineResultEnum(pipelineResultNone),
				"MergeDebug":           pipelineResultEnum(pipelineResultNone),
				"MergeInformation":     pipelineResultEnum(pipelineResultNone),
				"Args":                 &PSObject{List: argObjs},
			},
		})
	}
	return &PSObject{
		Extended: map[string]any{
			"NoInput":             false,
			"ApartmentState":      enumPSObject("System.Threading.ApartmentState", "Unknown", apartmentStateUnknown),
			"RemoteStreamOptions": enumPSObject("System.Management.Automation.RemoteStreamOptions", "0", 0),
			"AddToHistory":        false,
			"IsNested":            false,
			"HostInfo":            buildDefaultHostInfo(),
			"PowerShell": &PSObject{
				Extended: map[string]any{
					"Cmds":                         &PSObject{List: cmdObjs},
					"IsNested":                     false,
					"History":                      nil,
					"RedirectShellErrorOutputPipe": true,
					"ExtraCmds":                    &PSObject{List: []any{}},
				},
			},
		},
	}
}
