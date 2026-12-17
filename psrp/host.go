package psrp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	promptChoicesParamIndex       = 2
	promptDefaultChoiceParamIndex = 3
)

// HostUI defines interactive PowerShell host callbacks invoked when the remote
// runspace sends PIPELINE_HOST_CALL or RUNSPACEPOOL_HOST_CALL messages.
type HostUI interface {
	WriteLine(text string)
	WriteErrorLine(text string)
	ReadLine(ctx context.Context) (string, error)
	ReadLineAsSecureString(ctx context.Context) (string, error)
}

// HostPromptUI is an optional extension of HostUI for PromptForChoice callbacks.
type HostPromptUI interface {
	PromptForChoice(ctx context.Context, caption, message string, choices []string, defaultChoice int) (int, error)
}

// StreamHostUI is a thread-safe HostUI and HostPromptUI implementation backed
// by standard io.Reader / io.Writer streams. Output writes (outMu) and input
// reads/prompts (inMu) are locked independently so output never stalls behind
// blocking stdin reads and concurrent prompts do not interleave input.
type StreamHostUI struct {
	outMu          sync.Mutex
	inMu           sync.Mutex
	reader         *bufio.Reader
	stdout         io.Writer
	stderr         io.Writer
	ReadSecureLine func(ctx context.Context) (string, error)
}

// NewStreamHostUI constructs a StreamHostUI wired to stdin, stdout, and stderr.
// Nil writers default to io.Discard.
func NewStreamHostUI(stdin io.Reader, stdout, stderr io.Writer) *StreamHostUI {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	var reader *bufio.Reader
	if stdin != nil {
		reader = bufio.NewReader(stdin)
	}
	return &StreamHostUI{
		reader: reader,
		stdout: stdout,
		stderr: stderr,
	}
}

// WriteLine writes text followed by a newline to stdout.
func (h *StreamHostUI) WriteLine(text string) {
	h.outMu.Lock()
	defer h.outMu.Unlock()
	_, _ = fmt.Fprintln(h.stdout, text)
}

// WriteErrorLine writes text followed by a newline to stderr.
func (h *StreamHostUI) WriteErrorLine(text string) {
	h.outMu.Lock()
	defer h.outMu.Unlock()
	_, _ = fmt.Fprintln(h.stderr, text)
}

// ReadLine reads a single line (without trailing CR/LF) from stdin.
func (h *StreamHostUI) ReadLine(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h.inMu.Lock()
	defer h.inMu.Unlock()
	return h.readLineLocked(ctx)
}

func (h *StreamHostUI) readLineLocked(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if h.reader == nil {
		return "", io.EOF
	}
	line, err := h.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read host line: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ReadLineAsSecureString delegates to ReadSecureLine when configured, or falls
// back to ReadLine.
func (h *StreamHostUI) ReadLineAsSecureString(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if h.ReadSecureLine != nil {
		return h.ReadSecureLine(ctx)
	}
	return h.ReadLine(ctx)
}

// PromptForChoice renders an interactive choice prompt to stderr and matches
// the user's answer by index, hotkey, or prefix.
func (h *StreamHostUI) PromptForChoice(
	ctx context.Context,
	caption, message string,
	choices []string,
	defaultChoice int,
) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	h.inMu.Lock()
	defer h.inMu.Unlock()

	h.outMu.Lock()
	if caption != "" {
		_, _ = fmt.Fprintln(h.stderr, caption)
	}
	if message != "" {
		_, _ = fmt.Fprintln(h.stderr, message)
	}
	for i, ch := range choices {
		marker := " "
		if i == defaultChoice {
			marker = "*"
		}
		_, _ = fmt.Fprintf(h.stderr, "  [%d]%s %s\n", i, marker, ch)
	}
	_, _ = fmt.Fprintf(h.stderr, "Choice [%d]: ", defaultChoice)
	h.outMu.Unlock()

	line, err := h.readLineLocked(ctx)
	if err != nil {
		return 0, err
	}
	return matchChoiceAnswer(strings.TrimSpace(line), choices, defaultChoice)
}

func matchChoiceAnswer(answer string, choices []string, defaultChoice int) (int, error) {
	if answer == "" {
		return defaultChoice, nil
	}
	if idx, err := strconv.Atoi(answer); err == nil && idx >= 0 && idx < len(choices) {
		return idx, nil
	}
	lowerAns := strings.ToLower(answer)
	for i, ch := range choices {
		clean := strings.ToLower(strings.ReplaceAll(ch, "&", ""))
		if clean == lowerAns || strings.HasPrefix(clean, lowerAns) {
			return i, nil
		}
		if amp := strings.IndexByte(ch, '&'); amp >= 0 && amp+1 < len(ch) {
			if strings.EqualFold(ch[amp+1:amp+2], answer) {
				return i, nil
			}
		}
	}
	return 0, fmt.Errorf("invalid choice %q", answer)
}

// MS-PSRP §2.2.3.17 HostMethodIdentifier values.
const (
	HostMethodReadLine               int64 = 11
	HostMethodReadLineAsSecureString int64 = 12
	HostMethodWrite1                 int64 = 15
	HostMethodWrite2                 int64 = 16
	HostMethodWriteLine1             int64 = 17
	HostMethodWriteLine2             int64 = 18
	HostMethodWriteLine3             int64 = 19
	HostMethodWriteErrorLine         int64 = 20
	HostMethodPromptForChoice        int64 = 27
)

// dispatchHostCall executes a decoded PIPELINE_HOST_CALL / RUNSPACEPOOL_HOST_CALL
// object against host and returns an optional response *PSObject when ci > 0.
func dispatchHostCall(ctx context.Context, host HostUI, call *PSObject) (*PSObject, bool) {
	if call == nil {
		return nil, false
	}
	callID, _ := call.IntProperty("ci")
	methodID, methodName := extractHostMethod(call)
	params := extractHostParams(call)

	if host == nil {
		if callID <= 0 {
			return nil, false
		}
		return buildHostErrorResponse(callID, methodID, methodName, errors.New("no interactive HostUI configured")), true
	}

	result, callErr := invokeHostMethod(ctx, host, methodID, methodName, params)
	if callID <= 0 {
		return nil, false
	}
	if callErr != nil {
		return buildHostErrorResponse(callID, methodID, methodName, callErr), true
	}
	return buildHostSuccessResponse(callID, methodID, methodName, result), true
}

func invokeHostMethod(ctx context.Context, host HostUI, methodID int64, methodName string, params []any) (any, error) {
	switch {
	case methodID == HostMethodWriteLine1 || methodID == HostMethodWriteLine2 || methodID == HostMethodWriteLine3 || methodName == "WriteLine":
		host.WriteLine(lastStringParam(params))
		return nil, nil
	case methodID == HostMethodWrite1 || methodID == HostMethodWrite2 || methodName == "Write":
		host.WriteLine(lastStringParam(params))
		return nil, nil
	case methodID == HostMethodWriteErrorLine || methodName == "WriteErrorLine":
		host.WriteErrorLine(lastStringParam(params))
		return nil, nil
	case methodID == HostMethodReadLine || methodName == "ReadLine":
		line, err := host.ReadLine(ctx)
		if err != nil {
			return nil, fmt.Errorf("host ReadLine: %w", err)
		}
		return line, nil
	case methodID == HostMethodReadLineAsSecureString || methodName == "ReadLineAsSecureString":
		line, err := host.ReadLineAsSecureString(ctx)
		if err != nil {
			return nil, fmt.Errorf("host ReadLineAsSecureString: %w", err)
		}
		return line, nil
	case methodID == HostMethodPromptForChoice || methodName == "PromptForChoice":
		return invokePromptForChoice(ctx, host, params)
	default:
		return nil, fmt.Errorf("unsupported PSRP host method %d (%s)", methodID, methodName)
	}
}

func invokePromptForChoice(ctx context.Context, host HostUI, params []any) (any, error) {
	prompter, ok := host.(HostPromptUI)
	if !ok {
		return nil, errors.New("HostUI does not implement HostPromptUI for PromptForChoice")
	}
	caption := stringParamAt(params, 0)
	message := stringParamAt(params, 1)
	choices := extractChoiceLabels(params)
	defaultChoice := intParamAt(params, promptDefaultChoiceParamIndex)
	choice, err := prompter.PromptForChoice(ctx, caption, message, choices, defaultChoice)
	if err != nil {
		return nil, fmt.Errorf("host PromptForChoice: %w", err)
	}
	return int32(choice), nil //nolint:gosec // Choice index fits in int32.
}

func extractHostMethod(call *PSObject) (int64, string) {
	miVal, ok := call.Property("mi")
	if !ok {
		return 0, ""
	}
	if miObj, isObj := miVal.(*PSObject); isObj && miObj != nil {
		if id, okInt := miObj.IntProperty("value__"); okInt {
			return id, miObj.ToString
		}
		return 0, miObj.ToString
	}
	if id, okInt := call.IntProperty("mi"); okInt {
		return id, ""
	}
	if s, isStr := miVal.(string); isStr {
		return 0, s
	}
	return 0, ""
}

func extractHostParams(call *PSObject) []any {
	mpVal, ok := call.Property("mp")
	if !ok {
		return []any{}
	}
	if mpObj, isObj := mpVal.(*PSObject); isObj && mpObj != nil {
		return mpObj.List
	}
	if list, isList := mpVal.([]any); isList {
		return list
	}
	return []any{}
}

func lastStringParam(params []any) string {
	for _, p := range slices.Backward(params) {
		if s, ok := p.(string); ok {
			return s
		}
	}
	return ""
}

func stringParamAt(params []any, idx int) string {
	if idx < 0 || idx >= len(params) {
		return ""
	}
	if s, ok := params[idx].(string); ok {
		return s
	}
	return ""
}

func intParamAt(params []any, idx int) int {
	if idx < 0 || idx >= len(params) {
		return 0
	}
	switch v := params[idx].(type) {
	case int32:
		return int(v)
	case int64:
		return int(v)
	case int:
		return v
	default:
		return 0
	}
}

func extractChoiceLabels(params []any) []string {
	if len(params) <= promptChoicesParamIndex {
		return nil
	}
	choicesObj, ok := params[promptChoicesParamIndex].(*PSObject)
	if !ok || choicesObj == nil {
		return nil
	}
	out := make([]string, 0, len(choicesObj.List))
	for _, item := range choicesObj.List {
		switch v := item.(type) {
		case string:
			out = append(out, v)
		case *PSObject:
			if v == nil {
				continue
			}
			label := v.StringProperty("Label")
			if label == "" {
				label = v.ToString
			}
			out = append(out, strings.TrimSpace(label))
		}
	}
	return out
}

func buildHostSuccessResponse(callID, methodID int64, methodName string, result any) *PSObject {
	return &PSObject{
		Extended: map[string]any{
			"ci": callID,
			"mi": buildHostMethodObj(methodID, methodName),
			"mr": result,
		},
	}
}

func buildHostErrorResponse(callID, methodID int64, methodName string, err error) *PSObject {
	return &PSObject{
		Extended: map[string]any{
			"ci": callID,
			"mi": buildHostMethodObj(methodID, methodName),
			"me": &PSObject{
				TypeNames: []string{"System.Exception", "System.Object"},
				ToString:  err.Error(),
				Props: map[string]any{
					"Message": err.Error(),
				},
			},
		},
	}
}

func buildHostMethodObj(methodID int64, methodName string) any {
	if methodName != "" {
		return &PSObject{
			TypeNames: []string{"System.Management.Automation.Remoting.RemoteHostMethodId", "System.Enum", "System.ValueType", "System.Object"},
			ToString:  methodName,
			Extended: map[string]any{
				"value__": int32(methodID), //nolint:gosec // RemoteHostMethodId is a small enum value.
			},
		}
	}
	return int32(methodID) //nolint:gosec // RemoteHostMethodId is a small enum value.
}
