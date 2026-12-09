package psrp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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
