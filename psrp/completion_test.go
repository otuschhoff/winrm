package psrp

import (
	"context"
	"encoding/json"
	"testing"
)

func TestRunspacePoolComplete(t *testing.T) {
	srv := newFakePSRPServer()
	srv.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return serverOpenChunks(srv), false
		}
		var plID GUID
		for _, m := range srv.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		payload, _ := json.Marshal(CompletionResult{
			ReplacementIndex:  0,
			ReplacementLength: 7,
			Matches: []CompletionMatch{
				{CompletionText: "Get-Service", ListItemText: "Get-Service", ResultType: "Command"},
				{CompletionText: "Get-Set", ListItemText: "Get-Set", ResultType: "Command"},
			},
		})
		return [][]byte{
			srv.encodeServerMsg(MessagePipelineOutput, plID, string(payload)),
			srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	pool, cleanup := openTestPool(t, srv)
	defer cleanup()

	res, err := pool.Complete(context.Background(), "Get-Ser", 7)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if len(res.Matches) != 2 || res.Matches[0].CompletionText != "Get-Service" {
		t.Fatalf("unexpected CompletionResult: %+v", res)
	}
}

func TestApplyCompletion(t *testing.T) {
	single := &CompletionResult{
		ReplacementIndex:  0,
		ReplacementLength: 7,
		Matches:           []CompletionMatch{{CompletionText: "Get-Service"}},
	}
	line, pos, ok := ApplyCompletion("Get-Ser", 7, single)
	if !ok || line != "Get-Service" || pos != len("Get-Service") {
		t.Fatalf("single match: line=%q pos=%d ok=%v", line, pos, ok)
	}

	multi := &CompletionResult{
		ReplacementIndex:  0,
		ReplacementLength: 4,
		Matches: []CompletionMatch{
			{CompletionText: "Get-Service"},
			{CompletionText: "Get-Set"},
		},
	}
	line, pos, ok = ApplyCompletion("Get-", 4, multi)
	if !ok || line != "Get-Se" || pos != 6 {
		t.Fatalf("multi match LCP: line=%q pos=%d ok=%v", line, pos, ok)
	}

	if _, _, ok := ApplyCompletion("Get-", 4, &CompletionResult{}); ok {
		t.Fatal("empty matches should return ok=false")
	}
}
