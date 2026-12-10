package psrp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// CompletionMatch represents a single PowerShell TabExpansion2 candidate.
type CompletionMatch struct {
	CompletionText string `json:"completion_text"`
	ListItemText   string `json:"list_item_text"`
	ResultType     string `json:"result_type"`
	ToolTip        string `json:"tool_tip"`
}

// CompletionResult holds the replacement span and candidates returned by TabExpansion2.
type CompletionResult struct {
	ReplacementIndex  int               `json:"replacement_index"`
	ReplacementLength int               `json:"replacement_length"`
	Matches           []CompletionMatch `json:"matches"`
}

const tabExpansionScript = `param([string]$InputScript, [int]$CursorColumn)
$ErrorActionPreference = 'Stop'
$res = TabExpansion2 -inputScript $InputScript -cursorColumn $CursorColumn
$matches = @(foreach ($m in $res.CompletionMatches) {
    @{
        completion_text = [string]$m.CompletionText
        list_item_text  = [string]$m.ListItemText
        result_type     = [string]$m.ResultType
        tool_tip        = [string]$m.ToolTip
    }
})
@{
    replacement_index  = [int]$res.ReplacementIndex
    replacement_length = [int]$res.ReplacementLength
    matches            = $matches
} | ConvertTo-Json -Compress -Depth 4`

// Complete queries PowerShell's TabExpansion2 on the remote RunspacePool for
// live tab completion of cmdlets, parameters, paths, and variables.
func (p *RunspacePool) Complete(ctx context.Context, inputScript string, cursorColumn int) (*CompletionResult, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	if cursorColumn < 0 {
		cursorColumn = 0
	}
	if cursorColumn > len(inputScript) {
		cursorColumn = len(inputScript)
	}
	pl := p.NewPipeline(Command{
		Name:     tabExpansionScript,
		IsScript: true,
		Parameters: []Parameter{
			{Name: "InputScript", Value: inputScript},
			{Name: "CursorColumn", Value: int32(cursorColumn)},
		},
	})
	res, err := pl.Invoke(ctx)
	if err != nil {
		return nil, fmt.Errorf("run TabExpansion2: %w", err)
	}
	raw, err := firstJSONOutput(res)
	if err != nil {
		return nil, fmt.Errorf("read TabExpansion2 output: %w", err)
	}
	var parsed CompletionResult
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, fmt.Errorf("decode TabExpansion2 result: %w", err)
	}
	return &parsed, nil
}

// ApplyCompletion computes the updated line and cursor position for a
// CompletionResult. When multiple matches exist, it inserts their longest
// common prefix.
func ApplyCompletion(line string, cursor int, res *CompletionResult) (string, int, bool) {
	if res == nil || len(res.Matches) == 0 {
		return line, cursor, false
	}
	start := res.ReplacementIndex
	end := res.ReplacementIndex + res.ReplacementLength
	if start < 0 || end < start || end > len(line) {
		return line, cursor, false
	}
	replacement := res.Matches[0].CompletionText
	if len(res.Matches) > 1 {
		replacement = longestCommonPrefix(res.Matches)
		if replacement == "" {
			return line, cursor, false
		}
	}
	updated := line[:start] + replacement + line[end:]
	return updated, start + len(replacement), updated != line
}

func longestCommonPrefix(matches []CompletionMatch) string {
	if len(matches) == 0 {
		return ""
	}
	prefix := matches[0].CompletionText
	for _, m := range matches[1:] {
		for !strings.HasPrefix(strings.ToLower(m.CompletionText), strings.ToLower(prefix)) {
			if len(prefix) == 0 {
				return ""
			}
			prefix = prefix[:len(prefix)-1]
		}
	}
	return prefix
}
