package psrp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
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
	// PowerShell's TabExpansion2 measures cursor and replacement offsets in UTF-16 code units.
	utf16Cursor := utf8ByteToUTF16Offset(inputScript, cursorColumn)
	pl := p.NewPipeline(Command{
		Name:     tabExpansionScript,
		IsScript: true,
		Parameters: []Parameter{
			{Name: "InputScript", Value: inputScript},
			{Name: "CursorColumn", Value: int32(utf16Cursor)}, //nolint:gosec // Bounded by input script length.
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
	parsed.ReplacementIndex, parsed.ReplacementLength = utf16RangeToUTF8Bytes(inputScript, parsed.ReplacementIndex, parsed.ReplacementLength)
	return &parsed, nil
}

func utf8ByteToUTF16Offset(s string, byteOffset int) int {
	if byteOffset <= 0 {
		return 0
	}
	if byteOffset > len(s) {
		byteOffset = len(s)
	}
	units := 0
	for i := 0; i < byteOffset; {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			units++
			i++
			continue
		}
		if r1, r2 := utf16.EncodeRune(r); r1 != '\uFFFD' || r2 != '\uFFFD' {
			units += 2
		} else {
			units++
		}
		i += width
	}
	return units
}

func utf16RangeToUTF8Bytes(s string, utf16Start, utf16Len int) (int, int) {
	if utf16Start < 0 || utf16Len < 0 {
		return utf16Start, utf16Len
	}
	utf16End := utf16Start + utf16Len
	byteStart, byteEnd := len(s), len(s)
	foundStart, foundEnd := false, false
	units := 0
	for i, r := range s {
		if !foundStart && units >= utf16Start {
			byteStart = i
			foundStart = true
		}
		if !foundEnd && units >= utf16End {
			byteEnd = i
			foundEnd = true
			break
		}
		if r1, r2 := utf16.EncodeRune(r); r1 != '\uFFFD' || r2 != '\uFFFD' {
			units += 2
		} else {
			units++
		}
	}
	if !foundStart {
		byteStart = len(s)
	}
	if !foundEnd {
		byteEnd = len(s)
	}
	return byteStart, max(0, byteEnd-byteStart)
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
		lowerCandidate := strings.ToLower(m.CompletionText)
		for !strings.HasPrefix(lowerCandidate, strings.ToLower(prefix)) {
			if len(prefix) == 0 {
				return ""
			}
			_, size := utf8.DecodeLastRuneInString(prefix)
			prefix = prefix[:len(prefix)-size]
		}
	}
	return prefix
}
