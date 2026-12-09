package psrp

import (
	"context"
	"errors"
	"strings"
)

const commandTypeAll int32 = 0x1FF

// GetCommandMetadata queries the remote RunspacePool for command metadata
// matching namePatterns (e.g. ["Get-*"] or ["Get-Process"]) using the
// MS-PSRP §3.1.5.3.9 GET_COMMAND_METADATA message.
func (p *RunspacePool) GetCommandMetadata(ctx context.Context, namePatterns []string) ([]CommandMetadata, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	if len(namePatterns) == 0 {
		namePatterns = []string{"*"}
	}
	patterns := make([]any, len(namePatterns))
	for i, pat := range namePatterns {
		patterns[i] = pat
	}

	plID := NewGUID()
	payload := &PSObject{
		Extended: map[string]any{
			"Name": &PSObject{List: patterns},
			"CommandType": &PSObject{
				TypeNames: []string{"System.Management.Automation.CommandTypes", "System.Enum", "System.ValueType", "System.Object"},
				ToString:  "All",
				Extended:  map[string]any{"value__": commandTypeAll},
			},
			"Namespace":    nil,
			"ArgumentList": nil,
		},
	}

	frags, err := p.encodeFragments(MessageGetCommandMetadata, plID, payload)
	if err != nil {
		return nil, err
	}
	cmdID, err := p.shell.startCommand(ctx, strings.ToUpper(plID.String()), frags[0])
	if err != nil {
		return nil, err
	}
	for _, extra := range frags[1:] {
		if sendErr := p.shell.send(ctx, "stdin", cmdID, extra); sendErr != nil {
			return nil, sendErr
		}
	}

	pl := &Pipeline{
		id:        plID,
		pool:      p,
		commandID: cmdID,
		state:     PipelineRunning,
		started:   true,
	}
	res, err := pl.Wait(ctx)
	if err != nil {
		return nil, err
	}

	var out []CommandMetadata
	for _, item := range res.Output {
		obj, ok := item.(*PSObject)
		if !ok || obj == nil {
			continue
		}
		meta := DecodeCommandMetadata(obj)
		if meta.Name == "" {
			// Skip the initial Count summary object sent by MS-PSRP §3.1.5.3.9.
			continue
		}
		out = append(out, meta)
	}
	return out, nil
}
