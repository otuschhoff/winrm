package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	shellPSRP          = "psrp"
	tabCompleteTimeout = 3 * time.Second
)

type cliHostUI struct {
	mu     sync.Mutex
	stdin  io.Reader
	reader *bufio.Reader
	stdout io.Writer
	stderr io.Writer
}

func newCLIHostUI(stdin io.Reader, stdout, stderr io.Writer) *cliHostUI {
	return &cliHostUI{
		stdin:  stdin,
		reader: bufio.NewReader(stdin),
		stdout: stdout,
		stderr: stderr,
	}
}

func (h *cliHostUI) WriteLine(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, _ = fmt.Fprintln(h.stdout, text)
}

func (h *cliHostUI) WriteErrorLine(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, _ = fmt.Fprintln(h.stderr, text)
}

func (h *cliHostUI) ReadLine(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	line, err := h.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read host line: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (h *cliHostUI) ReadLineAsSecureString(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if f, ok := h.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return readMaskedTerminalLine(ctx, f, h.stderr)
	}
	return h.ReadLine(ctx)
}

func (h *cliHostUI) PromptForChoice(
	ctx context.Context,
	caption, message string,
	choices []string,
	defaultChoice int,
) (int, error) {
	h.mu.Lock()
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
	h.mu.Unlock()

	line, err := h.ReadLine(ctx)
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
	}
	return 0, fmt.Errorf("invalid choice %q", answer)
}

func readMaskedTerminalLine(ctx context.Context, input *os.File, stderr io.Writer) (string, error) {
	fd := int(input.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read terminal state: %w", err)
	}
	type result struct {
		line []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, readErr := term.ReadPassword(fd)
		done <- result{line, readErr}
	}()
	var line []byte
	select {
	case r := <-done:
		line, err = r.line, r.err
	case <-ctx.Done():
		err = errors.Join(ctx.Err(), term.Restore(fd, state))
	}
	_, newlineErr := fmt.Fprintln(stderr)
	if err = errors.Join(err, newlineErr); err != nil {
		return "", err
	}
	return string(line), nil
}

func runClientPSRP(
	ctx context.Context,
	client *winrm.Client,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	wsClient := wsman.NewClient(client)
	if o.psrpListSessions {
		return runPSRPListSessions(ctx, wsClient, stdout)
	}
	poolOpts := psrp.PoolOptions{
		ConfigurationName: o.configuration,
		Host:              newCLIHostUI(stdin, stdout, stderr),
	}
	pool, err := acquirePSRPPool(ctx, wsClient, o, poolOpts)
	if err != nil {
		return exitCodeGeneral, withOperation("open PSRP runspace pool on "+o.host, "Could not open a PSRP RunspacePool on "+o.host+". Check the WinRM listener, configuration name, and permissions; see Details.", err)
	}
	code, runErr := runPSRPSession(ctx, pool, o, stdin, stdout, stderr, interrupts)
	cleanupErr := finalizePSRPPool(ctx, pool, o, stderr)
	return code, errors.Join(runErr, cleanupErr)
}

func runPSRPListSessions(ctx context.Context, wsClient *wsman.Client, stdout io.Writer) (int, error) {
	shells, err := psrp.EnumerateShells(ctx, wsClient, "")
	if err != nil {
		return exitCodeGeneral, withOperation("list PSRP sessions", "Could not enumerate remote WS-Man/PSRP shells.", err)
	}
	for _, s := range shells {
		_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", s.ShellID, s.State, s.Owner, s.ResourceURI)
	}
	return 0, nil
}

func acquirePSRPPool(ctx context.Context, wsClient *wsman.Client, o options, opts psrp.PoolOptions) (*psrp.RunspacePool, error) {
	if o.psrpReconnect == "" {
		pool, err := psrp.OpenRunspacePool(ctx, wsClient, opts)
		if err != nil {
			return nil, fmt.Errorf("open PSRP runspace pool: %w", err)
		}
		return pool, nil
	}
	pool, err := psrp.ReconnectRunspacePool(ctx, wsClient, o.psrpReconnect, opts)
	if err == nil {
		return pool, nil
	}
	pool, err = psrp.ConnectRunspacePool(ctx, wsClient, o.psrpReconnect, opts)
	if err != nil {
		return nil, fmt.Errorf("connect PSRP runspace pool: %w", err)
	}
	return pool, nil
}

func finalizePSRPPool(ctx context.Context, pool *psrp.RunspacePool, o options, stderr io.Writer) error {
	if o.psrpDisconnect {
		err := pool.Disconnect(context.WithoutCancel(ctx), o.psrpDisconnectIdle)
		if err != nil {
			return withOperation("disconnect PSRP runspace pool", "Could not disconnect the remote PSRP RunspacePool.", err)
		}
		if !o.quiet {
			_, _ = fmt.Fprintf(stderr, "Disconnected PSRP session: %s\n", pool.ShellID())
		}
		return nil
	}
	return withOperation("close PSRP runspace pool", "Could not close the remote PSRP RunspacePool.", pool.Close(context.WithoutCancel(ctx)))
}

func runPSRPSession(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	if o.listCommands {
		return runPSRPListCommands(ctx, pool, o.command, stdout)
	}
	if o.command != "" {
		return runPSRPPipeline(ctx, pool, o, o.command, stdin, stdout, stderr, interrupts)
	}
	return runPSRPInteractive(ctx, pool, o, stdin, stdout, stderr, interrupts)
}

func runPSRPListCommands(ctx context.Context, pool *psrp.RunspacePool, pattern string, stdout io.Writer) (int, error) {
	var patterns []string
	if trimmed := strings.TrimSpace(pattern); trimmed != "" {
		patterns = []string{trimmed}
	}
	cmds, err := pool.GetCommandMetadata(ctx, patterns)
	if err != nil {
		return exitCodeGeneral, withOperation("list PSRP commands", "Could not query remote command metadata via GetCommandMetadata.", err)
	}
	for _, cmd := range cmds {
		if len(cmd.Parameters) > 0 {
			_, _ = fmt.Fprintf(stdout, "%s (%s) [%s]\n", cmd.Name, cmd.CommandType, strings.Join(cmd.Parameters, ", "))
		} else {
			_, _ = fmt.Fprintf(stdout, "%s (%s)\n", cmd.Name, cmd.CommandType)
		}
	}
	return 0, nil
}

func buildPSRPCommands(o options, script string) []psrp.Command {
	if o.cmdletMode {
		return []psrp.Command{{
			Name:       script,
			IsScript:   false,
			Parameters: sortedPSRPParameters(o.psrpParams),
		}}
	}
	cmds := []psrp.Command{{Name: script, IsScript: true}}
	if !o.rawOutput {
		cmds = append(cmds, psrp.Command{
			Name:       "Out-String",
			Parameters: []psrp.Parameter{{Name: "Stream", Value: true}},
		})
	}
	return cmds
}

func sortedPSRPParameters(params map[string]string) []psrp.Parameter {
	if len(params) == 0 {
		return nil
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]psrp.Parameter, 0, len(keys))
	for _, k := range keys {
		out = append(out, psrp.Parameter{Name: k, Value: params[k]})
	}
	return out
}

func runPSRPPipeline(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	script string,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	plCtx, plCancel := context.WithCancel(ctx)
	defer plCancel()

	if interrupts != nil {
		interrupts.mu.Lock()
		prev := interrupts.handle
		interrupts.handle = plCancel
		interrupts.mu.Unlock()
		defer interrupts.set(prev)
	}

	pl := pool.NewPipeline(buildPSRPCommands(o, script)...).SetHandlers(psrpStreamHandlers(stdout, stderr))
	res, err := executePSRPPipeline(plCtx, pl, o, stdin)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return exitCodeInterrupt, nil
		}
		return exitCodeGeneral, withOperation("run PSRP pipeline", "The remote PowerShell pipeline failed. See Details for the error record.", err)
	}
	if res != nil && len(res.Errors) > 0 {
		return exitCodeGeneral, nil
	}
	return 0, nil
}

func psrpStreamHandlers(stdout, stderr io.Writer) psrp.StreamHandlers {
	return psrp.StreamHandlers{
		OnOutput: func(val any) {
			_, _ = fmt.Fprintln(stdout, formatPSRPValue(val))
		},
		OnError: func(rec *psrp.ErrorRecord) {
			if rec != nil {
				_, _ = fmt.Fprintln(stderr, rec.Error())
			}
		},
		OnWarning: func(msg string) {
			_, _ = fmt.Fprintf(stderr, "WARNING: %s\n", msg)
		},
		OnVerbose: func(msg string) {
			_, _ = fmt.Fprintf(stderr, "VERBOSE: %s\n", msg)
		},
		OnDebug: func(msg string) {
			_, _ = fmt.Fprintf(stderr, "DEBUG: %s\n", msg)
		},
		OnInformation: func(rec *psrp.InformationRecord) {
			if rec != nil && rec.Message != "" {
				_, _ = fmt.Fprintln(stdout, rec.Message)
			}
		},
	}
}

func executePSRPPipeline(ctx context.Context, pl *psrp.Pipeline, o options, stdin io.ReadCloser) (*psrp.PipelineResult, error) {
	if err := pl.Start(ctx); err != nil {
		return nil, fmt.Errorf("start PSRP pipeline: %w", err)
	}
	if stdin != nil && !o.redirectNull && !interactiveInput(o, stdin) {
		if err := sendPipedStdinToPipeline(ctx, pl, stdin); err != nil {
			return nil, err
		}
	}
	if err := pl.CloseInput(ctx); err != nil {
		return nil, fmt.Errorf("close PSRP pipeline input: %w", err)
	}
	res, err := pl.Wait(ctx)
	if err != nil {
		return res, fmt.Errorf("wait PSRP pipeline: %w", err)
	}
	return res, nil
}

func sendPipedStdinToPipeline(ctx context.Context, pl *psrp.Pipeline, stdin io.Reader) error {
	scanner := bufio.NewScanner(stdin)
	for scanner.Scan() {
		if err := pl.SendInput(ctx, scanner.Text()); err != nil {
			return fmt.Errorf("send PSRP pipeline input: %w", err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read piped stdin: %w", err)
	}
	return nil
}

func formatPSRPPrompt(o options) string {
	host := o.host
	if host == "" {
		host = "remote"
	}
	if o.configuration != "" && !strings.EqualFold(o.configuration, psrp.DefaultConfiguration) {
		return fmt.Sprintf("[%s (%s)]: PS> ", host, o.configuration)
	}
	return fmt.Sprintf("[%s]: PS> ", host)
}

func runPSRPInteractive(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	isTTY := interactiveInput(o, stdin)
	if isTTY {
		if f, ok := stdin.(*os.File); ok {
			return runPSRPInteractiveTTY(sessionCtx, pool, o, f, stdout, stderr, interrupts)
		}
	}
	reader := psrpInteractiveReader(o, stdin, isTTY, stderr, sessionCancel)
	prompt := formatPSRPPrompt(o)
	scanner := bufio.NewScanner(reader)
	lastCode := 0
	for {
		line, ok := readNextPSRPLine(scanner, stdout, prompt, isTTY)
		if !ok || sessionCtx.Err() != nil {
			break
		}
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "exit") {
			break
		}
		code, err := runPSRPPipeline(sessionCtx, pool, o, line, nil, stdout, stderr, interrupts)
		lastCode = code
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err.Error())
		}
	}
	if err := scanner.Err(); err != nil && sessionCtx.Err() == nil {
		return exitCodeGeneral, withOperation("read PSRP stdin", "Could not read local stdin.", err)
	}
	return lastCode, nil
}

type termReadWriter struct {
	io.Reader
	io.Writer
}

func runPSRPInteractiveTTY(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	ttyFile *os.File,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	fd := int(ttyFile.Fd())
	t := term.NewTerminal(termReadWriter{Reader: ttyFile, Writer: stdout}, formatPSRPPrompt(o))
	t.AutoCompleteCallback = makePSRPTabCompleter(ctx, pool, t)
	lastCode := 0
	for ctx.Err() == nil {
		line, done, err := readRawTerminalLine(fd, t)
		if done {
			break
		}
		if err != nil {
			return exitCodeGeneral, withOperation("read PSRP terminal", "Could not read from the interactive terminal.", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, "exit") {
			break
		}
		code, runErr := runPSRPPipeline(ctx, pool, o, trimmed, nil, stdout, stderr, interrupts)
		lastCode = code
		if runErr != nil {
			_, _ = fmt.Fprintln(stderr, runErr.Error())
		}
	}
	return lastCode, nil
}

func readRawTerminalLine(fd int, t *term.Terminal) (string, bool, error) {
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return "", false, fmt.Errorf("enter raw terminal mode: %w", err)
	}
	line, readErr := t.ReadLine()
	_ = term.Restore(fd, oldState)
	if errors.Is(readErr, io.EOF) {
		return "", true, nil
	}
	if readErr != nil {
		return "", false, fmt.Errorf("read terminal line: %w", readErr)
	}
	return line, false, nil
}

func makePSRPTabCompleter(ctx context.Context, pool *psrp.RunspacePool, out io.Writer) func(line string, pos int, key rune) (string, int, bool) {
	return func(line string, pos int, key rune) (string, int, bool) {
		if key != '\t' || pool == nil {
			return "", 0, false
		}
		tabCtx, cancel := context.WithTimeout(ctx, tabCompleteTimeout)
		defer cancel()
		res, err := pool.Complete(tabCtx, line, pos)
		if err != nil || res == nil || len(res.Matches) == 0 {
			return "", 0, false
		}
		updated, newPos, changed := psrp.ApplyCompletion(line, pos, res)
		if len(res.Matches) > 1 {
			printCompletionMatches(out, res.Matches)
		}
		if !changed {
			return line, pos, true
		}
		return updated, newPos, true
	}
}

func printCompletionMatches(out io.Writer, matches []psrp.CompletionMatch) {
	if out == nil {
		return
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		label := m.ListItemText
		if label == "" {
			label = m.CompletionText
		}
		names = append(names, label)
	}
	_, _ = fmt.Fprintf(out, "\n%s\n", strings.Join(names, "  "))
}

func psrpInteractiveReader(o options, stdin io.Reader, isTTY bool, stderr io.Writer, cancel context.CancelFunc) io.Reader {
	if !isTTY {
		return stdin
	}
	if esc, enabled, _ := parseEscapeChar(o.escapeChar); enabled {
		return newEscapeFilter(stdin, esc, stderr, cancel)
	}
	return stdin
}

func readNextPSRPLine(scanner *bufio.Scanner, stdout io.Writer, prompt string, isTTY bool) (string, bool) {
	if isTTY {
		_, _ = io.WriteString(stdout, prompt)
	}
	if !scanner.Scan() {
		return "", false
	}
	return strings.TrimSpace(scanner.Text()), true
}

func formatPSRPValue(val any) string {
	switch v := val.(type) {
	case nil:
		return ""
	case string:
		return v
	case *psrp.PSObject:
		if v == nil {
			return ""
		}
		if v.ToString != "" {
			return v.ToString
		}
		return fmt.Sprintf("%v", v.Extended)
	default:
		return fmt.Sprintf("%v", v)
	}
}
