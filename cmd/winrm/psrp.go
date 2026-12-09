package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

const shellPSRP = "psrp"

type cliHostUI struct {
	mu     sync.Mutex
	reader *bufio.Reader
	stdout io.Writer
	stderr io.Writer
}

func newCLIHostUI(stdin io.Reader, stdout, stderr io.Writer) *cliHostUI {
	return &cliHostUI{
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
	return h.ReadLine(ctx)
}

func runClientPSRP(
	ctx context.Context,
	client *winrm.Client,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	pool, err := psrp.OpenRunspacePool(ctx, wsman.NewClient(client), psrp.PoolOptions{
		ConfigurationName: o.configuration,
		Host:              newCLIHostUI(stdin, stdout, stderr),
	})
	if err != nil {
		return exitCodeGeneral, withOperation("open PSRP runspace pool on "+o.host, "Could not open a PSRP RunspacePool on "+o.host+". Check the WinRM listener, configuration name, and permissions; see Details.", err)
	}
	code, runErr := runPSRPSession(ctx, pool, o, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("close PSRP runspace pool", "Could not close the remote PSRP RunspacePool.", pool.Close(context.WithoutCancel(ctx)))
	return code, errors.Join(runErr, closeErr)
}

func runPSRPSession(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	if o.command != "" {
		return runPSRPPipeline(ctx, pool, o.command, stdout, stderr, interrupts)
	}
	return runPSRPInteractive(ctx, pool, o, stdin, stdout, stderr, interrupts)
}

func runPSRPPipeline(
	ctx context.Context,
	pool *psrp.RunspacePool,
	script string,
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

	pl := pool.NewPipeline(psrp.Command{Name: script, IsScript: true}).SetHandlers(psrp.StreamHandlers{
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
	})
	res, err := pl.Invoke(plCtx)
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

	var reader io.Reader = stdin
	if interactiveInput(o, stdin) {
		if esc, enabled, _ := parseEscapeChar(o.escapeChar); enabled {
			reader = newEscapeFilter(stdin, esc, stderr, sessionCancel)
		}
	}

	scanner := bufio.NewScanner(reader)
	lastCode := 0
	for scanner.Scan() {
		if sessionCtx.Err() != nil {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "exit") {
			break
		}
		code, err := runPSRPPipeline(sessionCtx, pool, line, stdout, stderr, interrupts)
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
