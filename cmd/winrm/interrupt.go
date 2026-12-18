package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

const asciiCtrlC byte = 0x03

type rawTermGuard struct {
	mu    sync.Mutex
	fd    int
	state *term.State
}

func (g *rawTermGuard) enter(fd int) (*term.State, error) {
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("enter raw terminal mode: %w", err)
	}
	g.mu.Lock()
	g.fd = fd
	g.state = oldState
	g.mu.Unlock()
	return oldState, nil
}

func (g *rawTermGuard) restore() {
	g.mu.Lock()
	fd, state := g.fd, g.state
	g.state = nil
	g.mu.Unlock()
	if state != nil {
		_ = term.Restore(fd, state)
	}
}

type interruptHandler struct {
	mu      sync.Mutex
	handle  func()
	rawTerm rawTermGuard
}

func (h *interruptHandler) set(handle func()) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.handle = handle
	h.mu.Unlock()
}

func (h *interruptHandler) push(handle func()) func() {
	if h == nil {
		return func() {}
	}
	h.mu.Lock()
	previous := h.handle
	h.handle = handle
	h.mu.Unlock()
	return func() {
		h.set(previous)
	}
}

func (h *interruptHandler) dispatch() {
	if h == nil {
		return
	}
	h.mu.Lock()
	handle := h.handle
	h.mu.Unlock()
	if handle != nil {
		handle()
	}
}

const interruptForwardTimeout = 5 * time.Second

func forwardInterrupt(ctx context.Context, interrupt func(context.Context) error, stderr io.Writer) func() {
	var inFlight atomic.Bool
	return func() {
		if ctx.Err() != nil || !inFlight.CompareAndSwap(false, true) {
			return
		}
		defer inFlight.Store(false)
		interruptContext, cancel := context.WithTimeout(ctx, interruptForwardTimeout)
		defer cancel()
		err := interrupt(interruptContext)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "winrm:", formatCLIError(withOperation(
				"forward Ctrl+C", "Could not interrupt the remote process. The session remains open; check Details or disconnect with exit.", err)))
		}
	}
}

func isTerminalInput(stdin io.Reader) bool {
	file, ok := stdin.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func interactiveInput(o options, stdin io.ReadCloser) bool {
	return o.command == "" && isTerminalInput(stdin)
}

func terminalStreamInput(stdin io.Reader) io.ReadCloser {
	reader, writer := io.Pipe()
	// A terminal Read may not unblock on Close. Only the forwarding goroutine
	// can remain blocked until process exit; the session reads a closable pipe.
	go func() {
		_, err := io.Copy(writer, stdin)
		_ = writer.CloseWithError(err)
	}()
	return reader
}

type ctrlCTrackingReader struct {
	r        io.Reader
	mu       sync.Mutex
	sawCtrlC bool
}

func (c *ctrlCTrackingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && bytes.IndexByte(p[:n], asciiCtrlC) >= 0 {
		c.mu.Lock()
		c.sawCtrlC = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *ctrlCTrackingReader) consumeCtrlC() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.sawCtrlC
	c.sawCtrlC = false
	return v
}

type terminalLineResult struct {
	line        string
	interrupted bool
	eof         bool
}

func readRawTerminalLine(guard *rawTermGuard, fd int, tracker *ctrlCTrackingReader, t *term.Terminal, out io.Writer) (terminalLineResult, error) {
	if _, err := guard.enter(fd); err != nil {
		return terminalLineResult{}, err
	}
	line, readErr := t.ReadLine()
	guard.restore()
	if tracker != nil && tracker.consumeCtrlC() {
		_, _ = io.WriteString(out, "^C\n")
		return terminalLineResult{interrupted: true}, nil
	}
	if errors.Is(readErr, io.EOF) {
		return terminalLineResult{eof: true}, nil
	}
	if readErr != nil {
		return terminalLineResult{}, fmt.Errorf("read terminal line: %w", readErr)
	}
	return terminalLineResult{line: line}, nil
}

type replConfig struct {
	name          string
	opts          options
	interrupts    *interruptHandler
	prompt        func() string
	isExit        func(string) bool
	setupTerminal func(ctx context.Context, t *term.Terminal)
	execLine      func(ctx context.Context, line string) (int, error)
}

func execREPLLine(ctx context.Context, line string, cfg replConfig, stderr io.Writer) (int, bool, error) {
	code, err := cfg.execLine(ctx, line)
	if err == nil {
		return code, false, nil
	}
	if ctx.Err() != nil {
		return exitCodeInterrupt, true, ctx.Err()
	}
	_, _ = fmt.Fprintln(stderr, err.Error())
	return code, false, nil
}

func runInteractiveREPL(
	ctx context.Context,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	cfg replConfig,
) (int, error) {
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	isTTY := interactiveInput(cfg.opts, stdin)
	if isTTY {
		if f, ok := stdin.(*os.File); ok {
			return runInteractiveREPLTTY(sessionCtx, f, stdout, stderr, cfg)
		}
	}

	reader := psrpInteractiveReader(cfg.opts, stdin, isTTY, stderr, sessionCancel)
	scanner := bufio.NewScanner(reader)
	lastCode := 0
	for {
		line, ok := readNextPSRPLine(scanner, stdout, cfg.prompt(), isTTY)
		if !ok || sessionCtx.Err() != nil || cfg.isExit(line) {
			break
		}
		if line == "" {
			continue
		}
		code, stop, err := execREPLLine(sessionCtx, line, cfg, stderr)
		if stop {
			return code, err
		}
		lastCode = code
	}
	if err := scanner.Err(); err != nil && sessionCtx.Err() == nil {
		return exitCodeGeneral, withOperation("read "+cfg.name+" stdin", "Could not read local stdin.", err)
	}
	if sessionCtx.Err() != nil {
		return exitCodeInterrupt, sessionCtx.Err()
	}
	return lastCode, nil
}

func runInteractiveREPLTTY(
	ctx context.Context,
	ttyFile *os.File,
	stdout, stderr io.Writer,
	cfg replConfig,
) (int, error) {
	fd := int(ttyFile.Fd())
	tracker := &ctrlCTrackingReader{r: ttyFile}
	t := term.NewTerminal(termReadWriter{Reader: tracker, Writer: stdout}, cfg.prompt())
	if cfg.setupTerminal != nil {
		cfg.setupTerminal(ctx, t)
	}
	guard := new(rawTermGuard)
	if cfg.interrupts != nil {
		guard = &cfg.interrupts.rawTerm
	}
	lastCode := 0
	for ctx.Err() == nil {
		t.SetPrompt(cfg.prompt())
		res, err := readRawTerminalLine(guard, fd, tracker, t, stdout)
		if res.interrupted {
			lastCode = exitCodeInterrupt
			continue
		}
		if err != nil {
			return exitCodeGeneral, withOperation("read "+cfg.name+" terminal", "Could not read from the interactive terminal.", err)
		}
		trimmed := strings.TrimSpace(res.line)
		if res.eof || cfg.isExit(trimmed) {
			break
		}
		if trimmed == "" {
			continue
		}
		code, stop, runErr := execREPLLine(ctx, trimmed, cfg, stderr)
		if stop {
			return code, runErr
		}
		lastCode = code
	}
	if ctx.Err() != nil {
		return exitCodeInterrupt, ctx.Err()
	}
	return lastCode, nil
}
