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

var activeRawTerm rawTermGuard

func restoreActiveRawTerminal() {
	activeRawTerm.restore()
}

type interruptHandler struct {
	mu     sync.Mutex
	handle func()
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

func interactiveInput(o options, stdin io.ReadCloser) bool {
	file, ok := stdin.(*os.File)
	return o.command == "" && ok && term.IsTerminal(int(file.Fd()))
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

func readRawTerminalLine(fd int, tracker *ctrlCTrackingReader, t *term.Terminal, out io.Writer) (line string, interrupted, eof bool, err error) {
	if _, err := activeRawTerm.enter(fd); err != nil {
		return "", false, false, err
	}
	line, readErr := t.ReadLine()
	activeRawTerm.restore()
	if tracker != nil && tracker.consumeCtrlC() {
		_, _ = io.WriteString(out, "^C\n")
		return "", true, false, nil
	}
	if errors.Is(readErr, io.EOF) {
		return "", false, true, nil
	}
	if readErr != nil {
		return "", false, false, fmt.Errorf("read terminal line: %w", readErr)
	}
	return line, false, false, nil
}

type replConfig struct {
	name          string
	opts          options
	prompt        func() string
	isExit        func(string) bool
	setupTerminal func(ctx context.Context, t *term.Terminal)
	execLine      func(ctx context.Context, line string) (int, error)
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
		if !ok || sessionCtx.Err() != nil {
			break
		}
		if line == "" {
			continue
		}
		if cfg.isExit(line) {
			break
		}
		code, err := cfg.execLine(sessionCtx, line)
		lastCode = code
		if err != nil {
			if sessionCtx.Err() != nil {
				return exitCodeInterrupt, sessionCtx.Err()
			}
			_, _ = fmt.Fprintln(stderr, err.Error())
		}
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
	lastCode := 0
	for ctx.Err() == nil {
		t.SetPrompt(cfg.prompt())
		line, interrupted, eof, err := readRawTerminalLine(fd, tracker, t, stdout)
		if interrupted {
			lastCode = exitCodeInterrupt
			continue
		}
		if eof {
			break
		}
		if err != nil {
			return exitCodeGeneral, withOperation("read "+cfg.name+" terminal", "Could not read from the interactive terminal.", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if cfg.isExit(trimmed) {
			break
		}
		code, runErr := cfg.execLine(ctx, trimmed)
		lastCode = code
		if runErr != nil {
			if ctx.Err() != nil {
				return exitCodeInterrupt, ctx.Err()
			}
			_, _ = fmt.Fprintln(stderr, runErr.Error())
		}
	}
	if ctx.Err() != nil {
		return exitCodeInterrupt, ctx.Err()
	}
	return lastCode, nil
}
