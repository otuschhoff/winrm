package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/term"
)

func TestInterruptHandlerSwitches(t *testing.T) {
	local, remote := 0, 0
	handler := &interruptHandler{handle: func() { local++ }}
	handler.dispatch()
	handler.set(func() { remote++ })
	handler.dispatch()
	handler.dispatch()
	handler.set(func() { local++ })
	handler.dispatch()
	if local != 2 || remote != 2 {
		t.Fatalf("local cancellations=%d remote interrupts=%d", local, remote)
	}
}

func TestForwardInterruptDoesNotCancelSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	var stderr bytes.Buffer
	handler := forwardInterrupt(ctx, func(ctx context.Context) error {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 5*time.Second {
			t.Fatal("interrupt is not bounded")
		}
		return nil
	}, &stderr)
	handler()
	handler()
	if calls != 2 || ctx.Err() != nil || stderr.Len() != 0 {
		t.Fatalf("calls=%d canceled=%v stderr=%q", calls, ctx.Err(), stderr.String())
	}
	failure := errors.New("remote rejected Ctrl+C")
	forwardInterrupt(ctx, func(context.Context) error { return failure }, &stderr)()
	if ctx.Err() != nil || !strings.Contains(stderr.String(), "session remains open") ||
		!strings.Contains(stderr.String(), "Details: forward Ctrl+C: remote rejected Ctrl+C") {
		t.Fatalf("failed interrupt did not preserve session or diagnostics: %q", stderr.String())
	}
}

func TestPipedAndSingleCommandInputNotInteractive(t *testing.T) {
	if interactiveInput(options{}, io.NopCloser(strings.NewReader(""))) ||
		interactiveInput(options{command: "whoami"}, io.NopCloser(strings.NewReader(""))) {
		t.Fatal("nonterminal input enabled interrupt forwarding")
	}
}

func TestTerminalStreamCanCloseWhileReadBlocks(t *testing.T) {
	source, writer := io.Pipe()
	defer func() { _ = source.Close() }()
	defer func() { _ = writer.Close() }()
	input := terminalStreamInput(source)
	done := make(chan error, 1)
	go func() {
		_, err := input.Read(make([]byte, 1))
		done <- err
	}()
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("unexpected read error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("session read remained blocked on terminal input")
	}
}

func TestInterruptHandlerPushRestoresAndHandlesNil(t *testing.T) {
	var nilHandler *interruptHandler
	nilHandler.push(func() {})()
	nilHandler.dispatch()

	var order []string
	h := &interruptHandler{handle: func() { order = append(order, "root") }}
	restore1 := h.push(func() { order = append(order, "op1") })
	h.dispatch()
	restore2 := h.push(func() { order = append(order, "op2") })
	h.dispatch()
	restore2()
	h.dispatch()
	restore1()
	h.dispatch()

	got := strings.Join(order, ",")
	if got != "op1,op2,op1,root" {
		t.Fatalf("dispatch order = %q, want %q", got, "op1,op2,op1,root")
	}
}

func TestCtrlCTrackingReaderDistinguishesCtrlCFromEOF(t *testing.T) {
	var out bytes.Buffer
	tracker := &ctrlCTrackingReader{r: bytes.NewReader([]byte("partial\x03"))}
	terminal := term.NewTerminal(termReadWriter{Reader: tracker, Writer: &out}, "PS> ")
	_, err := terminal.ReadLine()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("ReadLine err = %v, want io.EOF", err)
	}
	if !tracker.consumeCtrlC() {
		t.Fatal("expected consumeCtrlC() to be true after 0x03")
	}
	if tracker.consumeCtrlC() {
		t.Fatal("expected second consumeCtrlC() to be false")
	}

	// Real Ctrl+D (0x04) on empty line must NOT be treated as Ctrl+C.
	eofTracker := &ctrlCTrackingReader{r: bytes.NewReader([]byte{0x04})}
	eofTerm := term.NewTerminal(termReadWriter{Reader: eofTracker, Writer: &out}, "PS> ")
	_, err = eofTerm.ReadLine()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("EOF ReadLine err = %v, want io.EOF", err)
	}
	if eofTracker.consumeCtrlC() {
		t.Fatal("Ctrl+D was misclassified as Ctrl+C")
	}
}

func TestForwardInterruptSkipsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	var stderr bytes.Buffer
	forwardInterrupt(ctx, func(context.Context) error {
		called = true
		return nil
	}, &stderr)()
	if called {
		t.Fatal("forwardInterrupt invoked callback on already-canceled context")
	}
}

func TestForwardInterruptSuppressesOverlappingCalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	calls := 0
	var stderr bytes.Buffer
	handler := forwardInterrupt(ctx, func(context.Context) error {
		calls++
		close(started)
		<-release
		return nil
	}, &stderr)

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler()
	}()
	<-started
	handler() // suppressed while first interrupt is in flight
	close(release)
	<-done
	if calls != 1 {
		t.Fatalf("overlapping calls = %d, want 1", calls)
	}
}

func TestReportResultExits130OnRootCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	code := reportResult(ctx, exitCodeInterrupt, ctx.Err(), &stderr)
	if code != exitCodeInterrupt {
		t.Fatalf("reportResult code = %d, want %d", code, exitCodeInterrupt)
	}
}
