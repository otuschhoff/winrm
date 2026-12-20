package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

func controlSocketAvailable(ctx context.Context, socketPath string) bool {
	if socketPath == "" {
		return false
	}
	dialer := net.Dialer{Timeout: controlDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func sendControlCommand(ctx context.Context, socketPath, command string, stdout io.Writer) (int, error) {
	if socketPath == "" {
		return exitCodeUsage, errors.New("-O requires ControlPath (-S or -o ControlPath=...)")
	}
	cmd := strings.ToLower(strings.TrimSpace(command))
	if cmd != "check" && cmd != "exit" && cmd != "stop" {
		return exitCodeUsage, fmt.Errorf("unsupported -O control command %q (use check, exit, or stop)", command)
	}
	dialer := net.Dialer{Timeout: controlDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return exitCodeGeneral, fmt.Errorf("connect control socket %q: %w", socketPath, err)
	}
	defer func() { _ = conn.Close() }()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if encErr := json.NewEncoder(conn).Encode(controlMsg{Type: cmd}); encErr != nil {
		return exitCodeGeneral, fmt.Errorf("send control command %q: %w", cmd, encErr)
	}
	var reply controlReply
	if decErr := json.NewDecoder(conn).Decode(&reply); decErr != nil {
		return exitCodeGeneral, fmt.Errorf("read control reply: %w", decErr)
	}
	if reply.Type != "ok" {
		return exitCodeGeneral, fmt.Errorf("control command %q failed: %s", cmd, reply.Message)
	}
	switch cmd {
	case "check":
		_, _ = fmt.Fprintf(stdout, "Master running (pid=%d, host=%s, user=%s, active=%d)\n", reply.PID, reply.Host, reply.User, reply.Active)
	case "exit", "stop":
		_, _ = fmt.Fprintf(stdout, "Exit request sent (pid=%d)\n", reply.PID)
	}
	return 0, nil
}

func runViaControlSocket(
	ctx context.Context,
	socketPath string,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	dialer := net.Dialer{Timeout: controlDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return exitCodeGeneral, fmt.Errorf("connect control socket %q: %w", socketPath, err)
	}
	defer func() { _ = conn.Close() }()

	var encMu sync.Mutex
	enc := json.NewEncoder(conn)
	send := func(msg controlMsg) error {
		encMu.Lock()
		defer encMu.Unlock()
		if encErr := enc.Encode(msg); encErr != nil {
			return fmt.Errorf("send control message: %w", encErr)
		}
		return nil
	}

	cmdStr := shellCommand(o)
	if o.shell == shellPSRP || o.shell == shellCIM || o.shell == shellEvents || o.shell == shellSCP {
		cmdStr = o.command
	}
	scpSources, scpDest, absErr := absolutizeLocalSCPPaths(o)
	if absErr != nil {
		return exitCodeGeneral, absErr
	}
	if err := send(controlMsg{
		Type:               "exec",
		Shell:              o.shell,
		Configuration:      o.configuration,
		Command:            cmdStr,
		ListCommands:       o.listCommands,
		CmdletMode:         o.cmdletMode,
		RawOutput:          o.rawOutput,
		Params:             o.psrpParams,
		CIMNamespace:       o.cimNamespace,
		CIMOp:              o.cimOp,
		CIMClass:           o.cimClass,
		CIMMethod:          o.cimMethod,
		CIMFormat:          o.cimFormat,
		CIMKeys:            o.cimKeys,
		EventChannel:       o.eventChannel,
		EventXPath:         o.eventXPath,
		EventBookmarkFile:  o.eventBookmarkFile,
		EventContentFormat: o.eventContentFormat,
		EventLocale:        o.eventLocale,
		EventFromStart:     o.eventFromStart,
		EventOnce:          o.eventOnce,
		EventMaxEvents:     o.eventMaxEvents,
		EventMaxElements:   o.eventMaxElements,
		SCPUpload:          o.scpUpload,
		SCPRecursive:       o.scpRecursive,
		SCPPreserve:        o.scpPreserve,
		SCPQuiet:           o.quiet,
		SCPSources:         scpSources,
		SCPDest:            scpDest,
		Env:                o.env,
		WorkDir:            o.workDir,
		IdleTimeout:        shellIdleTimeout(o),
	}); err != nil {
		return exitCodeGeneral, err
	}

	if interrupts != nil && interactiveInput(o, stdin) {
		defer interrupts.push(func() {
			_ = send(controlMsg{Type: "interrupt"})
		})()
		stdin = terminalStreamInput(stdin)
	}

	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-execCtx.Done()
		_ = conn.Close()
	}()
	go pumpLocalStdinToControl(stdin, send)

	return readControlReplies(json.NewDecoder(conn), stdout, stderr)
}

func pumpLocalStdinToControl(stdin io.Reader, send func(controlMsg) error) {
	buf := make([]byte, controlChunkSize)
	for {
		n, err := stdin.Read(buf)
		if n > 0 {
			if sendErr := send(controlMsg{Type: "stdin", Data: buf[:n]}); sendErr != nil {
				return
			}
		}
		if err != nil {
			_ = send(controlMsg{Type: "stdin_eof"})
			return
		}
	}
}

func readControlReplies(dec *json.Decoder, stdout, stderr io.Writer) (int, error) {
	for {
		var reply controlReply
		if err := dec.Decode(&reply); err != nil {
			return exitCodeGeneral, fmt.Errorf("read control stream: %w", err)
		}
		switch reply.Type {
		case "stdout":
			if _, err := stdout.Write(reply.Data); err != nil {
				return exitCodeGeneral, fmt.Errorf("write stdout: %w", err)
			}
		case "stderr":
			if _, err := stderr.Write(reply.Data); err != nil {
				return exitCodeGeneral, fmt.Errorf("write stderr: %w", err)
			}
		case "exit":
			return reply.Code, controlReplyError(reply)
		case "error":
			return exitCodeGeneral, controlReplyError(reply)
		}
	}
}

func controlReplyError(reply controlReply) error {
	if reply.Message == "" {
		return nil
	}
	if reply.Summary != "" {
		return withOperation("control master", reply.Summary, errors.New(reply.Message))
	}
	return errors.New(reply.Message)
}
