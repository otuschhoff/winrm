package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/wsman"
)

func (s *controlMasterServer) handleExec(msg controlMsg, dec *json.Decoder, send func(controlReply) error) {
	s.runControlExec(dec, send, func(execCtx context.Context, stdinR *io.PipeReader, stdoutW, stderrW io.Writer, childInterrupts *interruptHandler) (int, error) {
		shell, err := s.client.CreateShellWithOptions(execCtx, winrm.ShellOptions{
			Env:              msg.Env,
			WorkingDirectory: msg.WorkDir,
			IdleTimeout:      msg.IdleTimeout,
		})
		if err != nil {
			return exitCodeGeneral, fmt.Errorf("create remote shell: %w", err)
		}
		defer func() { _ = shell.Close() }()

		cmd, err := shell.ExecuteWithContext(execCtx, msg.Command)
		if err != nil {
			return exitCodeGeneral, fmt.Errorf("execute remote command: %w", err)
		}
		defer childInterrupts.push(forwardInterrupt(execCtx, cmd.InterruptWithContext, stderrW))()
		return streamCommand(execCtx, cmd, stdinR, stdoutW, stderrW)
	})
}

func (s *controlMasterServer) runControlExec(
	dec *json.Decoder,
	send func(controlReply) error,
	fn func(ctx context.Context, stdinR *io.PipeReader, stdoutW, stderrW io.Writer, interrupts *interruptHandler) (int, error),
) {
	s.trackActive(1)
	defer s.trackActive(-1)

	execCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()

	childInterrupts := &interruptHandler{handle: cancel}
	stdinR, stdinW := io.Pipe()
	go pumpControlClientInput(execCtx, dec, stdinW, func(context.Context) error {
		childInterrupts.dispatch()
		return nil
	}, cancel)

	stdoutW := &controlStreamWriter{streamType: controlStreamStdout, send: send}
	stderrW := &controlStreamWriter{streamType: controlStreamStderr, send: send}
	code, runErr := fn(execCtx, stdinR, stdoutW, stderrW, childInterrupts)
	_ = send(exitReply(code, runErr))
}

func (s *controlMasterServer) handlePSRPExec(msg controlMsg, dec *json.Decoder, send func(controlReply) error) {
	s.runControlExec(dec, send, func(execCtx context.Context, stdinR *io.PipeReader, stdoutW, stderrW io.Writer, childInterrupts *interruptHandler) (int, error) {
		entry, err := s.getOrOpenPSRPPool(execCtx, msg.Configuration)
		if err != nil {
			return exitCodeGeneral, err
		}
		// Serialize pipeline execution on a shared MaxRunspaces=1 pool so concurrent
		// multiplexed clients do not race on the pool's WS-Man Receive / Defragmenter.
		entry.mu.Lock()
		defer entry.mu.Unlock()
		code, runErr := runPSRPSession(execCtx, entry.pool, options{
			host:          s.host,
			shell:         shellPSRP,
			configuration: msg.Configuration,
			command:       msg.Command,
			listCommands:  msg.ListCommands,
			cmdletMode:    msg.CmdletMode,
			rawOutput:     msg.RawOutput,
			psrpParams:    msg.Params,
			escapeChar:    "none",
		}, stdinR, stdoutW, stderrW, childInterrupts)
		if winrm.IsInvalidSelectors(runErr) {
			s.evictPSRPPool(msg.Configuration, entry)
		}
		return code, runErr
	})
}

func (s *controlMasterServer) handleCIMExec(msg controlMsg, dec *json.Decoder, send func(controlReply) error) {
	s.runControlExec(dec, send, func(execCtx context.Context, stdinR *io.PipeReader, stdoutW, stderrW io.Writer, childInterrupts *interruptHandler) (int, error) {
		return runCIMSession(execCtx, cim.NewClient(wsman.NewClient(s.client)), options{
			host:         s.host,
			shell:        shellCIM,
			command:      msg.Command,
			psrpParams:   msg.Params,
			cimNamespace: msg.CIMNamespace,
			cimOp:        msg.CIMOp,
			cimClass:     msg.CIMClass,
			cimMethod:    msg.CIMMethod,
			cimFormat:    msg.CIMFormat,
			cimKeys:      msg.CIMKeys,
			escapeChar:   "none",
		}, stdinR, stdoutW, stderrW, childInterrupts)
	})
}

func (s *controlMasterServer) handleEventsExec(msg controlMsg, dec *json.Decoder, send func(controlReply) error) {
	s.runControlExec(dec, send, func(execCtx context.Context, _ *io.PipeReader, stdoutW, _ io.Writer, _ *interruptHandler) (int, error) {
		return runClientEvents(execCtx, s.client, options{
			host:               s.host,
			shell:              shellEvents,
			command:            msg.Command,
			cimFormat:          msg.CIMFormat,
			eventChannel:       msg.EventChannel,
			eventXPath:         msg.EventXPath,
			eventBookmarkFile:  msg.EventBookmarkFile,
			eventContentFormat: msg.EventContentFormat,
			eventLocale:        msg.EventLocale,
			eventFromStart:     msg.EventFromStart,
			eventOnce:          msg.EventOnce,
			eventMaxEvents:     msg.EventMaxEvents,
			eventMaxElements:   msg.EventMaxElements,
		}, stdoutW, nil)
	})
}

func (s *controlMasterServer) handleSCPExec(msg controlMsg, dec *json.Decoder, send func(controlReply) error) {
	s.runControlExec(dec, send, func(execCtx context.Context, _ *io.PipeReader, stdoutW, stderrW io.Writer, _ *interruptHandler) (int, error) {
		entry, err := s.getOrOpenPSRPPool(execCtx, msg.Configuration)
		if err != nil {
			return exitCodeGeneral, err
		}
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return runSCPTransfer(execCtx, entry.pool, options{
			host:          s.host,
			shell:         shellSCP,
			configuration: msg.Configuration,
			scpUpload:     msg.SCPUpload,
			scpRecursive:  msg.SCPRecursive,
			scpPreserve:   msg.SCPPreserve,
			quiet:         msg.SCPQuiet,
			scpSources:    msg.SCPSources,
			scpDest:       msg.SCPDest,
		}, stderrW)
	})
}

func pumpControlClientInput(
	ctx context.Context,
	dec *json.Decoder,
	stdinW *io.PipeWriter,
	interrupt func(context.Context) error,
	cancel context.CancelFunc,
) {
	defer func() { _ = stdinW.Close() }()
	for {
		var msg controlMsg
		if err := dec.Decode(&msg); err != nil {
			cancel()
			return
		}
		switch msg.Type {
		case "stdin":
			if len(msg.Data) > 0 {
				if _, err := stdinW.Write(msg.Data); err != nil {
					return
				}
			}
		case "stdin_eof":
			_ = stdinW.Close()
			return
		case "interrupt":
			go func() {
				intCtx, intCancel := context.WithTimeout(ctx, interruptForwardTimeout)
				defer intCancel()
				_ = interrupt(intCtx)
			}()
		}
	}
}

type controlStreamWriter struct {
	streamType string
	send       func(controlReply) error
}

func (w *controlStreamWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.send(controlReply{Type: w.streamType, Data: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}
