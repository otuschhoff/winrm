package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	controlSocketFileMode = 0o600
	controlSocketDirMode  = 0o700
	controlDialTimeout    = 5 * time.Second
	controlChunkSize      = 32 << 10
	controlMaxConnections = 64

	controlMsgCheck       = "check"
	controlMsgExit        = "exit"
	controlMsgStop        = "stop"
	controlMsgExec        = "exec"
	controlReplyTypeOK    = "ok"
	controlReplyTypeError = "error"
	controlReplyTypeExit  = "exit"
	controlStreamStdout   = "stdout"
	controlStreamStderr   = "stderr"
)

type controlMsg struct {
	Type               string            `json:"type"`
	Shell              string            `json:"shell,omitempty"`
	Configuration      string            `json:"configuration,omitempty"`
	Command            string            `json:"command,omitempty"`
	ListCommands       bool              `json:"list_commands,omitempty"`
	CmdletMode         bool              `json:"cmdlet_mode,omitempty"`
	RawOutput          bool              `json:"raw_output,omitempty"`
	Params             map[string]string `json:"params,omitempty"`
	CIMNamespace       string            `json:"cim_namespace,omitempty"`
	CIMOp              string            `json:"cim_op,omitempty"`
	CIMClass           string            `json:"cim_class,omitempty"`
	CIMMethod          string            `json:"cim_method,omitempty"`
	CIMFormat          string            `json:"cim_format,omitempty"`
	CIMKeys            map[string]string `json:"cim_keys,omitempty"`
	EventChannel       string            `json:"event_channel,omitempty"`
	EventXPath         string            `json:"event_xpath,omitempty"`
	EventBookmarkFile  string            `json:"event_bookmark_file,omitempty"`
	EventContentFormat string            `json:"event_content_format,omitempty"`
	EventLocale        string            `json:"event_locale,omitempty"`
	EventFromStart     bool              `json:"event_from_start,omitempty"`
	EventOnce          bool              `json:"event_once,omitempty"`
	EventMaxEvents     int               `json:"event_max_events,omitempty"`
	EventMaxElements   int               `json:"event_max_elements,omitempty"`
	SCPUpload          bool              `json:"scp_upload,omitempty"`
	SCPRecursive       bool              `json:"scp_recursive,omitempty"`
	SCPPreserve        bool              `json:"scp_preserve,omitempty"`
	SCPQuiet           bool              `json:"scp_quiet,omitempty"`
	SCPSources         []string          `json:"scp_sources,omitempty"`
	SCPDest            string            `json:"scp_dest,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	WorkDir            string            `json:"workdir,omitempty"`
	IdleTimeout        string            `json:"idle_timeout,omitempty"`
	Data               []byte            `json:"data,omitempty"`
}

type controlReply struct {
	Type    string `json:"type"`
	PID     int    `json:"pid,omitempty"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	Active  int    `json:"active,omitempty"`
	Data    []byte `json:"data,omitempty"`
	Code    int    `json:"code,omitempty"`
	Summary string `json:"summary,omitempty"`
	Message string `json:"message,omitempty"`
}

func exitReply(code int, err error) controlReply {
	if err == nil {
		return controlReply{Type: controlReplyTypeExit, Code: code}
	}
	return controlReply{
		Type:    controlReplyTypeExit,
		Code:    code,
		Summary: summarizeCLIError(err),
		Message: err.Error(),
	}
}

type pooledPSRP struct {
	mu   sync.Mutex
	pool *psrp.RunspacePool
}

type controlMasterServer struct {
	client      *winrm.Client
	host        string
	user        string
	socketPath  string
	persist     time.Duration
	listener    net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	stopOnce    sync.Once
	wg          sync.WaitGroup
	mu          sync.Mutex
	stopped     bool
	active      int
	idleTimer   *time.Timer
	connSem     chan struct{}
	psrpPools   map[string]*pooledPSRP
	psrpOpening map[string]*psrpPoolOpenCall
}

type psrpPoolOpenCall struct {
	done  chan struct{}
	entry *pooledPSRP
	err   error
}

func startControlMaster(ctx context.Context, client *winrm.Client, o options, socketPath string) (*controlMasterServer, error) {
	if socketPath == "" {
		return nil, errors.New("ControlPath (-S) is required for ControlMaster mode")
	}
	if err := prepareControlSocketPath(socketPath); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen control socket %q: %w", socketPath, err)
	}
	if chmodErr := os.Chmod(socketPath, controlSocketFileMode); chmodErr != nil {
		_ = listener.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod control socket %q: %w", socketPath, chmodErr)
	}

	persist, err := parseControlPersist(o.controlPersist)
	if err != nil {
		_ = listener.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}

	masterCtx, cancel := context.WithCancel(ctx)
	srv := &controlMasterServer{
		client:      client,
		host:        o.host,
		user:        o.user,
		socketPath:  socketPath,
		persist:     persist,
		listener:    listener,
		ctx:         masterCtx,
		connSem:     make(chan struct{}, controlMaxConnections),
		psrpPools:   make(map[string]*pooledPSRP),
		psrpOpening: make(map[string]*psrpPoolOpenCall),
		cancel:      cancel,
	}
	go func() {
		<-masterCtx.Done()
		_ = listener.Close()
	}()
	srv.wg.Add(1)
	go srv.acceptLoop()
	return srv, nil
}

func prepareControlSocketPath(socketPath string) error {
	if dir := filepath.Dir(socketPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, controlSocketDirMode); err != nil {
			return fmt.Errorf("create control socket directory: %w", err)
		}
	}
	info, err := os.Lstat(socketPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("control socket path %q must not be a symlink", socketPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("control socket path %q exists and is not a Unix socket", socketPath)
		}
		if controlSocketAvailable(socketPath) {
			return fmt.Errorf("control socket %q is already active", socketPath)
		}
		if rmErr := os.Remove(socketPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove stale control socket %q: %w", socketPath, rmErr)
		}
	}
	return nil
}

func parseControlPersist(spec string) (time.Duration, error) {
	trimmed := strings.TrimSpace(strings.ToLower(spec))
	switch trimmed {
	case "", "no", "false", "0":
		return 0, nil
	case "yes", "true":
		return -1, nil
	default:
		d, err := parseSSHDuration(trimmed)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("invalid ControlPersist %q", spec)
		}
		return d, nil
	}
}

func (s *controlMasterServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		select {
		case s.connSem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer func() { <-s.connSem }()
				s.handleConn(conn)
			}()
		default:
			_ = json.NewEncoder(conn).Encode(controlReply{
				Type:    controlReplyTypeError,
				Message: "control master connection limit reached",
			})
			_ = conn.Close()
		}
	}
}

func (s *controlMasterServer) stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		if s.idleTimer != nil {
			s.idleTimer.Stop()
			s.idleTimer = nil
		}
		pools := make([]*psrp.RunspacePool, 0, len(s.psrpPools))
		for k, entry := range s.psrpPools {
			pools = append(pools, entry.pool)
			delete(s.psrpPools, k)
		}
		s.mu.Unlock()
		closeCtx, closeCancel := context.WithTimeout(context.Background(), controlDialTimeout)
		for _, p := range pools {
			_ = p.Close(closeCtx)
		}
		closeCancel()
		s.cancel()
		_ = s.listener.Close()
		_ = os.Remove(s.socketPath)
	})
}

func (s *controlMasterServer) wait() {
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
}

func (s *controlMasterServer) armIdleTimer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.persist <= 0 || s.active > 0 {
		return
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(s.persist, s.stop)
}

func (s *controlMasterServer) trackActive(delta int) {
	s.mu.Lock()
	s.active += delta
	if s.active > 0 && s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	shouldArm := !s.stopped && s.active == 0 && s.persist > 0
	s.mu.Unlock()
	if shouldArm {
		s.armIdleTimer()
	}
}

func (s *controlMasterServer) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() { _ = conn.Close() }()

	dec := json.NewDecoder(conn)
	var encMu sync.Mutex
	enc := json.NewEncoder(conn)
	send := func(reply controlReply) error {
		encMu.Lock()
		defer encMu.Unlock()
		if err := enc.Encode(reply); err != nil {
			return fmt.Errorf("encode control reply: %w", err)
		}
		return nil
	}

	var msg controlMsg
	if err := dec.Decode(&msg); err != nil {
		return
	}
	switch msg.Type {
	case controlMsgCheck:
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		_ = send(controlReply{Type: controlReplyTypeOK, PID: os.Getpid(), Host: s.host, User: s.user, Active: active})
	case controlMsgExit, controlMsgStop:
		_ = send(controlReply{Type: controlReplyTypeOK, PID: os.Getpid()})
		go s.stop()
	case controlMsgExec:
		switch msg.Shell {
		case shellPSRP:
			s.handlePSRPExec(msg, dec, send)
		case shellCIM:
			s.handleCIMExec(msg, dec, send)
		case shellEvents:
			s.handleEventsExec(msg, dec, send)
		case shellSCP:
			s.handleSCPExec(msg, dec, send)
		default:
			s.handleExec(msg, dec, send)
		}
	default:
		_ = send(controlReply{Type: controlReplyTypeError, Message: fmt.Sprintf("unsupported control message %q", msg.Type)})
	}
}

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

func (s *controlMasterServer) getOrOpenPSRPPool(ctx context.Context, cfgName string) (*pooledPSRP, error) {
	key := strings.TrimSpace(cfgName)
	if key == "" {
		key = psrp.DefaultConfiguration
	}
	for {
		s.mu.Lock()
		if existing, ok := s.psrpPools[key]; ok {
			if existing.pool.State() == psrp.RunspacePoolOpened {
				s.mu.Unlock()
				return existing, nil
			}
			delete(s.psrpPools, key)
		}
		if call, inFlight := s.psrpOpening[key]; inFlight {
			s.mu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return nil, call.err
				}
				return call.entry, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call := &psrpPoolOpenCall{done: make(chan struct{})}
		if s.psrpOpening == nil {
			s.psrpOpening = make(map[string]*psrpPoolOpenCall)
		}
		s.psrpOpening[key] = call
		s.mu.Unlock()

		pool, err := psrp.OpenRunspacePool(ctx, wsman.NewClient(s.client), psrp.PoolOptions{
			ConfigurationName: key,
		})
		if err != nil {
			call.err = fmt.Errorf("open pooled PSRP runspace pool %q: %w", key, err)
		} else {
			call.entry = &pooledPSRP{pool: pool}
		}

		s.mu.Lock()
		delete(s.psrpOpening, key)
		if call.err == nil {
			s.psrpPools[key] = call.entry
		}
		close(call.done)
		s.mu.Unlock()
		return call.entry, call.err
	}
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

func (s *controlMasterServer) evictPSRPPool(cfgName string, target *pooledPSRP) {
	key := strings.TrimSpace(cfgName)
	if key == "" {
		key = psrp.DefaultConfiguration
	}
	s.mu.Lock()
	if s.psrpPools[key] == target {
		delete(s.psrpPools, key)
	}
	s.mu.Unlock()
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

func controlSocketAvailable(socketPath string) bool {
	if socketPath == "" {
		return false
	}
	dialer := net.Dialer{Timeout: controlDialTimeout}
	conn, err := dialer.DialContext(context.Background(), "unix", socketPath)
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
