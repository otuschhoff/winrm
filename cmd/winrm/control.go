package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/winrm"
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
	if err := prepareControlSocketPath(ctx, socketPath); err != nil {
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

func prepareControlSocketPath(ctx context.Context, socketPath string) error {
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
		if controlSocketAvailable(ctx, socketPath) {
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
