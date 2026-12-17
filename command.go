package winrm

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const commandCleanupTimeout = 5 * time.Second

type commandWriter struct {
	*Command
	mutex sync.Mutex
	eof   bool
}

type commandReader struct {
	*Command
	write  *io.PipeWriter
	read   *io.PipeReader
	stream string
}

// Command represents a given command running on a Shell. This structure allows to get access
// to the various stdout, stderr and stdin pipes.
type Command struct {
	ctx      context.Context
	cancelFn context.CancelFunc
	client   *Client
	shell    *Shell
	id       string
	exitCode int
	err      error

	Stdin  *commandWriter
	Stdout *commandReader
	Stderr *commandReader

	done       chan struct{}
	doneOnce   sync.Once
	startOnce  sync.Once
	stopWatch  func() bool
	stateMu    sync.RWMutex
	signalOnce sync.Once
	signalGate chan struct{}
	signaled   bool
	signalErr  error
}

func newCommandWithOutput(ctx context.Context, shell *Shell, ids string, startOutput bool) (*Command, error) {
	commandContext, cancel := context.WithCancel(ctx)
	command := &Command{
		ctx:      commandContext,
		cancelFn: cancel,
		shell:    shell,
		client:   shell.client,
		id:       ids,
		exitCode: 0,
		err:      nil,
		done:     make(chan struct{}),
	}
	command.initSignalGate()

	command.Stdout = newCommandReader("stdout", command)
	command.Stdin = &commandWriter{
		Command: command,
		eof:     false,
	}
	command.Stderr = newCommandReader("stderr", command)
	if err := command.client.registerCommand(command); err != nil {
		cancel()
		return nil, err
	}

	command.stopWatch = context.AfterFunc(command.ctx, func() {
		select {
		case <-command.done:
			return
		default:
			command.interruptOutput(command.ctx.Err())
		}
	})
	if startOutput {
		command.startOutput()
	}

	return command, nil
}

func (c *Command) interruptOutput(err error) {
	_ = c.Stdout.read.CloseWithError(err)
	_ = c.Stderr.read.CloseWithError(err)
}

func (c *Command) startOutput() {
	c.startOnce.Do(func() {
		go fetchOutput(c.ctx, c)
	})
}

func newCommandReader(stream string, command *Command) *commandReader {
	read, write := io.Pipe()
	return &commandReader{
		Command: command,
		stream:  stream,
		write:   write,
		read:    read,
	}
}

func fetchOutput(ctx context.Context, command *Command) {
	for {
		if err := ctx.Err(); err != nil {
			command.cleanupAfterCancellation(err)
			return
		}
		finished, err := command.slurpAllOutput()
		if contextErr := ctx.Err(); contextErr != nil {
			command.cleanupAfterCancellation(contextErr)
			return
		}
		if finished {
			command.finish(err)
			return
		}
	}
}

func (c *Command) cleanupAfterCancellation(cause error) {
	cleanupContext, cancel := context.WithTimeout(context.Background(), commandCleanupTimeout)
	defer cancel()
	signalErr := c.signal(cleanupContext)
	c.finish(errors.Join(cause, signalErr))
}

func (c *Command) finish(err error) {
	c.doneOnce.Do(func() {
		if c.stopWatch != nil {
			c.stopWatch()
		}
		c.stateMu.Lock()
		c.err = err
		c.stateMu.Unlock()
		_ = c.Stderr.write.CloseWithError(err)
		_ = c.Stdout.write.CloseWithError(err)
		c.client.unregisterCommand(c)
		close(c.done)
		c.cancelFn()
	})
}

func (c *Command) check() error {
	if c.id == "" {
		return errors.New("Command has already been closed")
	}
	if c.shell == nil {
		return errors.New("Command has no associated shell")
	}
	if c.client == nil {
		return errors.New("Command has no associated client")
	}
	return nil
}

// InterruptWithContext sends Ctrl+C to the remote console without closing the
// command or canceling its context. The remote process decides how to handle it.
func (c *Command) InterruptWithContext(ctx context.Context) error {
	if err := c.check(); err != nil {
		return err
	}
	operationContext, finish, err := c.client.beginOperation(ctx)
	if err != nil {
		return err
	}
	defer finish()
	c.initSignalGate()
	select {
	case <-operationContext.Done():
		return operationContext.Err()
	case <-c.signalGate:
	}
	defer func() { c.signalGate <- struct{}{} }()
	if ctxErr := operationContext.Err(); ctxErr != nil {
		return ctxErr
	}
	if ctxErr := c.ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	request := NewCtrlCRequest(c.client.url, c.shell.id, c.id, &c.client.Parameters)
	defer request.Free()
	_, err = c.client.sendRequestContext(operationContext, request)
	return err
}

// Close will terminate the running command
func (c *Command) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), commandCleanupTimeout)
	defer cancel()
	return c.CloseWithContext(ctx)
}

// CloseWithContext terminates the remote command with bounded cleanup.
func (c *Command) CloseWithContext(ctx context.Context) error {
	if err := c.check(); err != nil {
		return err
	}
	c.cancelFn()
	c.interruptOutput(ctx.Err())
	return c.signal(ctx)
}

func (c *Command) signal(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.initSignalGate()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.signalGate:
	}
	defer func() { c.signalGate <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.signaled {
		return c.signalErr
	}
	c.signaled = true
	request := NewSignalRequest(c.client.url, c.shell.id, c.id, &c.client.Parameters)
	defer request.Free()
	_, c.signalErr = c.client.sendRequestContext(ctx, request)
	return c.signalErr
}

func (c *Command) initSignalGate() {
	c.signalOnce.Do(func() {
		c.signalGate = make(chan struct{}, 1)
		c.signalGate <- struct{}{}
	})
}

const (
	commandEOFExitCode = 16001
	base64InputBlock   = 3
	base64OutputBlock  = 4
)

func (c *Command) closeOutputPipes(err error) {
	_ = c.Stderr.write.CloseWithError(err)
	_ = c.Stdout.write.CloseWithError(err)
}

func (c *Command) handleOutputRequestError(err error) (bool, error) {
	if responseError, ok := errors.AsType[*httpResponseError](err); ok {
		if fault, faultErr := parseSOAPFaultResponse(responseError.body); faultErr == nil {
			err = fault
		}
	}
	if errors.Is(err, ErrOperationTimeout) {
		return false, err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		c.stateMu.Lock()
		c.exitCode = commandEOFExitCode
		c.stateMu.Unlock()
	}
	c.closeOutputPipes(err)
	return true, err
}

func (c *Command) writeCommandOutput(stdout, stderr []byte) error {
	if len(stdout) > 0 {
		if _, err := c.Stdout.write.Write(stdout); err != nil {
			_ = c.Stderr.write.CloseWithError(err)
			return err
		}
	}
	if len(stderr) > 0 {
		if _, err := c.Stderr.write.Write(stderr); err != nil {
			_ = c.Stdout.write.CloseWithError(err)
			return err
		}
	}
	return nil
}

func (c *Command) slurpAllOutput() (bool, error) {
	if err := c.check(); err != nil {
		c.closeOutputPipes(err)
		return true, err
	}

	request := NewGetOutputRequest(c.client.url, c.shell.id, c.id, shellOutputStreams, &c.client.Parameters)
	defer request.Free()

	response, err := c.client.sendRequestContext(c.ctx, request)
	if err != nil {
		return c.handleOutputRequestError(err)
	}

	var stdout, stderr bytes.Buffer
	finished, exitCode, err := parseSlurpOutputErrResponse(response, &stdout, &stderr, c.id)
	if err != nil {
		if errors.Is(err, ErrOperationTimeout) {
			return false, err
		}
		c.closeOutputPipes(err)
		return true, err
	}
	if err := c.writeCommandOutput(stdout.Bytes(), stderr.Bytes()); err != nil {
		return true, err
	}
	if finished {
		c.stateMu.Lock()
		c.exitCode = exitCode
		c.stateMu.Unlock()
		_ = c.Stderr.write.Close()
		_ = c.Stdout.write.Close()
	}

	return finished, nil
}

func (c *Command) sendInput(data []byte, eof bool) error {
	if err := c.check(); err != nil {
		return err
	}

	request := NewSendInputRequest(c.client.url, c.shell.id, c.id, data, eof, &c.client.Parameters)
	defer request.Free()
	payload := request.String()
	if len(payload) > c.client.EnvelopeSize {
		return fmt.Errorf("command input request size %d exceeds envelope size %d", len(payload), c.client.EnvelopeSize)
	}

	_, err := c.client.sendPayloadContext(c.ctx, request, payload)
	return err
}

// ExitCode returns command exit code when it is finished. Before that the result is always 0.
func (c *Command) ExitCode() int {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.exitCode
}

// Error returns command execution error if any
func (c *Command) Error() error {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.err
}

// Wait function will block the current goroutine until the remote command terminates.
func (c *Command) Wait() {
	// block until finished
	<-c.done
}

// Write data to this Pipe
// commandWriter implements io.Writer and io.Closer interface
func (w *commandWriter) Write(data []byte) (int, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.write(data, false)
}

func (w *commandWriter) write(data []byte, eof bool) (int, error) {
	if w.eof {
		return 0, io.ErrClosedPipe
	}
	if eof && len(data) > 0 {
		if err := w.validateFinalInputEnvelope(data[:1]); err != nil {
			return 0, err
		}
	}

	written, err := w.writeInputChunks(data, eof)
	if eof && len(data) == 0 {
		err = w.sendInput(nil, true)
	}
	if eof && err == nil {
		w.eof = true
	}
	if err == nil && written < len(data) {
		err = io.ErrShortWrite
	}

	return written, err
}

func (w *commandWriter) validateFinalInputEnvelope(sample []byte) error {
	request := NewSendInputRequest(w.client.url, w.shell.id, w.id, sample, true, &w.client.Parameters)
	minimumFinalSize := len(request.String())
	request.Free()
	if minimumFinalSize > w.client.EnvelopeSize {
		return fmt.Errorf("envelope size %d is too small for command input metadata", w.client.EnvelopeSize)
	}
	return nil
}

func (w *commandWriter) writeInputChunks(data []byte, eof bool) (int, error) {
	written := 0
	for len(data) > 0 {
		n, err := w.maxInputChunkSize(data, eof)
		if err != nil {
			return written, err
		}
		last := n == len(data)
		if err := w.sendInput(data[:n], eof && last); err != nil {
			return written, err
		}
		data = data[n:]
		written += n
	}
	return written, nil
}

func (w *commandWriter) maxInputChunkSize(data []byte, eof bool) (int, error) {
	limit := w.client.EnvelopeSize
	if limit <= 0 {
		return 0, errors.New("envelope size is too small for command input")
	}
	// Measure with a 1-byte payload (4 base64 chars) so the non-self-closing <rsp:Stream>...</rsp:Stream> overhead is exact.
	var sample [1]byte
	sampleReq := NewSendInputRequest(w.client.url, w.shell.id, w.id, sample[:], eof, &w.client.Parameters)
	overhead := len(sampleReq.String()) - base64OutputBlock
	sampleReq.Free()

	if overhead+base64.StdEncoding.EncodedLen(len(data)) <= limit {
		return len(data), nil
	}

	// Non-final chunk omits End="true"; measure exact non-EOF overhead if eof was true.
	if eof {
		nonEOFReq := NewSendInputRequest(w.client.url, w.shell.id, w.id, sample[:], false, &w.client.Parameters)
		overhead = len(nonEOFReq.String()) - base64OutputBlock
		nonEOFReq.Free()
	}
	avail := limit - overhead
	maxBytes := (avail / base64OutputBlock) * base64InputBlock
	if maxBytes <= 0 {
		return 0, fmt.Errorf("envelope size %d is too small for command input metadata", limit)
	}
	return min(len(data), maxBytes), nil
}

// Write data to this Pipe and mark EOF
func (w *commandWriter) WriteClose(data []byte) (int, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.write(data, true)
}

// Close method wrapper
// commandWriter implements io.Closer interface
func (w *commandWriter) Close() error {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	if w.eof {
		return io.ErrClosedPipe
	}
	if err := w.sendInput(nil, true); err != nil {
		return err
	}
	w.eof = true
	return nil
}

// Read data from this Pipe
func (r *commandReader) Read(buf []byte) (int, error) {
	n, err := r.read.Read(buf)
	if err != nil && errors.Is(err, io.EOF) {
		return 0, err
	}
	return n, err
}
