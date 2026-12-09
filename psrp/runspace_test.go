package psrp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/wsman"
)

type fakePSRPServer struct {
	mu           sync.Mutex
	poolID       GUID
	defrag       *Defragmenter
	frag         *Fragmenter
	receivedMsgs []*Message
	signals      []string
	deleted      bool
	createCount  int
	sendCount    int
	onReceive    func(commandID string, recvCall int) ([][]byte, bool)
	recvCalls    int
}

func newFakePSRPServer() *fakePSRPServer {
	return &fakePSRPServer{
		defrag: NewDefragmenter(DefaultMaxMessageBytes),
		frag:   NewFragmenter(DefaultMaxFragmentSize),
	}
}

func (s *fakePSRPServer) encodeServerMsg(msgType MessageType, pipelineID GUID, payload any) []byte {
	var data []byte
	if payload != nil {
		var err error
		data, err = MarshalCLIXML(payload)
		if err != nil {
			panic(err)
		}
	}
	wire, err := (Message{
		Destination:    DestinationClient,
		Type:           msgType,
		RunspacePoolID: s.poolID,
		PipelineID:     pipelineID,
		Data:           data,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	frags, err := s.frag.Fragment(wire)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	for _, f := range frags {
		out.Write(f)
	}
	return out.Bytes()
}

func (s *fakePSRPServer) ingestFragments(raw []byte) {
	if len(raw) == 0 {
		return
	}
	msgs, err := s.defrag.Add(raw)
	if err != nil {
		return
	}
	for _, m := range msgs {
		dec, decErr := DecodeMessage(m)
		if decErr != nil {
			continue
		}
		if s.poolID == ZeroGUID {
			s.poolID = dec.RunspacePoolID
		}
		s.receivedMsgs = append(s.receivedMsgs, dec)
	}
}

func (s *fakePSRPServer) handler(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := io.ReadAll(r.Body)
	body := string(bodyBytes)

	s.mu.Lock()
	defer s.mu.Unlock()

	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	switch {
	case strings.Contains(body, wsman.ActionCreate):
		s.createCount++
		if b64 := extractElementText(bodyBytes, "creationXml"); b64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				s.ingestFragments(raw)
			}
		}
		_, _ = io.WriteString(w, soapWrap(`<rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>SHELL-001</rsp:ShellId></rsp:Shell>`))
	case strings.Contains(body, actionShellCommand):
		if b64 := extractElementText(bodyBytes, "Arguments"); b64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				s.ingestFragments(raw)
			}
		}
		_, _ = io.WriteString(w, soapWrap(`<rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:CommandId>CMD-001</rsp:CommandId></rsp:CommandResponse>`))
	case strings.Contains(body, actionShellSend):
		s.sendCount++
		if b64 := extractElementText(bodyBytes, "Stream"); b64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				s.ingestFragments(raw)
			}
		}
		_, _ = io.WriteString(w, soapWrap(`<rsp:SendResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/>`))
	case strings.Contains(body, actionShellSignal):
		s.signals = append(s.signals, extractElementText(bodyBytes, "Code"))
		_, _ = io.WriteString(w, soapWrap(`<rsp:SignalResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/>`))
	case strings.Contains(body, wsman.ActionDelete):
		s.deleted = true
		_, _ = io.WriteString(w, soapWrap(``))
	case strings.Contains(body, actionShellReceive):
		s.recvCalls++
		cmdID := ""
		if strings.Contains(body, `CommandId="`) {
			cmdID = "CMD-001"
		}
		var chunks [][]byte
		var done bool
		if s.onReceive != nil {
			chunks, done = s.onReceive(cmdID, s.recvCalls)
		}
		_, _ = io.WriteString(w, soapWrap(buildReceiveBody(chunks, done)))
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func soapWrap(inner string) string {
	return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Response</a:Action></s:Header><s:Body>` + inner + `</s:Body></s:Envelope>`
}

func buildReceiveBody(chunks [][]byte, done bool) string {
	var b strings.Builder
	b.WriteString(`<rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`)
	for _, c := range chunks {
		b.WriteString(`<rsp:Stream Name="stdout">`)
		b.WriteString(base64.StdEncoding.EncodeToString(c))
		b.WriteString(`</rsp:Stream>`)
	}
	state := "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"
	if done {
		state = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
	}
	_, _ = fmt.Fprintf(&b, `<rsp:CommandState State="%s"/></rsp:ReceiveResponse>`, state)
	return b.String()
}

func newTestWSManClient(t *testing.T, srv *httptest.Server, envSize int) *wsman.Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 10*time.Second)
	params := winrm.DefaultParameters
	if envSize > 0 {
		params.EnvelopeSize = envSize
	}
	base, err := winrm.NewClientWithParameters(ep, "user", "pass", params)
	if err != nil {
		t.Fatal(err)
	}
	return wsman.NewClient(base)
}

type testHostUI struct {
	lines       []string
	errLines    []string
	readLineVal string
	secureVal   string
	choiceIdx   int
}

func (h *testHostUI) WriteLine(text string) { h.lines = append(h.lines, text) }

func (h *testHostUI) WriteErrorLine(text string) { h.errLines = append(h.errLines, text) }

func (h *testHostUI) ReadLine(context.Context) (string, error) { return h.readLineVal, nil }

func (h *testHostUI) ReadLineAsSecureString(context.Context) (string, error) { return h.secureVal, nil }

func (h *testHostUI) PromptForChoice(context.Context, string, string, []string, int) (int, error) {
	return h.choiceIdx, nil
}

func TestRunspacePoolAndAllStreams(t *testing.T) {
	fake := newFakePSRPServer()
	var plID GUID
	fake.onReceive = func(commandID string, recvCall int) ([][]byte, bool) {
		if commandID == "" {
			return [][]byte{
				fake.encodeServerMsg(MessageSessionCapability, ZeroGUID, &PSObject{Extended: map[string]any{"protocolversion": PSVersion("2.3")}}),
				fake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)}}),
			}, false
		}
		for _, m := range fake.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		return [][]byte{
			fake.encodeServerMsg(MessagePipelineOutput, plID, "hello-out"),
			fake.encodeServerMsg(MessageErrorRecord, plID, &PSObject{Extended: map[string]any{"FullyQualifiedErrorId": "Err1", "ErrorDetails_Message": "boom"}}),
			fake.encodeServerMsg(MessageWarningRecord, plID, "warn-1"),
			fake.encodeServerMsg(MessageVerboseRecord, plID, "verb-1"),
			fake.encodeServerMsg(MessageDebugRecord, plID, "dbg-1"),
			fake.encodeServerMsg(MessageInformationRecord, plID, &PSObject{Extended: map[string]any{"MessageData": "info-1"}}),
			fake.encodeServerMsg(MessageProgressRecord, plID, &PSObject{Extended: map[string]any{"Activity": "Work", "PercentComplete": int32(75)}}),
			fake.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()

	pool, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, srv, 0), PoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pool.State() != RunspacePoolOpened || pool.ShellID() != "SHELL-001" {
		t.Fatalf("unexpected pool state=%v shellID=%q", pool.State(), pool.ShellID())
	}

	var cbOut, cbWarn, cbVerb, cbDbg, cbErr, cbInfo, cbProg int
	pl := pool.NewPipeline(Command{Name: "Write-Output 'hello-out'", IsScript: true}).SetHandlers(StreamHandlers{
		OnOutput:      func(any) { cbOut++ },
		OnError:       func(*ErrorRecord) { cbErr++ },
		OnWarning:     func(string) { cbWarn++ },
		OnVerbose:     func(string) { cbVerb++ },
		OnDebug:       func(string) { cbDbg++ },
		OnInformation: func(*InformationRecord) { cbInfo++ },
		OnProgress:    func(*ProgressRecord) { cbProg++ },
	})
	res, err := pl.Invoke(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.State != PipelineCompleted || len(res.Output) != 1 || res.Output[0] != "hello-out" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if cbOut != 1 || cbErr != 1 || cbWarn != 1 || cbVerb != 1 || cbDbg != 1 || cbInfo != 1 || cbProg != 1 {
		t.Fatalf("callback counts = %d %d %d %d %d %d %d", cbOut, cbErr, cbWarn, cbVerb, cbDbg, cbInfo, cbProg)
	}
	if err := pool.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(context.Background()); err != nil {
		t.Fatalf("second Close should be idempotent: %v", err)
	}
	if !fake.deleted || pool.State() != RunspacePoolClosed {
		t.Fatalf("expected shell deleted and pool closed")
	}
}

func TestPipelineStructuredInputHostCallbacksAndFailure(t *testing.T) {
	fake := newFakePSRPServer()
	host := &testHostUI{readLineVal: "alice", secureVal: "secret", choiceIdx: 1}
	pipeRecv := 0
	fake.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return [][]byte{
				fake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)}}),
			}, false
		}
		var plID GUID
		for _, m := range fake.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		pipeRecv++
		if pipeRecv == 1 {
			return [][]byte{
				fake.encodeServerMsg(MessagePipelineHostCall, plID, &PSObject{Extended: map[string]any{"ci": int64(-100), "mi": HostMethodWriteLine1, "mp": &PSObject{List: []any{"prompting"}}}}),
				fake.encodeServerMsg(MessagePipelineHostCall, plID, &PSObject{Extended: map[string]any{"ci": int64(-100), "mi": HostMethodWriteErrorLine, "mp": &PSObject{List: []any{"err-line"}}}}),
				fake.encodeServerMsg(MessagePipelineHostCall, plID, &PSObject{Extended: map[string]any{"ci": int64(1), "mi": HostMethodReadLine, "mp": &PSObject{}}}),
				fake.encodeServerMsg(MessagePipelineHostCall, plID, &PSObject{Extended: map[string]any{"ci": int64(2), "mi": HostMethodReadLineAsSecureString, "mp": &PSObject{}}}),
				fake.encodeServerMsg(MessagePipelineHostCall, plID, &PSObject{Extended: map[string]any{"ci": int64(3), "mi": HostMethodPromptForChoice, "mp": &PSObject{List: []any{"Cap", "Msg", &PSObject{List: []any{"Yes", "No"}}, int32(0)}}}}),
			}, false
		}
		return [][]byte{
			fake.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{
				"PipelineState": int32(PipelineFailed),
				"ExceptionAsErrorRecord": &PSObject{Extended: map[string]any{
					"FullyQualifiedErrorId": "CmdFailed",
					"ErrorDetails_Message":  "failed intentionally",
				}},
			}}),
		}, true
	}

	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()

	pool, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, srv, 0), PoolOptions{
		ConfigurationName: "JEA.Endpoint",
		Host:              host,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	pl := pool.NewPipeline(Command{
		Name:       "Get-Process",
		Parameters: []Parameter{{Name: "Name", Value: "lsass"}},
	})
	if startErr := pl.Start(context.Background()); startErr != nil {
		t.Fatal(startErr)
	}
	if inErr := pl.SendInput(context.Background(), "item1"); inErr != nil {
		t.Fatal(inErr)
	}
	if closeErr := pl.CloseInput(context.Background()); closeErr != nil {
		t.Fatal(closeErr)
	}
	res, waitErr := pl.Wait(context.Background())
	if waitErr == nil || res == nil || res.State != PipelineFailed || res.Reason == nil || res.Reason.FullyQualifiedErrorID != "CmdFailed" {
		t.Fatalf("expected PipelineFailed with CmdFailed, got res=%+v err=%v", res, waitErr)
	}
	if len(host.lines) != 1 || host.lines[0] != "prompting" || len(host.errLines) != 1 || host.errLines[0] != "err-line" {
		t.Fatalf("unexpected host UI writes: lines=%v errLines=%v", host.lines, host.errLines)
	}

	var hostResponses int
	for _, m := range fake.receivedMsgs {
		if m.Type == MessagePipelineHostResponse {
			hostResponses++
		}
	}
	if hostResponses != 3 {
		t.Fatalf("expected 3 PIPELINE_HOST_RESPONSE messages, got %d", hostResponses)
	}
}

func TestPipelineCancelSendsSignalAndBrokenPoolCleansUp(t *testing.T) {
	// 1. Broken pool cleans up shell via Delete.
	brokenFake := newFakePSRPServer()
	brokenFake.onReceive = func(_ string, _ int) ([][]byte, bool) {
		return [][]byte{
			brokenFake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{Extended: map[string]any{
				"RunspaceState": int32(RunspacePoolBroken),
			}}),
		}, true
	}
	brokenSrv := httptest.NewServer(http.HandlerFunc(brokenFake.handler))
	defer brokenSrv.Close()

	if _, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, brokenSrv, 0), PoolOptions{}); err == nil {
		t.Fatal("expected error for Broken RunspacePool")
	}
	if !brokenFake.deleted {
		t.Fatal("expected broken pool open failure to delete shell")
	}

	// 2. Context cancellation during Wait sends powershell_terminate Signal.
	cancelFake := newFakePSRPServer()
	ctx, cancel := context.WithCancel(context.Background())
	cancelFake.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return [][]byte{
				cancelFake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)}}),
			}, false
		}
		cancel()
		return nil, false
	}
	cancelSrv := httptest.NewServer(http.HandlerFunc(cancelFake.handler))
	defer cancelSrv.Close()

	pool, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, cancelSrv, 6000), PoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	// Large script exercises multi-fragment CREATE_PIPELINE (Command + Send).
	_, err = pool.RunScript(ctx, strings.Repeat("a", 4000))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(cancelFake.signals) == 0 || cancelFake.signals[0] != signalTerminate {
		t.Fatalf("expected powershell_terminate signal, got %v", cancelFake.signals)
	}
	if cancelFake.sendCount < 2 {
		t.Fatalf("expected multi-fragment CREATE_PIPELINE to use Send, sendCount=%d", cancelFake.sendCount)
	}
}
