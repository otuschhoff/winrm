package psrp

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/wsman"
)

func TestDisconnectReconnectConnectAndEnumerateShells(t *testing.T) {
	srv := newFakePSRPServer()
	var disconnected, reconnected, connected bool
	var disconnectBody string

	srv.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return serverOpenChunks(srv), false
		}
		var plID GUID
		for _, m := range srv.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		return [][]byte{
			srv.encodeServerMsg(MessagePipelineOutput, plID, "reconnected-ok"),
			srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, wsman.ActionEnumerate):
			_, _ = io.WriteString(w, soapWrap(`<wsen:EnumerateResponse xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><wsman:Items><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>11111111-2222-3333-4444-555555555555</rsp:ShellId><rsp:Name>Runspace1</rsp:Name><rsp:ResourceUri>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</rsp:ResourceUri><rsp:Owner>CONTOSO\alice</rsp:Owner><rsp:State>Disconnected</rsp:State><rsp:IdleTimeOut>PT7200S</rsp:IdleTimeOut></rsp:Shell></wsman:Items><wsman:EndOfSequence/></wsen:EnumerateResponse>`))
		case strings.Contains(body, actionShellDisconnect):
			disconnected = true
			disconnectBody = body
			_, _ = io.WriteString(w, soapWrap(`<rsp:DisconnectResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/>`))
		case strings.Contains(body, actionShellReconnect):
			reconnected = true
			_, _ = io.WriteString(w, soapWrap(`<rsp:ReconnectResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/>`))
		case strings.Contains(body, actionShellConnect):
			connected = true
			if b64 := extractElementText(bodyBytes, "connectXml"); b64 != "" {
				if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
					srv.ingestFragments(raw)
				}
			}
			chunks := serverOpenChunks(srv)
			var combined []byte
			for _, ch := range chunks {
				combined = append(combined, ch...)
			}
			_, _ = io.WriteString(w, soapWrap(`<rsp:ConnectResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><connectResponseXml xmlns="http://schemas.microsoft.com/powershell">`+base64.StdEncoding.EncodeToString(combined)+`</connectResponseXml></rsp:ConnectResponse>`))
		default:
			r.Body = io.NopCloser(strings.NewReader(body))
			srv.handler(w, r)
		}
	}))
	defer ts.Close()

	client := newTestWSManClient(t, ts, 0)

	// 1. EnumerateShells
	shells, err := EnumerateShells(context.Background(), client, "")
	if err != nil {
		t.Fatalf("EnumerateShells: %v", err)
	}
	if len(shells) != 1 || shells[0].ShellID != "11111111-2222-3333-4444-555555555555" || shells[0].State != "Disconnected" || shells[0].Owner != `CONTOSO\alice` {
		t.Fatalf("unexpected EnumerateShells: %+v", shells)
	}

	// 2. Open -> Disconnect (verifying IdleTimeOut and Close does not Delete)
	pool, err := OpenRunspacePool(context.Background(), client, PoolOptions{})
	if err != nil {
		t.Fatalf("OpenRunspacePool: %v", err)
	}
	if err := pool.Disconnect(context.Background(), 2*time.Hour); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if !disconnected || !strings.Contains(disconnectBody, "<rsp:IdleTimeOut>PT7200S</rsp:IdleTimeOut>") {
		t.Fatalf("disconnect not sent with idle timeout: %q", disconnectBody)
	}
	if pool.State() != RunspacePoolDisconnected {
		t.Fatalf("pool state = %v, want Disconnected", pool.State())
	}
	// Close after Disconnect must be a no-op (must NOT delete the disconnected shell).
	if err := pool.Close(context.Background()); err != nil {
		t.Fatalf("Close after Disconnect: %v", err)
	}
	if srv.deleted {
		t.Fatal("Close deleted a disconnected shell")
	}

	// 3. ReconnectRunspacePool -> run pipeline
	reconn, err := ReconnectRunspacePool(context.Background(), client, "SHELL-001", PoolOptions{})
	if err != nil {
		t.Fatalf("ReconnectRunspacePool: %v", err)
	}
	if !reconnected || reconn.State() != RunspacePoolOpened {
		t.Fatalf("reconnect failed: reconnected=%v state=%v", reconnected, reconn.State())
	}
	res, err := reconn.RunScript(context.Background(), "'hi'")
	if err != nil || len(res.Output) != 1 || res.Output[0] != "reconnected-ok" {
		t.Fatalf("RunScript after reconnect: res=%+v err=%v", res, err)
	}

	// 4. ConnectRunspacePool (new client handshake)
	connPool, err := ConnectRunspacePool(context.Background(), client, "11111111-2222-3333-4444-555555555555", PoolOptions{})
	if err != nil {
		t.Fatalf("ConnectRunspacePool: %v", err)
	}
	if !connected || connPool.State() != RunspacePoolOpened {
		t.Fatalf("connect failed: connected=%v state=%v", connected, connPool.State())
	}
}
