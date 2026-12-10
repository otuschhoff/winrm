package winrm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

func TestKerberosEncryptedShellLifecycle(t *testing.T) {
	initiator, acceptor := newTestSecurityContextPair(t, 18, []byte("0123456789abcdef0123456789abcdef"), true)
	framer, err := spnego.NewSessionMessageFramer(acceptor, soapXMLContentType, DefaultParameters.EnvelopeSize)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var actions []string
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requestCount++
		if requestCount == 1 {
			if request.Body != nil {
				body, readErr := io.ReadAll(request.Body)
				if readErr != nil || len(body) != 0 {
					t.Errorf("bootstrap body = %q, %v", body, readErr)
				}
			}
			writer.Header().Set(spnego.HTTPHeaderAuthResponse, "Negotiate")
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if requestCount == 2 {
			writer.Header().Set(spnego.HTTPHeaderAuthResponse, fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep")))
			writer.WriteHeader(http.StatusOK)
			return
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Error(readErr)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		plaintext, openErr := framer.Open(request.Header.Get("Content-Type"), body)
		if openErr != nil {
			t.Error(openErr)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		action, response := encryptedLifecycleResponse(string(plaintext))
		actions = append(actions, action)
		contentType, responseBody, sealErr := framer.Seal([]byte(response))
		if sealErr != nil {
			t.Error(sealErr)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", contentType)
		_, _ = writer.Write(responseBody)
	}))
	defer server.Close()

	session := &kerberosSession{
		state: kerberosSessionCredentialsReady, endpoint: server.URL, spn: "HTTP/host.example.test",
		requireEncryption: true, httpClient: server.Client(),
	}
	session.bootstrap = newFixtureSessionBootstrap(session, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: initiator}
	})
	transport := &ClientKerberos{session: session}
	client := &Client{Parameters: *DefaultParameters, url: server.URL, http: transport}
	stdout, stderr, exitCode, err := client.RunCmdWithContext(context.Background(), "hostname")
	if err != nil {
		t.Fatal(err)
	}
	if exitCode != 0 || stdout != "host.example.test\n" || stderr != "" {
		t.Fatalf("command result = stdout %q, stderr %q, exit %d", stdout, stderr, exitCode)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	wantActions := []string{"create", "command", "receive", "signal", "delete"}
	if strings.Join(actions, ",") != strings.Join(wantActions, ",") {
		t.Fatalf("actions = %q, want %q", actions, wantActions)
	}
}

func encryptedLifecycleResponse(request string) (string, string) {
	switch {
	case strings.Contains(request, "transfer/Create"):
		return "create", createShellResponse
	case strings.Contains(request, "shell/Command"):
		return "command", executeCommandResponse
	case strings.Contains(request, "shell/Receive"):
		return "receive", kerberosPhase4Receive([]byte("host.example.test\n"), nil, true, 0)
	case strings.Contains(request, "shell/Signal"):
		return "signal", `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"/>`
	case strings.Contains(request, "transfer/Delete"):
		return "delete", `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"/>`
	default:
		return "unknown", `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"/>`
	}
}
