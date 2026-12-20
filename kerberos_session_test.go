package winrm

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestValidateKerberosConfiguration(t *testing.T) {
	httpEndpoint := NewEndpoint("host.example.test", 5985, false, false, nil, nil, nil, 0)
	httpsEndpoint := NewEndpoint("host.example.test", 5986, true, false, nil, nil, nil, 0)
	tests := []struct {
		name              string
		owner             ClientKerberos
		endpoint          *Endpoint
		wantSPN           string
		wantEncryption    bool
		wantErrorContains string
	}{
		{name: "HTTP auto", endpoint: httpEndpoint, wantSPN: "HTTP/host.example.test", wantEncryption: true},
		{name: "HTTPS auto", endpoint: httpsEndpoint, wantSPN: "HTTP/host.example.test"},
		{name: "always", owner: ClientKerberos{MessageEncryption: KerberosEncryptionAlways}, endpoint: httpsEndpoint, wantSPN: "HTTP/host.example.test", wantEncryption: true},
		{name: "never", owner: ClientKerberos{MessageEncryption: KerberosEncryptionNever, SPN: "WSMAN/custom"}, endpoint: httpEndpoint, wantSPN: "WSMAN/custom"},
		{name: "host conflict", owner: ClientKerberos{Hostname: "other.example.test"}, endpoint: httpEndpoint, wantErrorContains: "conflicts"},
		{name: "port conflict", owner: ClientKerberos{Port: 5986}, endpoint: httpEndpoint, wantErrorContains: "conflicts"},
		{name: "scheme conflict", owner: ClientKerberos{Proto: "https"}, endpoint: httpEndpoint, wantErrorContains: "conflicts"},
		{name: "invalid mode", owner: ClientKerberos{MessageEncryption: "sometimes"}, endpoint: httpEndpoint, wantErrorContains: "unsupported"},
		{name: "missing endpoint", endpoint: nil, wantErrorContains: "endpoint"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint, spn, encrypted, err := validateKerberosConfiguration(&test.owner, test.endpoint)
			if test.wantErrorContains != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErrorContains) {
					t.Fatalf("error = %v, want containing %q", err, test.wantErrorContains)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if endpoint != test.endpoint.url() || spn != test.wantSPN || encrypted != test.wantEncryption {
				t.Fatalf("configuration = %q, %q, %v", endpoint, spn, encrypted)
			}
		})
	}
}

func TestKerberosCredentialPrecedence(t *testing.T) {
	configPath := t.TempDir() + "/krb5.conf"
	configuration := "[libdefaults]\n default_realm = EXAMPLE.TEST\n[realms]\n EXAMPLE.TEST = {\n  kdc = 127.0.0.1\n }\n"
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := &ClientKerberos{
		Username: "user", Password: "password", Realm: "EXAMPLE.TEST", KrbConf: configPath,
		KrbCCacheData: &credentials.CCache{Credentials: []*credentials.Credential{{Key: types.EncryptionKey{KeyType: 23}}}},
		KrbCCache:     "/missing/ccache", KrbKeytab: "/missing/keytab",
	}
	if _, err := newKerberosCredentialClient(owner); err == nil || !strings.Contains(err.Error(), "in-memory ccache") {
		t.Fatalf("in-memory ccache precedence error = %v", err)
	}
	owner.KrbCCacheData = nil
	if _, err := newKerberosCredentialClient(owner); err == nil || !strings.Contains(err.Error(), "ccache") {
		t.Fatalf("ccache precedence error = %v", err)
	}
	owner.KrbCCache = ""
	if _, err := newKerberosCredentialClient(owner); err == nil || !strings.Contains(err.Error(), "keytab") {
		t.Fatalf("keytab precedence error = %v", err)
	}
	owner.KrbKeytab = ""
	kerberosClient, err := newKerberosCredentialClient(owner)
	if err != nil {
		t.Fatal(err)
	}
	kerberosClient.Destroy()
}

func TestKerberosCredentialSourceErrors(t *testing.T) {
	validConfigPath := t.TempDir() + "/krb5.conf"
	configuration := "[libdefaults]\n default_realm = EXAMPLE.TEST\n[realms]\n EXAMPLE.TEST = {\n  kdc = 127.0.0.1\n }\n"
	if err := os.WriteFile(validConfigPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidCredentialPath := t.TempDir() + "/invalid"
	if err := os.WriteFile(invalidCredentialPath, []byte("not a Kerberos credential"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, configPath, ccachePath, keytabPath, want string
	}{
		{name: "missing config", configPath: t.TempDir() + "/missing", want: "configuration"},
		{name: "malformed ccache", configPath: validConfigPath, ccachePath: invalidCredentialPath, want: "ccache"},
		{name: "malformed keytab", configPath: validConfigPath, keytabPath: invalidCredentialPath, want: "keytab"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := newKerberosCredentialClient(&ClientKerberos{
				Username: "user", Password: "password", Realm: "EXAMPLE.TEST", KrbConf: test.configPath,
				KrbCCache: test.ccachePath, KrbKeytab: test.keytabPath,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("credential error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestKerberosSessionBootstrapAndReuse(t *testing.T) {
	connection := &fixtureConnection{id: "one"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: connection, wwwAuth: completed},
	}}
	factoryCalls := 0
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		factoryCalls++
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})

	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 || transport.calls() != 2 || session.httpSession.Conn() != connection || session.state != kerberosSessionEstablished {
		t.Fatalf("bootstrap state = factory %d, calls %d, connection %v, state %d", factoryCalls, transport.calls(), session.httpSession.Conn(), session.state)
	}
	for index, body := range transport.bodies() {
		if body != "" {
			t.Fatalf("bootstrap request %d body = %q", index, body)
		}
	}
}

func TestKerberosSessionTracksRealHTTPConnection(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			writer.Header().Set(spnego.HTTPHeaderAuthResponse, "Negotiate")
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		writer.Header().Set(spnego.HTTPHeaderAuthResponse, fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep")))
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	session := &kerberosSession{
		state: kerberosSessionCredentialsReady, endpoint: server.URL + "/wsman", spn: "HTTP/host.example.test",
		httpClient: server.Client(),
	}
	setFixtureSessionBootstrap(session, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if session.httpSession.Conn() == nil || requests != 2 {
		t.Fatalf("connection/requests = %v/%d", session.httpSession.Conn(), requests)
	}
}

func TestKerberosSessionRejectsIncompleteAndInvalidAuthentication(t *testing.T) {
	forbiddenConn := &fixtureConnection{id: "forbidden"}
	tests := []struct {
		name      string
		steps     []kerberosHTTPFixture
		context   gssapi.Context
		negotiate error
		want      string
	}{
		{
			name:  "200 without mutual auth",
			steps: []kerberosHTTPFixture{{status: http.StatusOK, connection: &fixtureConnection{id: "no-mutual"}}},
			want:  "mutual authentication",
		},
		{
			name: "invalid AP-REP",
			steps: []kerberosHTTPFixture{
				{status: http.StatusUnauthorized, connection: &fixtureConnection{id: "bad-aprep"}, wwwAuth: "Negotiate"},
			},
			negotiate: errors.New("invalid AP-REP"),
			want:      "invalid AP-REP",
		},
		{
			name: "non-200 completion",
			steps: []kerberosHTTPFixture{
				{status: http.StatusUnauthorized, connection: forbiddenConn, wwwAuth: "Negotiate"},
				{status: http.StatusForbidden, connection: forbiddenConn, wwwAuth: fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))},
			},
			context: fixtureSecurityContext(t),
			want:    "HTTP status 403",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &scriptedKerberosTransport{steps: test.steps}
			session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
				return &fixtureContextMechanism{context: test.context, err: test.negotiate}
			})
			err := session.establishForTest()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
			if session.state != kerberosSessionInvalid || session.protector != nil {
				t.Fatalf("failed bootstrap state = %d, protector = %v", session.state, session.protector)
			}
			var kerberosError *KerberosError
			if !errors.As(err, &kerberosError) || kerberosError.Stage == "" {
				t.Fatalf("structured error = %#v", err)
			}
		})
	}
}

func TestKerberosSessionHonorsCanceledContext(t *testing.T) {
	transport := &cancelableKerberosTransport{started: make(chan struct{})}
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := session.post(ctx, "<soap/>", 1024)
		result <- err
	}()
	<-transport.started
	cancel()
	err := <-result
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error = %v", err)
	}
}

func TestKerberosSessionLimitsBootstrapAndResponseBodies(t *testing.T) {
	connection := &fixtureConnection{id: "limit"}
	challengeToken := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptIncomplete, []byte("challenge"))
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	steps := make([]kerberosHTTPFixture, kerberosMaxBootstrapExchanges)
	for index := range steps {
		wwwAuth := "Negotiate"
		if index > 0 {
			wwwAuth = challengeToken
		}
		steps[index] = kerberosHTTPFixture{status: http.StatusUnauthorized, connection: connection, wwwAuth: wwwAuth}
	}
	transport := &scriptedKerberosTransport{steps: steps}
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{rounds: kerberosMaxBootstrapExchanges + 1, context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err == nil || !strings.Contains(err.Error(), "exceeded 5 exchanges") {
		t.Fatalf("exchange limit error = %v", err)
	}
	if transport.calls() != kerberosMaxBootstrapExchanges {
		t.Fatalf("HTTP exchanges = %d", transport.calls())
	}

	transport = &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: connection, wwwAuth: completed, body: strings.Repeat("x", kerberosMaxBootstrapBody+1)},
	}}
	session = newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("body limit error = %v", err)
	}
}

func TestKerberosSessionUnauthenticated401ConnectionClose(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if requests == 1 {
			if request.Header.Get(spnego.HTTPHeaderAuthRequest) != "" {
				t.Errorf("request 1 unexpectedly carried Authorization header")
			}
			// Microsoft-HTTPAPI/2.0 closes the connection on unauthenticated 401.
			writer.Header().Set("Connection", "close")
			writer.Header().Set(spnego.HTTPHeaderAuthResponse, "Negotiate")
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if request.Header.Get(spnego.HTTPHeaderAuthRequest) == "" {
			t.Errorf("request %d missing Authorization header", requests)
		}
		writer.Header().Set(spnego.HTTPHeaderAuthResponse, fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep")))
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	factoryCalls := 0
	session := &kerberosSession{
		state: kerberosSessionCredentialsReady, endpoint: server.URL + "/wsman", spn: "HTTP/host.example.test",
		httpClient: server.Client(),
	}
	setFixtureSessionBootstrap(session, func() gssapi.ContextMechanism {
		factoryCalls++
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 || requests != 2 || session.httpSession.Conn() == nil {
		t.Fatalf("bootstrap state = factories %d, requests %d, connection %v", factoryCalls, requests, session.httpSession.Conn())
	}
}

func TestKerberosSessionRetriesBootstrapOnConnectionReplacement(t *testing.T) {
	first := &fixtureConnection{id: "first"}
	second := &fixtureConnection{id: "second"}
	incomplete := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptIncomplete, []byte("challenge"))
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: first, wwwAuth: "Negotiate"},
		{status: http.StatusUnauthorized, connection: first, wwwAuth: incomplete},
		{status: http.StatusUnauthorized, connection: second, wwwAuth: "Negotiate"},
		{status: http.StatusUnauthorized, connection: second, wwwAuth: "Negotiate"},
		{status: http.StatusUnauthorized, connection: second, wwwAuth: incomplete},
		{status: http.StatusOK, connection: second, wwwAuth: completed},
	}}
	factoryCalls := 0
	session := newFixtureKerberosSession(transport, nil)
	session.bootstrap = func(ctx context.Context) (*spnego.HTTPSession, *http.Response, error) {
		return spnego.BootstrapHTTPSession(
			ctx,
			session.httpClient,
			session.newBootstrapRequest,
			session.spn,
			func() gssapi.ContextMechanism {
				factoryCalls++
				return &fixtureContextMechanism{rounds: 2, context: fixtureSecurityContext(t)}
			},
			spnego.WithMaxBootstrapExchanges(6),
			spnego.WithMaxBootstrapBodyBytes(kerberosMaxBootstrapBody),
			spnego.WithRequireMutualAuth(true),
		)
	}
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 2 || session.httpSession.Conn() != second {
		t.Fatalf("reconnect result = factories %d, connection %v", factoryCalls, session.httpSession.Conn())
	}
}

func TestKerberosSessionRejectsRedirects(t *testing.T) {
	connection := &fixtureConnection{id: "redirect"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusFound, connection: connection, wwwAuth: completed, location: "http://other.example.test/wsman"},
	}}
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err == nil || !strings.Contains(err.Error(), "HTTP status 302") {
		t.Fatalf("redirect error = %v", err)
	}
}

func TestKerberosSessionPostModesAndConnectionLoss(t *testing.T) {
	connection := &fixtureConnection{id: "bound"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	initiator, acceptor := newTestSecurityContextPair(t, 18, []byte("0123456789abcdef0123456789abcdef"), true)
	encryptedTransport := &encryptedKerberosTransport{
		connection: connection, serverContext: acceptor, response: "<encrypted-response/>", completeHeader: completed,
	}
	session := newFixtureKerberosSession(encryptedTransport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: initiator}
	})
	session.requireEncryption = true
	result, err := session.post(context.Background(), "<encrypted-soap/>", 1024)
	if err != nil || result != "<encrypted-response/>" {
		t.Fatalf("protected post = %q, %v", result, err)
	}
	if encryptedTransport.request != "<encrypted-soap/>" || encryptedTransport.calls != 3 {
		t.Fatalf("protected request/calls = %q/%d", encryptedTransport.request, encryptedTransport.calls)
	}

	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: connection, wwwAuth: completed},
		{status: http.StatusOK, connection: connection, contentType: soapXML, body: "<response/>"},
	}}
	session = newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	result, err = session.post(context.Background(), "<soap/>", 1024)
	if err != nil || result != "<response/>" {
		t.Fatalf("plaintext post = %q, %v", result, err)
	}
	if bodies := transport.bodies(); len(bodies) != 3 || bodies[0] != "" || bodies[1] != "" || bodies[2] != "<soap/>" {
		t.Fatalf("plaintext request bodies = %q", bodies)
	}
	transport.steps = append(transport.steps, kerberosHTTPFixture{
		status: http.StatusOK, connection: connection, contentType: soapXML, body: "<second/>",
	})
	result, err = session.post(context.Background(), "<soap-two/>", 1024)
	if err != nil || result != "<second/>" || transport.calls() != 4 {
		t.Fatalf("reused plaintext post = %q, %v, calls %d", result, err, transport.calls())
	}

	replacement := &fixtureConnection{id: "replacement"}
	transport = &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: connection, wwwAuth: completed},
		{status: http.StatusOK, connection: replacement, contentType: soapXML, body: "<response/>"},
	}}
	session = newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if _, err := session.post(context.Background(), "<soap/>", 1024); !errors.Is(err, spnego.ErrConnectionChanged) {
		t.Fatalf("connection replacement error = %v, want spnego.ErrConnectionChanged", err)
	}
	if transport.calls() != 3 || session.state != kerberosSessionInvalid {
		t.Fatalf("replacement calls/state = %d/%d", transport.calls(), session.state)
	}
	transport.steps = append(transport.steps,
		kerberosHTTPFixture{status: http.StatusUnauthorized, connection: replacement, wwwAuth: "Negotiate"},
		kerberosHTTPFixture{status: http.StatusOK, connection: replacement, wwwAuth: completed},
		kerberosHTTPFixture{status: http.StatusOK, connection: replacement, contentType: soapXML, body: "<fresh/>"})
	result, err = session.post(context.Background(), "<fresh-soap/>", 1024)
	if err != nil || result != "<fresh/>" || transport.calls() != 6 {
		t.Fatalf("fresh post after replacement = %q, %v, calls %d", result, err, transport.calls())
	}
	if bodies := transport.bodies(); bodies[3] != "" || bodies[4] != "" || bodies[5] != "<fresh-soap/>" {
		t.Fatalf("post-replacement request bodies = %q", bodies)
	}
}

func TestKerberosPlaintextResponseRejectsDisguisedContentType(t *testing.T) {
	connection := &fixtureConnection{id: "content-type"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: connection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: connection, wwwAuth: completed},
		{status: http.StatusOK, connection: connection, contentType: `text/plain;note="application/soap+xml"`, body: "<response/>"},
	}}
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})

	_, err := session.post(context.Background(), "<soap/>", 1024)
	var kerberosError *KerberosError
	if !errors.As(err, &kerberosError) || kerberosError.Stage != "soap" {
		t.Fatalf("content-type error = %#v, want SOAP-stage Kerberos error", err)
	}
	if session.state != kerberosSessionInvalid {
		t.Fatalf("session state = %d, want invalid", session.state)
	}
}

func TestKerberosSessionEncryptedResponseHandling(t *testing.T) {
	t.Run("authenticated SOAP fault", func(t *testing.T) {
		session, transport := newEncryptedFixtureSession(t, executeCommandResponseWithError)
		transport.responseStatus = http.StatusInternalServerError
		_, err := session.post(context.Background(), "<soap/>", 4096)
		var kerberosError *KerberosError
		var fault *SOAPFaultError
		if !errors.As(err, &kerberosError) || kerberosError.Stage != "soap" ||
			!errors.As(err, &fault) || fault.WSManCode != "2147942606" {
			t.Fatalf("SOAP fault = %#v", err)
		}
		if session.state != kerberosSessionEstablished || transport.calls != 3 {
			t.Fatalf("fault state/calls = %d/%d", session.state, transport.calls)
		}
	})

	tests := []struct {
		name      string
		configure func(*encryptedKerberosTransport)
		wantStage string
	}{
		{name: "plaintext fallback", configure: func(transport *encryptedKerberosTransport) { transport.plaintext = true }, wantStage: "unwrap"},
		{name: "tampered ciphertext", configure: func(transport *encryptedKerberosTransport) { transport.tamper = true }, wantStage: "unwrap"},
		{name: "oversized response", configure: func(transport *encryptedKerberosTransport) { transport.oversized = true }, wantStage: "http"},
		{name: "replacement connection", configure: func(transport *encryptedKerberosTransport) {
			transport.responseConnection = &fixtureConnection{id: "replacement"}
		}, wantStage: "http"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session, transport := newEncryptedFixtureSession(t, "<response/>")
			test.configure(transport)
			_, err := session.post(context.Background(), "<soap/>", 1024)
			var kerberosError *KerberosError
			if !errors.As(err, &kerberosError) || kerberosError.Stage != test.wantStage {
				t.Fatalf("error = %#v, want stage %q", err, test.wantStage)
			}
			if session.state != kerberosSessionInvalid || transport.calls != 3 {
				t.Fatalf("failure state/calls = %d/%d", session.state, transport.calls)
			}
		})
	}
}

func TestKerberosEncryptedOperationTimeoutsRetryUntilCompletion(t *testing.T) {
	session, transport := newEncryptedFixtureSession(t, "")
	transport.responses = []string{
		executeCommandResponse,
		operationTimeoutResponse,
		operationTimeoutResponse,
		operationTimeoutResponse,
		doneCommandResponse,
	}
	client := &Client{
		Parameters: *DefaultParameters,
		url:        "http://host.example.test/wsman",
		http:       &ClientKerberos{session: session},
	}
	command, err := client.NewShell("SHELLID").Execute("hostname")
	if err != nil {
		t.Fatal(err)
	}
	command.Wait()
	if err := command.Error(); err != nil {
		t.Fatal(err)
	}
	if command.ExitCode() != 123 {
		t.Fatalf("exit code = %d, want 123", command.ExitCode())
	}
	if transport.calls != 7 {
		t.Fatalf("encrypted HTTP calls = %d, want 7", transport.calls)
	}
}

func TestKerberosPlaintextResponseReadHonorsDeadline(t *testing.T) {
	connection := &fixtureConnection{id: "deadline"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	body := &contextResponseBody{}
	requests := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{Conn: connection, Reused: requests > 1})
		}
		if requests == 1 {
			header := make(http.Header)
			header.Set(spnego.HTTPHeaderAuthResponse, "Negotiate")
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     header,
				Body:       http.NoBody,
				Request:    request,
			}, nil
		}
		if requests == 2 {
			header := make(http.Header)
			header.Set(spnego.HTTPHeaderAuthResponse, completed)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     header,
				Body:       http.NoBody,
				Request:    request,
			}, nil
		}
		body.context = request.Context()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{soapXML}},
			Body:       body,
			Request:    request,
		}, nil
	})
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: fixtureSecurityContext(t)}
	})
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	_, err := session.post(ctx, "<soap/>", 1024)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("response read error = %v, want deadline exceeded", err)
	}
	if session.state != kerberosSessionInvalid || !body.closed {
		t.Fatalf("response failure state/closed = %d/%t, want invalid/true", session.state, body.closed)
	}
}

type expiredKerberosContext struct {
	*gssapi.SecurityContext
}

func (expiredKerberosContext) WrapSplit([]byte, bool) ([]byte, []byte, error) {
	return nil, nil, errors.New("Kerberos security context expired")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type contextResponseBody struct {
	context context.Context
	closed  bool
}

func (body *contextResponseBody) Read([]byte) (int, error) {
	<-body.context.Done()
	return 0, body.context.Err()
}

func (body *contextResponseBody) Close() error {
	body.closed = true
	return nil
}

func TestKerberosSessionExpiredContextReauthenticatesWithoutReplay(t *testing.T) {
	firstConnection := &fixtureConnection{id: "expired"}
	secondConnection := &fixtureConnection{id: "renewed"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	transport := &scriptedKerberosTransport{steps: []kerberosHTTPFixture{
		{status: http.StatusUnauthorized, connection: firstConnection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: firstConnection, wwwAuth: completed},
		{status: http.StatusUnauthorized, connection: secondConnection, wwwAuth: "Negotiate"},
		{status: http.StatusOK, connection: secondConnection, wwwAuth: completed},
	}}
	factoryCalls := 0
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		factoryCalls++
		securityContext := fixtureSecurityContext(t)
		if factoryCalls == 1 {
			return &fixtureContextMechanism{context: expiredKerberosContext{SecurityContext: securityContext}}
		}
		return &fixtureContextMechanism{context: securityContext}
	})
	session.requireEncryption = true

	if _, err := session.post(context.Background(), "<must-not-replay/>", 1024); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired context error = %v", err)
	}
	if session.state != kerberosSessionInvalid || transport.calls() != 2 {
		t.Fatalf("expired state/calls = %d/%d, want invalid/2", session.state, transport.calls())
	}
	if err := session.establishForTest(); err != nil {
		t.Fatal(err)
	}
	if session.state != kerberosSessionEstablished || session.httpSession.Conn() != secondConnection || factoryCalls != 2 || transport.calls() != 4 {
		t.Fatalf("renewed state/connection/factory/calls = %d/%v/%d/%d", session.state, session.httpSession.Conn(), factoryCalls, transport.calls())
	}
	for index, body := range transport.bodies() {
		if body != "" {
			t.Fatalf("bootstrap request %d replayed SOAP body %q", index, body)
		}
	}
}

func newEncryptedFixtureSession(t *testing.T, response string) (*kerberosSession, *encryptedKerberosTransport) {
	t.Helper()
	connection := &fixtureConnection{id: "encrypted"}
	completed := fixtureSPNEGOResponseHeader(t, spnego.NegStateAcceptCompleted, []byte("ap-rep"))
	initiator, acceptor := newTestSecurityContextPair(t, 18, []byte("0123456789abcdef0123456789abcdef"), true)
	transport := &encryptedKerberosTransport{connection: connection, serverContext: acceptor, response: response, completeHeader: completed}
	session := newFixtureKerberosSession(transport, func() gssapi.ContextMechanism {
		return &fixtureContextMechanism{context: initiator}
	})
	session.requireEncryption = true
	return session, transport
}

func TestKerberosSessionCloseIsIdempotent(t *testing.T) {
	transport := &scriptedKerberosTransport{}
	session := newFixtureKerberosSession(transport, nil)
	if err := session.close(); err != nil {
		t.Fatal(err)
	}
	if err := session.close(); err != nil {
		t.Fatal(err)
	}
	if session.state != kerberosSessionClosed || transport.closeCalls != 1 {
		t.Fatalf("close state/calls = %d/%d", session.state, transport.closeCalls)
	}
	if _, err := session.post(context.Background(), "<soap/>", 1024); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("post after close error = %v", err)
	}
}

func TestKerberosSessionCanceledWaiterDoesNotBlock(t *testing.T) {
	session := &kerberosSession{}
	if err := session.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer session.release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()

	_, err := session.post(ctx, "<soap/>", 1024)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("queued post error = %v, want context canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("canceled queued post returned after %s", elapsed)
	}
}

func TestKerberosSessionCloseHonorsContextWhileBusy(t *testing.T) {
	session := &kerberosSession{}
	if err := session.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer session.release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err := session.closeWithContext(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close error = %v, want deadline exceeded", err)
	}
}

func (session *kerberosSession) establishForTest() error {
	if err := session.acquire(context.Background()); err != nil {
		return err
	}
	defer session.release()
	return session.establishLocked(context.Background())
}

func setFixtureSessionBootstrap(session *kerberosSession, factory spnego.ContextMechanismFactory) {
	session.bootstrap = func(ctx context.Context) (*spnego.HTTPSession, *http.Response, error) {
		return spnego.BootstrapHTTPSession(
			ctx,
			session.httpClient,
			session.newBootstrapRequest,
			session.spn,
			factory,
			spnego.WithMaxBootstrapExchanges(kerberosMaxBootstrapExchanges),
			spnego.WithMaxBootstrapBodyBytes(kerberosMaxBootstrapBody),
			spnego.WithRequireMutualAuth(true),
		)
	}
}

func newFixtureKerberosSession(transport http.RoundTripper, factory spnego.ContextMechanismFactory) *kerberosSession {
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not permitted during Kerberos authentication")
	}}
	session := &kerberosSession{
		state: kerberosSessionCredentialsReady, endpoint: "http://host.example.test:5985/wsman", spn: "HTTP/host.example.test",
		httpClient: httpClient,
	}
	if factory != nil {
		setFixtureSessionBootstrap(session, factory)
	}
	return session
}

func newTestSecurityContextPair(t testing.TB, keyType int32, key []byte, acceptorSubkey bool) (*gssapi.SecurityContext, *gssapi.SecurityContext) {
	t.Helper()
	encryptionKey := types.EncryptionKey{KeyType: keyType, KeyValue: key}
	initiator, err := gssapi.NewSecurityContext(encryptionKey, true, 0, 0, acceptorSubkey)
	if err != nil {
		t.Fatal(err)
	}
	acceptor, err := gssapi.NewSecurityContext(encryptionKey, false, 0, 0, acceptorSubkey)
	if err != nil {
		t.Fatal(err)
	}
	return initiator, acceptor
}

func fixtureSecurityContext(t *testing.T) *gssapi.SecurityContext {
	t.Helper()
	ctx, err := gssapi.NewSecurityContext(types.EncryptionKey{
		KeyType: 18, KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}, true, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func fixtureSPNEGOResponseHeader(t testing.TB, state spnego.NegState, token []byte) string {
	t.Helper()
	resp := spnego.SPNEGOToken{
		Resp: true,
		NegTokenResp: spnego.NegTokenResp{
			NegState:      asn1.Enumerated(state),
			SupportedMech: gssapi.OIDKRB5.OID(),
			ResponseToken: token,
		},
	}
	raw, err := resp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return "Negotiate " + base64.StdEncoding.EncodeToString(raw)
}

type fixtureContextMechanism struct {
	context gssapi.Context
	err     error
	rounds  int
	calls   int
}

func (*fixtureContextMechanism) OID() asn1.ObjectIdentifier {
	return gssapi.OIDKRB5.OID()
}

func (m *fixtureContextMechanism) InitSecContext(_ string, input []byte, _ ...gssapi.MechanismOption) ([]byte, gssapi.Context, bool, error) {
	if m.err != nil {
		return nil, nil, false, m.err
	}
	m.calls++
	if len(input) == 0 {
		return []byte("client-init"), nil, false, nil
	}
	if m.calls <= m.rounds {
		return []byte("round-token"), nil, false, nil
	}
	return nil, m.context, m.context != nil, nil
}

func (*fixtureContextMechanism) AcceptSecContext([]byte, ...gssapi.MechanismOption) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, errors.New("not implemented")
}

type kerberosHTTPFixture struct {
	status      int
	connection  net.Conn
	body        string
	contentType string
	location    string
	wwwAuth     string
}

type scriptedKerberosTransport struct {
	mu         sync.Mutex
	steps      []kerberosHTTPFixture
	requests   []string
	closeCalls int
}

type cancelableKerberosTransport struct {
	started chan struct{}
	once    sync.Once
}

type encryptedKerberosTransport struct {
	connection         net.Conn
	responseConnection net.Conn
	serverContext      *gssapi.SecurityContext
	completeHeader     string
	response           string
	responses          []string
	responseStatus     int
	request            string
	calls              int
	plaintext          bool
	tamper             bool
	oversized          bool
}

func (transport *encryptedKerberosTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.calls++
	connection := transport.connection
	if transport.calls > 2 && transport.responseConnection != nil {
		connection = transport.responseConnection
	}
	if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: connection, Reused: transport.calls > 1})
	}
	if transport.calls == 1 {
		header := make(http.Header)
		header.Set(spnego.HTTPHeaderAuthResponse, "Negotiate")
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     header,
			Body:       http.NoBody,
			Request:    request,
		}, nil
	}
	if transport.calls == 2 {
		header := make(http.Header)
		if transport.completeHeader != "" {
			header.Set(spnego.HTTPHeaderAuthResponse, transport.completeHeader)
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: header, Body: http.NoBody, Request: request,
		}, nil
	}
	requestBody, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	framer, err := spnego.NewSessionMessageFramer(transport.serverContext, soapXMLContentType, 4096)
	if err != nil {
		return nil, err
	}
	plaintext, err := framer.Open(request.Header.Get("Content-Type"), requestBody)
	if err != nil {
		return nil, err
	}
	transport.request = string(plaintext)
	status := transport.responseStatus
	if status == 0 {
		status = http.StatusOK
	}
	responseBody := transport.response
	if len(transport.responses) > 0 {
		responseIndex := transport.calls - 3
		if responseIndex >= len(transport.responses) {
			return nil, errors.New("unexpected encrypted Kerberos request")
		}
		responseBody = transport.responses[responseIndex]
	}
	if transport.plaintext {
		header := make(http.Header)
		header.Set("Content-Type", soapXML)
		return &http.Response{
			StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(responseBody)), Request: request,
		}, nil
	}
	if transport.oversized {
		return &http.Response{
			StatusCode: status, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 1024+transport.serverContext.WrapOverhead()+kerberosMaxMetadataSize+1))), Request: request,
		}, nil
	}
	contentType, sealedResponse, err := framer.Seal([]byte(responseBody))
	if err != nil {
		return nil, err
	}
	header := make(http.Header)
	header.Set("Content-Type", contentType)
	if transport.tamper {
		terminalLength := len("--" + debugEncryptedBoundary + "--\r\n")
		sealedResponse[len(sealedResponse)-terminalLength-1] ^= 0xff
	}
	return &http.Response{
		StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(sealedResponse))), Request: request,
	}, nil
}

func (transport *cancelableKerberosTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.once.Do(func() { close(transport.started) })
	<-request.Context().Done()
	return nil, request.Context().Err()
}

func (transport *scriptedKerberosTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.requests) >= len(transport.steps) {
		return nil, errors.New("unexpected HTTP request")
	}
	step := transport.steps[len(transport.requests)]
	var body []byte
	if request.Body != nil {
		var err error
		body, err = io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
	}
	transport.requests = append(transport.requests, string(body))
	if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: step.connection, Reused: len(transport.requests) > 1})
	}
	header := make(http.Header)
	if step.contentType != "" {
		header.Set("Content-Type", step.contentType)
	}
	if step.location != "" {
		header.Set("Location", step.location)
	}
	if step.wwwAuth != "" {
		header.Set(spnego.HTTPHeaderAuthResponse, step.wwwAuth)
	}
	return &http.Response{
		StatusCode: step.status, Status: http.StatusText(step.status), Header: header,
		Body: io.NopCloser(strings.NewReader(step.body)), Request: request,
	}, nil
}

func (transport *scriptedKerberosTransport) CloseIdleConnections() {
	transport.mu.Lock()
	transport.closeCalls++
	transport.mu.Unlock()
}

func (transport *scriptedKerberosTransport) calls() int {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return len(transport.requests)
}

func (transport *scriptedKerberosTransport) bodies() []string {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]string(nil), transport.requests...)
}

type fixtureConnection struct{ id string }

func (*fixtureConnection) Read([]byte) (int, error)         { return 0, io.EOF }
func (*fixtureConnection) Write(buffer []byte) (int, error) { return len(buffer), nil }
func (*fixtureConnection) Close() error                     { return nil }
func (connection *fixtureConnection) LocalAddr() net.Addr {
	return fixtureAddress(connection.id + "-local")
}

func (connection *fixtureConnection) RemoteAddr() net.Addr {
	return fixtureAddress(connection.id + "-remote")
}
func (*fixtureConnection) SetDeadline(time.Time) error      { return nil }
func (*fixtureConnection) SetReadDeadline(time.Time) error  { return nil }
func (*fixtureConnection) SetWriteDeadline(time.Time) error { return nil }

type fixtureAddress string

func (fixtureAddress) Network() string        { return "fixture" }
func (address fixtureAddress) String() string { return string(address) }
