package winrm

import (
	"bytes"
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/gssapi/sspi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const (
	kerberosMaxBootstrapExchanges = 5
	kerberosMaxBootstrapBody      = 4096
	kerberosMaxMetadataSize       = 4096
	kerberosMaxPort               = 65535
)

type kerberosSessionState uint8

const (
	kerberosSessionCredentialsReady kerberosSessionState = iota
	kerberosSessionNegotiating
	kerberosSessionEstablished
	kerberosSessionInvalid
	kerberosSessionClosed
)

type kerberosSession struct {
	gate              chan struct{}
	gateOnce          sync.Once
	state             kerberosSessionState
	endpoint          string
	spn               string
	requireEncryption bool
	kerberosClient    *client.Client
	httpClient        *http.Client
	bootstrap         func(context.Context) (*spnego.HTTPSession, *http.Response, error)
	httpSession       *spnego.HTTPSession
	protector         gssapi.SplitMessageProtector
	framer            *spnego.SessionMessageFramer
	framerMaxSize     int
}

type failingContextMechanism struct {
	err error
}

func (*failingContextMechanism) OID() asn1.ObjectIdentifier {
	return gssapi.OIDKRB5.OID()
}

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *failingContextMechanism) InitSecContext(string, []byte, ...gssapi.MechanismOption) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, m.err
}

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *failingContextMechanism) AcceptSecContext([]byte, ...gssapi.MechanismOption) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, m.err
}

func newKerberosSession(owner *ClientKerberos, endpoint *Endpoint) (*kerberosSession, error) {
	endpointURL, spn, requireEncryption, err := validateKerberosConfiguration(owner, endpoint)
	if err != nil {
		return nil, &KerberosError{Stage: kerberosStageConfig, Err: err}
	}
	var kerberosClient *client.Client
	if owner.UseSSPI {
		probe, sspiErr := sspi.NewKerberosMechanism()
		if sspiErr != nil {
			return nil, &KerberosError{Stage: kerberosStageCredentials, Err: sspiErr}
		}
		_ = probe.Close()
	} else {
		kerberosClient, err = newKerberosCredentialClient(owner)
		if err != nil {
			return nil, &KerberosError{Stage: kerberosStageCredentials, Err: err}
		}
	}
	if transport, ok := owner.transport.(*http.Transport); ok {
		transport.MaxConnsPerHost = 1
		transport.MaxIdleConnsPerHost = 1
	}
	httpClient := &http.Client{
		Transport: owner.transport,
		Timeout:   endpoint.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not permitted during Kerberos authentication")
		},
	}
	session := &kerberosSession{
		state:             kerberosSessionCredentialsReady,
		endpoint:          endpointURL,
		spn:               spn,
		requireEncryption: requireEncryption,
		kerberosClient:    kerberosClient,
		httpClient:        httpClient,
	}
	baseBootstrapOpts := []spnego.HTTPSessionOption{
		spnego.WithMaxBootstrapExchanges(kerberosMaxBootstrapExchanges),
		spnego.WithMaxBootstrapBodyBytes(kerberosMaxBootstrapBody),
		spnego.WithRequireMutualAuth(true),
	}
	if owner.UseSSPI {
		session.bootstrap = func(ctx context.Context) (*spnego.HTTPSession, *http.Response, error) {
			return spnego.BootstrapHTTPSession(
				ctx,
				session.httpClient,
				session.newBootstrapRequest,
				session.spn,
				func() gssapi.ContextMechanism {
					mech, mechErr := sspi.NewKerberosMechanism()
					if mechErr != nil {
						return &failingContextMechanism{err: mechErr}
					}
					return mech
				},
				baseBootstrapOpts...,
			)
		}
	} else {
		krbBootstrapOpts := append(append([]spnego.HTTPSessionOption(nil), baseBootstrapOpts...),
			spnego.WithKerberosOptions(spnego.KRB5TokenAPREQOptions{
				GSSAPIFlags: []int{
					gssapi.ContextFlagMutual,
					gssapi.ContextFlagSequence,
					gssapi.ContextFlagInteg,
					gssapi.ContextFlagConf,
				},
			}),
		)
		session.bootstrap = func(ctx context.Context) (*spnego.HTTPSession, *http.Response, error) {
			return spnego.BootstrapKerberosHTTPSession(
				ctx,
				session.httpClient,
				session.newBootstrapRequest,
				session.kerberosClient,
				session.spn,
				krbBootstrapOpts...,
			)
		}
	}
	return session, nil
}

func validateKerberosConfiguration(owner *ClientKerberos, endpoint *Endpoint) (string, string, bool, error) {
	if endpoint == nil || strings.TrimSpace(endpoint.Host) == "" || endpoint.Port < 1 || endpoint.Port > kerberosMaxPort {
		return "", "", false, errors.New("valid WinRM endpoint is required")
	}
	scheme := schemeHTTP
	if endpoint.HTTPS {
		scheme = schemeHTTPS
	}
	if owner.Hostname != "" && !strings.EqualFold(owner.Hostname, endpoint.Host) {
		return "", "", false, fmt.Errorf("kerberos hostname %q conflicts with endpoint host %q", owner.Hostname, endpoint.Host)
	}
	if owner.Port != 0 && owner.Port != endpoint.Port {
		return "", "", false, fmt.Errorf("kerberos port %d conflicts with endpoint port %d", owner.Port, endpoint.Port)
	}
	if owner.Proto != "" && !strings.EqualFold(owner.Proto, scheme) {
		return "", "", false, fmt.Errorf("kerberos protocol %q conflicts with endpoint scheme %q", owner.Proto, scheme)
	}
	mode := strings.ToLower(strings.TrimSpace(owner.MessageEncryption))
	if mode == "" {
		mode = KerberosEncryptionAuto
	}
	if mode != KerberosEncryptionAuto && mode != KerberosEncryptionAlways && mode != KerberosEncryptionNever {
		return "", "", false, fmt.Errorf("unsupported Kerberos message encryption mode %q", owner.MessageEncryption)
	}
	spn := owner.SPN
	if spn == "" {
		spn = "HTTP/" + endpoint.Host
	}
	requireEncryption := mode == KerberosEncryptionAlways || mode == KerberosEncryptionAuto && !endpoint.HTTPS
	return endpoint.url(), spn, requireEncryption, nil
}

func newKerberosCredentialClient(owner *ClientKerberos) (*client.Client, error) {
	cfg, err := config.LoadWithOptions(owner.KrbConf, config.WithAESOnly())
	if err != nil {
		return nil, fmt.Errorf("load Kerberos configuration: %w", err)
	}
	ccacheOpts := []client.Option{
		client.DisablePAReqEncPARep(true),
		client.RequireAESOnly(true),
	}
	authOpts := append(append([]client.Option(nil), ccacheOpts...), client.AssumePreAuthentication(true))
	if owner.KrbCCacheData != nil {
		krbClient, ccacheErr := client.NewFromCCache(owner.KrbCCacheData, cfg, ccacheOpts...)
		if ccacheErr != nil {
			return nil, fmt.Errorf("create Kerberos client from in-memory ccache: %w", ccacheErr)
		}
		return krbClient, nil
	}
	if owner.KrbCCache != "" {
		cache, loadErr := credentials.LoadCCache(owner.KrbCCache)
		if loadErr != nil {
			return nil, fmt.Errorf("load ccache file %q: %w", owner.KrbCCache, loadErr)
		}
		krbClient, ccacheErr := client.NewFromCCache(cache, cfg, ccacheOpts...)
		if ccacheErr != nil {
			return nil, fmt.Errorf("create Kerberos client from ccache file %q: %w", owner.KrbCCache, ccacheErr)
		}
		return krbClient, nil
	}
	if owner.KrbKeytab != "" {
		kt, ktErr := keytab.Load(owner.KrbKeytab)
		if ktErr != nil {
			return nil, fmt.Errorf("read keytab file %q: %w", owner.KrbKeytab, ktErr)
		}
		krbClient, clientErr := client.NewWithKeytab(owner.Username, owner.Realm, kt, cfg, authOpts...)
		if clientErr != nil {
			return nil, fmt.Errorf("create Kerberos client from keytab: %w", clientErr)
		}
		return krbClient, nil
	}
	pw := []byte(owner.Password)
	defer clear(pw)
	krbClient, err := client.NewWithPassword(owner.Username, owner.Realm, pw, cfg, authOpts...)
	if err != nil {
		return nil, fmt.Errorf("create Kerberos client with password: %w", err)
	}
	return krbClient, nil
}

func (session *kerberosSession) post(ctx context.Context, message string, maxPlaintextSize int) (string, error) {
	if err := session.acquire(ctx); err != nil {
		return "", &KerberosError{Stage: kerberosStageQueue, Err: err}
	}
	defer session.release()
	if session.state == kerberosSessionClosed {
		return "", &KerberosError{Stage: kerberosStageConfig, Err: errors.New("kerberos session is closed")}
	}
	if err := session.establishLocked(ctx); err != nil {
		return "", err
	}
	if session.requireEncryption {
		return session.postEncryptedLocked(ctx, message, maxPlaintextSize)
	}
	return session.postPlaintextLocked(ctx, message, maxPlaintextSize)
}

func (session *kerberosSession) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	session.gateOnce.Do(func() {
		session.gate = make(chan struct{}, 1)
		session.gate <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-session.gate:
		if err := ctx.Err(); err != nil {
			session.release()
			return err
		}
		return nil
	}
}

func (session *kerberosSession) release() {
	session.gate <- struct{}{}
}

type kerberosHTTPExchangeResult struct {
	request     *http.Request
	statusCode  int
	contentType string
	headers     http.Header
	body        []byte
}

func (session *kerberosSession) executeKerberosHTTPExchangeLocked(
	ctx context.Context,
	exchangeID uint64,
	phase string,
	contentType string,
	requestBody []byte,
	unencryptedPayload []byte,
	unencryptedContentType string,
	unencryptedHeaders http.Header,
	responseLimit int,
) (*kerberosHTTPExchangeResult, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, session.endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return nil, &KerberosError{Stage: kerberosStageConfig, Err: err}
	}
	request.Header.Set("Content-Type", contentType)
	debugSOAPPayload("request", phase, unencryptedPayload)
	if unencryptedHeaders == nil && phase == "plaintext" {
		unencryptedHeaders = request.Header
	}
	emitWinRMCaptureRecord(exchangeID, "request", phase, "unencrypted_payload", unencryptedPayload, request, 0, unencryptedContentType, unencryptedHeaders)
	emitWinRMCaptureRecord(exchangeID, "request", phase, "final_packet", requestBody, request, 0, contentType, request.Header)

	response, err := session.httpSession.Do(request)
	debugHTTPRoundTrip(request, response, err)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		session.invalidateLocked()
		return nil, &KerberosError{Stage: kerberosStageHTTP, Err: err}
	}

	body, readErr := readBoundedBody(response.Body, responseLimit)
	debugHTTPResponseBody(body, readErr)
	emitWinRMCaptureRecord(exchangeID, "response", phase, "final_packet", body, request, response.StatusCode, response.Header.Get("Content-Type"), response.Header)

	if readErr != nil {
		session.invalidateLocked()
		return nil, &KerberosError{Stage: kerberosStageHTTP, StatusCode: response.StatusCode, Err: readErr}
	}
	return &kerberosHTTPExchangeResult{
		request:     request,
		statusCode:  response.StatusCode,
		contentType: response.Header.Get("Content-Type"),
		headers:     response.Header,
		body:        body,
	}, nil
}

func classifyKerberosSOAPStatus(statusCode int, payload string) error {
	if statusCode == http.StatusOK {
		return nil
	}
	if fault, faultErr := parseSOAPFaultResponse(payload); faultErr == nil {
		return &KerberosError{Stage: kerberosStageSOAP, StatusCode: statusCode, Err: fault}
	}
	return &KerberosError{Stage: kerberosStageHTTP, StatusCode: statusCode, Err: errors.New("WinRM request failed")}
}

func (session *kerberosSession) messageFramerLocked(maxPlaintextSize int) (*spnego.SessionMessageFramer, error) {
	if session.framer != nil && session.framerMaxSize == maxPlaintextSize {
		return session.framer, nil
	}
	framer, err := spnego.NewSessionMessageFramer(session.protector, soapXMLContentType, maxPlaintextSize)
	if err != nil {
		return nil, fmt.Errorf("create SPNEGO session message framer: %w", err)
	}
	session.framer = framer
	session.framerMaxSize = maxPlaintextSize
	return framer, nil
}

func (session *kerberosSession) postEncryptedLocked(ctx context.Context, message string, maxPlaintextSize int) (string, error) {
	exchangeID := nextWinRMCaptureExchangeID()
	framer, err := session.messageFramerLocked(maxPlaintextSize)
	if err != nil {
		return "", &KerberosError{Stage: kerberosStageConfig, Err: err}
	}
	messageBytes := []byte(message)
	contentType, body, err := framer.Seal(messageBytes)
	if err != nil {
		session.invalidateLocked()
		return "", &KerberosError{Stage: kerberosStageWrap, Err: err}
	}
	responseLimit := maxPlaintextSize + session.protector.WrapOverhead() + kerberosMaxMetadataSize
	result, err := session.executeKerberosHTTPExchangeLocked(
		ctx, exchangeID, "encrypted", contentType, body, messageBytes, soapXMLContentType, nil, responseLimit,
	)
	if err != nil {
		return "", err
	}
	plaintext, err := framer.Open(result.contentType, result.body)
	if err != nil {
		session.invalidateLocked()
		return "", &KerberosError{Stage: kerberosStageUnwrap, StatusCode: result.statusCode, Err: err}
	}
	debugSOAPPayload("response", "encrypted", plaintext)
	emitWinRMCaptureRecord(exchangeID, "response", "encrypted", "unencrypted_payload", plaintext, result.request, result.statusCode, soapXMLContentType, result.headers)
	responseText := string(plaintext)
	if statusErr := classifyKerberosSOAPStatus(result.statusCode, responseText); statusErr != nil {
		return "", statusErr
	}
	return responseText, nil
}

func (session *kerberosSession) newBootstrapRequest(ctx context.Context) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, session.endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create Kerberos bootstrap request: %w", err)
	}
	request.Header.Set("Content-Type", soapXMLContentType)
	return request, nil
}

func (session *kerberosSession) establishLocked(ctx context.Context) error {
	if session.state == kerberosSessionEstablished {
		return nil
	}
	if session.state == kerberosSessionInvalid {
		session.state = kerberosSessionCredentialsReady
	}
	session.state = kerberosSessionNegotiating
	if session.bootstrap == nil {
		session.state = kerberosSessionInvalid
		return &KerberosError{Stage: kerberosStageConfig, Err: errors.New("kerberos bootstrap is not configured")}
	}

	exchangeID := nextWinRMCaptureExchangeID()
	httpSession, response, err := session.bootstrap(ctx)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		session.state = kerberosSessionInvalid
		stage := kerberosStageNegotiate
		if errors.Is(err, spnego.ErrBootstrapResponseTooLarge) {
			stage = kerberosStageHTTP
		}
		return &KerberosError{Stage: stage, Err: err}
	}
	protector, validateErr := validateBootstrapResponse(exchangeID, httpSession, response)
	if validateErr != nil {
		if httpSession != nil {
			_ = httpSession.Close()
		}
		session.state = kerberosSessionInvalid
		return validateErr
	}
	session.httpSession = httpSession
	session.protector = protector
	session.state = kerberosSessionEstablished
	return nil
}

//nolint:ireturn // Returns the established gssapi.SplitMessageProtector interface from gokrb5/v9.
func validateBootstrapResponse(exchangeID uint64, httpSession *spnego.HTTPSession, response *http.Response) (gssapi.SplitMessageProtector, error) {
	if response == nil || response.Body == nil {
		return nil, &KerberosError{Stage: kerberosStageHTTP, Err: errors.New("kerberos bootstrap returned nil HTTP response")}
	}
	bootstrapBody, bodyErr := readBoundedBody(response.Body, kerberosMaxBootstrapBody)
	debugHTTPResponseBody(bootstrapBody, bodyErr)
	emitWinRMCaptureRecord(exchangeID, "response", "bootstrap", "final_packet", bootstrapBody, response.Request, response.StatusCode, response.Header.Get("Content-Type"), response.Header)
	emitWinRMCaptureRecord(exchangeID, "response", "bootstrap", "unencrypted_payload", bootstrapBody, response.Request, response.StatusCode, response.Header.Get("Content-Type"), response.Header)
	if bodyErr != nil {
		return nil, &KerberosError{Stage: kerberosStageHTTP, StatusCode: response.StatusCode, Err: bodyErr}
	}
	if response.StatusCode != http.StatusOK {
		return nil, &KerberosError{Stage: kerberosStageHTTP, StatusCode: response.StatusCode, Err: errors.New("kerberos bootstrap did not return HTTP 200")}
	}
	protector, ok := httpSession.Context().(gssapi.SplitMessageProtector)
	if !ok || protector == nil {
		return nil, &KerberosError{Stage: kerberosStageNegotiate, StatusCode: response.StatusCode, Err: errors.New("HTTP 200 response did not establish a split-wrap GSS security context")}
	}
	return protector, nil
}

func (session *kerberosSession) postPlaintextLocked(ctx context.Context, message string, maxBodySize int) (string, error) {
	exchangeID := nextWinRMCaptureExchangeID()
	if maxBodySize <= 0 {
		return "", &KerberosError{Stage: kerberosStageConfig, Err: errors.New("positive envelope size is required")}
	}
	payloadBytes := []byte(message)
	result, err := session.executeKerberosHTTPExchangeLocked(
		ctx, exchangeID, "plaintext", soapXMLContentType, payloadBytes, payloadBytes, soapXMLContentType, nil, maxBodySize,
	)
	if err != nil {
		return "", err
	}
	debugSOAPPayload("response", "plaintext", result.body)
	emitWinRMCaptureRecord(exchangeID, "response", "plaintext", "unencrypted_payload", result.body, result.request, result.statusCode, result.contentType, result.headers)

	if statusErr := classifyKerberosSOAPStatus(result.statusCode, string(result.body)); statusErr != nil {
		return "", statusErr
	}
	mediaType, _, contentTypeErr := mime.ParseMediaType(result.contentType)
	if contentTypeErr != nil || !strings.EqualFold(mediaType, soapXML) {
		session.invalidateLocked()
		return "", &KerberosError{Stage: kerberosStageSOAP, StatusCode: result.statusCode, Err: errors.New("invalid plaintext response content type")}
	}
	return string(result.body), nil
}

func (session *kerberosSession) invalidateLocked() {
	if session.httpSession != nil {
		_ = session.httpSession.Close()
		session.httpSession = nil
	}
	session.protector = nil
	session.framer = nil
	session.framerMaxSize = 0
	session.state = kerberosSessionInvalid
}

func (session *kerberosSession) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), commandCleanupTimeout)
	defer cancel()
	return session.closeWithContext(ctx)
}

func (session *kerberosSession) closeWithContext(ctx context.Context) error {
	if err := session.acquire(ctx); err != nil {
		return &KerberosError{Stage: kerberosStageClose, Err: err}
	}
	defer session.release()
	if session.state == kerberosSessionClosed {
		return nil
	}
	var closeErr error
	if session.httpSession != nil {
		closeErr = session.httpSession.Close()
		session.httpSession = nil
	}
	session.protector = nil
	session.framer = nil
	session.framerMaxSize = 0
	session.state = kerberosSessionClosed
	if session.kerberosClient != nil {
		session.kerberosClient.Destroy()
	}
	if closer, ok := session.httpClient.Transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	return closeErr
}

func readBoundedBody(body io.ReadCloser, limit int) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	result, err := readBoundedResponseBody(body, limit)
	if closeErr := body.Close(); closeErr != nil {
		return result, errors.Join(err, closeErr)
	}
	return result, err
}
