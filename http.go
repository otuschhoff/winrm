package winrm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/otuschhoff/winrm/soap"
)

const (
	soapXML              = "application/soap+xml"
	soapXMLContentType   = soapXML + ";charset=UTF-8"
	defaultDialTimeout   = 30 * time.Second
	defaultKeepAlive     = 30 * time.Second
	httpMutualAuthHeader = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"
)

type httpResponseError struct {
	statusCode int
	body       string
}

func (responseError *httpResponseError) Error() string {
	return fmt.Sprintf("HTTP response status %d", responseError.statusCode)
}

// HTTPStatusCode exposes the status without exposing the response body.
func (responseError *httpResponseError) HTTPStatusCode() int {
	return responseError.statusCode
}

type httpContentTypeError struct {
	statusCode  int
	contentType string
}

func (e *httpContentTypeError) Error() string {
	return fmt.Sprintf("HTTP response status %d has invalid SOAP content type %q", e.statusCode, e.contentType)
}

func (e *httpContentTypeError) HTTPStatusCode() int { return e.statusCode }

func readSOAPResponse(response *http.Response, maxBodySize int) (string, error) {
	if response == nil || response.Body == nil {
		return "", errors.New("HTTP response body is missing")
	}
	body, err := readSOAPResponseBody(response, maxBodySize)
	if closeErr := response.Body.Close(); closeErr != nil {
		return body, errors.Join(err, closeErr)
	}
	if err != nil {
		return "", err
	}
	return body, nil
}

func readSOAPResponseBody(response *http.Response, maxBodySize int) (string, error) {
	if maxBodySize <= 0 {
		return "", errors.New("positive envelope size is required")
	}

	contentType := response.Header.Get("Content-Type")
	mediaType, _, mediaTypeErr := mime.ParseMediaType(contentType)
	if mediaTypeErr != nil || !strings.EqualFold(mediaType, soapXML) {
		return "", &httpContentTypeError{statusCode: response.StatusCode, contentType: contentType}
	}

	body, readErr := readBoundedResponseBody(response.Body, maxBodySize)
	debugHTTPResponseBody(body, readErr)
	if readErr != nil {
		return "", fmt.Errorf("read HTTP response body: %w", readErr)
	}
	if response.StatusCode != http.StatusOK {
		return "", &httpResponseError{statusCode: response.StatusCode, body: string(body)}
	}
	return string(body), nil
}

func readBoundedResponseBody(reader io.Reader, limit int) ([]byte, error) {
	if limit < 0 {
		return nil, errors.New("response body limit cannot be negative")
	}
	readLimit := int64(limit)
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	body, err := io.ReadAll(io.LimitReader(reader, readLimit))
	if err != nil {
		return body, fmt.Errorf("read response body: %w", err)
	}
	if len(body) > limit {
		return body, fmt.Errorf("response body exceeds limit %d", limit)
	}
	return body, nil
}

// ClientRequest implements the built-in Basic-auth WinRM HTTP transport.
type ClientRequest struct {
	transport  http.RoundTripper
	httpClient *http.Client
	dial       func(network, addr string) (net.Conn, error)
	proxyfunc  func(req *http.Request) (*url.URL, error)
	timeout    time.Duration
}

func buildHTTPTransport(
	endpoint *Endpoint,
	dial func(network, addr string) (net.Conn, error),
	proxyfunc func(req *http.Request) (*url.URL, error),
	configureTLS func(*tls.Config),
) (*http.Transport, error) {
	dialer := &net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: defaultKeepAlive,
	}

	if proxyfunc == nil {
		proxyfunc = http.ProxyFromEnvironment
	}

	//nolint:gosec // InsecureSkipVerify is explicitly controlled by caller endpoint configuration.
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: endpoint.Insecure,
		ServerName:         endpoint.TLSServerName,
	}
	if configureTLS != nil {
		configureTLS(tlsConfig)
	}
	if len(endpoint.CACert) > 0 {
		certPool, err := readCACerts(endpoint.CACert)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = certPool
	}

	transport := &http.Transport{
		Proxy:                 proxyfunc,
		TLSClientConfig:       tlsConfig,
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: endpoint.Timeout,
	}
	if dial != nil {
		transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			return dial(network, addr)
		}
	}

	return transport, nil
}

func isRequestTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func postSOAPContext(
	ctx context.Context,
	httpClient *http.Client,
	transport http.RoundTripper,
	timeout time.Duration,
	client *Client,
	payload string,
	applyAuth func(*http.Request),
) (string, error) {
	if httpClient == nil {
		httpClient = &http.Client{Transport: transport, Timeout: timeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.url, strings.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("impossible to create http request %w", err)
	}
	req.Header.Set("Content-Type", soapXMLContentType)
	if applyAuth != nil {
		applyAuth(req)
	}

	resp, err := httpClient.Do(req)
	debugHTTPRoundTrip(req, resp, err)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if isRequestTimeout(err) {
			return "", fmt.Errorf("HTTP request timeout: %w", err)
		}
		return "", fmt.Errorf("unknown error %w", err)
	}

	body, err := readSOAPResponse(resp, client.EnvelopeSize)
	if err != nil {
		return "", fmt.Errorf("HTTP response error: %w", err)
	}
	return body, nil
}

func closeIdleTransport(transport http.RoundTripper) {
	if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Transport initializes the underlying HTTP client and transport for endpoint.
func (c *ClientRequest) Transport(endpoint *Endpoint) error {
	transport, err := buildHTTPTransport(endpoint, c.dial, c.proxyfunc, nil)
	if err != nil {
		return err
	}
	c.transport = transport
	c.timeout = endpoint.Timeout
	c.httpClient = &http.Client{Transport: transport, Timeout: endpoint.Timeout}
	return nil
}

// Post sends a SOAP request to the WinRM service using a background context.
func (c ClientRequest) Post(client *Client, request *soap.SoapMessage) (string, error) {
	return c.PostContext(context.Background(), client, request)
}

// PostContext makes a POST request using the caller's cancellation and deadline.
func (c ClientRequest) PostContext(ctx context.Context, client *Client, request *soap.SoapMessage) (string, error) {
	return c.postPayloadContext(ctx, client, request.String())
}

func (c ClientRequest) postPayloadContext(ctx context.Context, client *Client, payload string) (string, error) {
	return postSOAPContext(ctx, c.httpClient, c.transport, c.timeout, client, payload, func(req *http.Request) {
		req.SetBasicAuth(client.username, client.password)
	})
}

// Close releases idle connections owned by the built-in HTTP transport.
func (c *ClientRequest) Close() error {
	closeIdleTransport(c.transport)
	return nil
}

// NewClientWithDial creates a basic-auth HTTP transport using a custom dial function.
func NewClientWithDial(dial func(network, addr string) (net.Conn, error)) *ClientRequest {
	return &ClientRequest{
		dial: dial,
	}
}

// NewClientWithProxyFunc creates a basic-auth HTTP transport using a custom proxy selector.
func NewClientWithProxyFunc(proxyfunc func(req *http.Request) (*url.URL, error)) *ClientRequest {
	return &ClientRequest{
		proxyfunc: proxyfunc,
	}
}

// SetDial sets a custom dial function on the transport before Transport is initialized.
func (c *ClientRequest) SetDial(dial func(network, addr string) (net.Conn, error)) {
	c.dial = dial
}

// SetProxyFunc sets a custom proxy selector on the transport before Transport is initialized.
func (c *ClientRequest) SetProxyFunc(proxyfunc func(req *http.Request) (*url.URL, error)) {
	c.proxyfunc = proxyfunc
}
