// Package winrm provides a pure-Go Windows Remote Management (WinRM) client.
package winrm

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/otuschhoff/winrm/soap"
)

// ClientAuthRequest ClientAuthRequest
type ClientAuthRequest struct {
	transport http.RoundTripper
	dial      func(network, addr string) (net.Conn, error)
	proxyfunc func(req *http.Request) (*url.URL, error)
	timeout   time.Duration
}

// Transport Transport
func (c *ClientAuthRequest) Transport(endpoint *Endpoint) error {
	cert, err := tls.X509KeyPair(endpoint.Cert, endpoint.Key)
	if err != nil {
		return fmt.Errorf("load client key pair: %w", err)
	}

	transport, err := buildHTTPTransport(endpoint, c.dial, c.proxyfunc, func(tlsConfig *tls.Config) {
		tlsConfig.Renegotiation = tls.RenegotiateOnceAsClient
		tlsConfig.Certificates = []tls.Certificate{cert}
	})
	if err != nil {
		return err
	}

	c.transport = transport
	c.timeout = endpoint.Timeout

	return nil
}

// Post Post
func (c ClientAuthRequest) Post(client *Client, request *soap.SoapMessage) (string, error) {
	return c.PostContext(context.Background(), client, request)
}

// PostContext makes a certificate-authenticated POST request with caller cancellation.
func (c ClientAuthRequest) PostContext(ctx context.Context, client *Client, request *soap.SoapMessage) (string, error) {
	return postSOAPContext(ctx, c.transport, c.timeout, client, request, func(req *http.Request) {
		req.Header.Set("Authorization", httpMutualAuthHeader)
	})
}

// Close releases idle connections owned by the certificate transport.
func (c *ClientAuthRequest) Close() error {
	closeIdleTransport(c.transport)
	return nil
}

// NewClientAuthRequestWithDial NewClientAuthRequestWithDial
func NewClientAuthRequestWithDial(dial func(network, addr string) (net.Conn, error)) *ClientAuthRequest {
	return &ClientAuthRequest{
		dial: dial,
	}
}

// SetDial sets a custom dial function on the certificate transport.
func (c *ClientAuthRequest) SetDial(dial func(network, addr string) (net.Conn, error)) {
	c.dial = dial
}

// SetProxyFunc sets a custom proxy selector on the certificate transport.
func (c *ClientAuthRequest) SetProxyFunc(proxyfunc func(req *http.Request) (*url.URL, error)) {
	c.proxyfunc = proxyfunc
}
