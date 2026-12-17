// Package winrm provides a pure-Go Windows Remote Management (WinRM) client.
package winrm

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/otuschhoff/winrm/soap"
)

// ClientAuthRequest implements a TLS client-certificate WinRM HTTP transport.
type ClientAuthRequest struct {
	clientRequest
}

// Transport configures the TLS client-certificate HTTP transport for endpoint.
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
	c.httpClient = &http.Client{Transport: transport, Timeout: endpoint.Timeout}

	return nil
}

// Post sends a certificate-authenticated SOAP request using a background context.
func (c ClientAuthRequest) Post(client *Client, request *soap.SoapMessage) (string, error) {
	return c.PostContext(context.Background(), client, request)
}

// PostContext makes a certificate-authenticated POST request with caller cancellation.
func (c ClientAuthRequest) PostContext(ctx context.Context, client *Client, request *soap.SoapMessage) (string, error) {
	return c.postPayloadContext(ctx, client, request.String())
}

func (c ClientAuthRequest) postPayloadContext(ctx context.Context, client *Client, payload string) (string, error) {
	return postSOAPContext(ctx, c.httpClient, c.transport, c.timeout, client, payload, func(req *http.Request) {
		req.Header.Set("Authorization", httpMutualAuthHeader)
	})
}

// NewClientAuthRequestWithDial creates a certificate-authenticated HTTP transport using a custom dial function.
func NewClientAuthRequestWithDial(dial func(network, addr string) (net.Conn, error)) *ClientAuthRequest {
	return &ClientAuthRequest{
		clientRequest: clientRequest{dial: dial},
	}
}
