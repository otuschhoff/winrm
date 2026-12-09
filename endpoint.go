package winrm

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Endpoint struct holds configurations
// for the server endpoint
type Endpoint struct {
	// host name or ip address
	Host string
	// port to determine if it's http or https default
	// winrm ports (http:5985, https:5986).Versions
	// of winrm can be customized to listen on other ports
	Port int
	// set the flag true for https connections
	HTTPS bool
	// set the flag true for skipping ssl verifications
	Insecure bool
	// if set, used to verify the hostname on the returned certificate
	TLSServerName string
	// optional URL path on the WinRM endpoint (defaults to "/wsman", e.g. "/PowerShell" for Exchange)
	Path string
	// pointer pem certs, and key
	CACert []byte // cert auth to intdetify the server cert
	Key    []byte // public key for client auth connections
	Cert   []byte // cert for client auth connections
	// duration timeout for the underling tcp conn(http/https base protocol)
	// if the time exceeds the connection is cloded/timeouts
	Timeout time.Duration
}

const (
	schemeHTTP             = "http"
	schemeHTTPS            = "https"
	defaultEndpointPath    = "/wsman"
	defaultEndpointTimeout = 60 * time.Second
)

func (ep *Endpoint) url() string {
	scheme := schemeHTTP
	if ep.HTTPS {
		scheme = schemeHTTPS
	}
	endpointPath := strings.TrimSpace(ep.Path)
	if endpointPath == "" {
		endpointPath = defaultEndpointPath
	} else if !strings.HasPrefix(endpointPath, "/") {
		endpointPath = "/" + endpointPath
	}

	u := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)),
		Path:   endpointPath,
	}

	return u.String()
}

// NewEndpoint returns new pointer to struct Endpoint, with a default 60s response header timeout
func NewEndpoint(host string, port int, https bool, insecure bool, caCert, cert, key []byte, timeout time.Duration) *Endpoint {
	endpoint := &Endpoint{
		Host:     host,
		Port:     port,
		HTTPS:    https,
		Insecure: insecure,
		CACert:   caCert,
		Key:      key,
		Cert:     cert,
	}
	// if the timeout was set
	if timeout != 0 {
		endpoint.Timeout = timeout
	} else {
		// assign default 60sec timeout
		endpoint.Timeout = defaultEndpointTimeout
	}

	return endpoint
}
