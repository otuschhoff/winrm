package winrm

import (
	"testing"
	"time"
)

func TestEndpointURLHTTP(t *testing.T) {
	endpoint := &Endpoint{Host: "abc", Port: 123}
	if got := endpoint.url(); got != "http://abc:123/wsman" {
		t.Fatalf("url() = %q, want %q", got, "http://abc:123/wsman")
	}
}

func TestEndpointURLHTTPS(t *testing.T) {
	endpoint := &Endpoint{Host: "abc", Port: 123, HTTPS: true}
	if got := endpoint.url(); got != "https://abc:123/wsman" {
		t.Fatalf("url() = %q, want %q", got, "https://abc:123/wsman")
	}
}

func TestEndpointWithDefaultTimeout(t *testing.T) {
	endpoint := NewEndpoint("test", 5585, false, false, nil, nil, nil, 0)
	if endpoint.Timeout != 60*time.Second {
		t.Fatalf("Timeout = %v, want %v", endpoint.Timeout, 60*time.Second)
	}
}

func TestEndpointWithTimeout(t *testing.T) {
	endpoint := NewEndpoint("test", 5585, false, false, nil, nil, nil, 120*time.Second)
	if endpoint.Timeout != 120*time.Second {
		t.Fatalf("Timeout = %v, want %v", endpoint.Timeout, 120*time.Second)
	}
}
