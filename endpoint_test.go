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

func TestEndpointCustomPath(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		{name: "default empty", path: "", want: "https://mail.example.com:5986/wsman"},
		{name: "whitespace falls back", path: "   ", want: "https://mail.example.com:5986/wsman"},
		{name: "leading slash", path: "/PowerShell", want: "https://mail.example.com:5986/PowerShell"},
		{name: "missing leading slash", path: "PowerShell", want: "https://mail.example.com:5986/PowerShell"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := &Endpoint{Host: "mail.example.com", Port: 5986, HTTPS: true, Path: tc.path}
			if got := ep.url(); got != tc.want {
				t.Fatalf("url() = %q, want %q", got, tc.want)
			}
		})
	}
}
