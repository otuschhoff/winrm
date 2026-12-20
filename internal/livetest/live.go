// Package livetest provides opt-in live Windows WinRM integration test helpers.
package livetest

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/internal/cliauth"
)

const (
	defaultLiveHTTPPort  = 5985
	defaultLiveHTTPSPort = 5986
	defaultLiveTimeout   = 30 * time.Second
	maxNetworkPort       = 65535
)

// LiveTarget holds connection details resolved from environment variables for
// opt-in live Windows WinRM integration tests (WINRM_LIVE_INTEGRATION=1).
type LiveTarget struct {
	Host      string
	ShortName string
	Client    *winrm.Client
}

// RequireLiveClient skips t unless WINRM_LIVE_INTEGRATION=1 is set, then builds
// an authenticated *winrm.Client from WINRM_HOST, WINRM_USER, and credentials
// (WINRM_PASSWORD_FILE, WINRM_PASSWORD, WINRM_KRB_CCACHE, or WINRM_KRB_KEYTAB).
func RequireLiveClient(t *testing.T) *LiveTarget {
	t.Helper()
	if os.Getenv("WINRM_LIVE_INTEGRATION") != "1" {
		t.Skip("set WINRM_LIVE_INTEGRATION=1 and supply WINRM_HOST, WINRM_USER, and credentials to run live integration tests")
	}

	target, err := newLiveTargetFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := target.Client.Close(); closeErr != nil {
			t.Errorf("close live WinRM client: %v", closeErr)
		}
	})
	return target
}

func newLiveTargetFromEnv() (*LiveTarget, error) {
	host := strings.TrimSpace(os.Getenv("WINRM_HOST"))
	user := strings.TrimSpace(os.Getenv("WINRM_USER"))
	if host == "" || user == "" {
		return nil, errors.New("WINRM_HOST and WINRM_USER are required when WINRM_LIVE_INTEGRATION=1")
	}

	https, port, err := parseLivePortAndHTTPS()
	if err != nil {
		return nil, err
	}
	password, err := cliauth.ReadPassword(os.Getenv("WINRM_PASSWORD_FILE"))
	if err != nil {
		return nil, fmt.Errorf("read live test password: %w", err)
	}
	tlsFiles, err := cliauth.LoadTLSFiles(os.Getenv("WINRM_CA_FILE"), os.Getenv("WINRM_CERT_FILE"), os.Getenv("WINRM_KEY_FILE"))
	if err != nil {
		return nil, fmt.Errorf("load live test TLS files: %w", err)
	}

	ep := winrm.NewEndpoint(host, port, https, false, tlsFiles.CA, tlsFiles.Cert, tlsFiles.Key, defaultLiveTimeout)
	params := *winrm.DefaultParameters
	if dec, decErr := buildLiveTransportDecorator(host, user, password, https); decErr != nil {
		return nil, decErr
	} else if dec != nil {
		params.TransportDecorator = dec
	}

	client, err := winrm.NewClientWithParameters(ep, user, password, &params)
	if err != nil {
		return nil, fmt.Errorf("initialize live WinRM client for %s: %w", host, err)
	}

	shortName, _, _ := strings.Cut(host, ".")
	if expected := strings.TrimSpace(os.Getenv("WINRM_EXPECTED_HOSTNAME")); expected != "" {
		shortName = expected
	}
	return &LiveTarget{Host: host, ShortName: shortName, Client: client}, nil
}

func parseLivePortAndHTTPS() (bool, int, error) {
	https := strings.EqualFold(os.Getenv("WINRM_HTTPS"), "1") || strings.EqualFold(os.Getenv("WINRM_HTTPS"), "true")
	port := defaultLiveHTTPPort
	if https {
		port = defaultLiveHTTPSPort
	}
	portEnv := strings.TrimSpace(os.Getenv("WINRM_PORT"))
	if portEnv == "" {
		return https, port, nil
	}
	parsed, err := strconv.Atoi(portEnv)
	if err != nil || parsed < 1 || parsed > maxNetworkPort {
		return false, 0, fmt.Errorf("invalid WINRM_PORT %q", portEnv)
	}
	return https, parsed, nil
}

func buildLiveTransportDecorator(host, user, password string, https bool) (func() winrm.Transporter, error) {
	authMode := strings.ToLower(strings.TrimSpace(os.Getenv("WINRM_AUTH")))
	switch authMode {
	case "", "kerberos":
		krbConfig := strings.TrimSpace(os.Getenv("WINRM_KRB_CONFIG"))
		if krbConfig == "" {
			krbConfig = "/etc/krb5.conf"
		}
		dec, err := cliauth.BuildKerberosDecorator(cliauth.KerberosOptions{
			User:      user,
			Password:  password,
			Realm:     strings.TrimSpace(os.Getenv("WINRM_KRB_REALM")),
			KrbConfig: krbConfig,
			CCache:    strings.TrimSpace(os.Getenv("WINRM_KRB_CCACHE")),
			Keytab:    strings.TrimSpace(os.Getenv("WINRM_KRB_KEYTAB")),
			SPNHost:   host,
		})
		if err != nil {
			return nil, fmt.Errorf("build live Kerberos decorator: %w", err)
		}
		return dec, nil
	case "basic":
		if !https {
			return nil, errors.New("WINRM_AUTH=basic requires WINRM_HTTPS=1")
		}
		return nil, nil
	case "cert":
		if !https {
			return nil, errors.New("WINRM_AUTH=cert requires WINRM_HTTPS=1")
		}
		return func() winrm.Transporter { return &winrm.ClientAuthRequest{} }, nil
	default:
		return nil, fmt.Errorf("unsupported WINRM_AUTH %q", authMode)
	}
}

// FormatLatency formats a duration for diagnostic test logs.
func FormatLatency(d time.Duration) string {
	return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
}
