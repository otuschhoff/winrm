package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/config"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/internal/cliauth"
	"github.com/otuschhoff/winrm/wsman"
)

func buildNetworkDialer(o options) func(network, addr string) (net.Conn, error) {
	if o.connectTimeout == defaultCLIConnectTimeout && o.addressFamily == addressFamilyAny && o.bindAddress == "" {
		return nil
	}
	dialer := &net.Dialer{
		Timeout:   o.connectTimeout,
		KeepAlive: defaultCLIConnectTimeout,
	}
	if o.bindAddress != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(o.bindAddress)}
	}
	return func(network, addr string) (net.Conn, error) {
		switch o.addressFamily {
		case addressFamilyInet:
			network = "tcp4"
		case addressFamilyInet6:
			network = "tcp6"
		}
		return dialer.Dial(network, addr)
	}
}

func buildProxyFunc(o options) (func(*http.Request) (*url.URL, error), error) {
	if o.proxyURL == "" {
		return nil, nil
	}
	parsed, err := url.Parse(o.proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL: %w", err)
	}
	return http.ProxyURL(parsed), nil
}

func shellIdleTimeout(o options) string {
	if o.serverAliveInterval <= 0 || o.serverAliveCountMax <= 0 {
		return ""
	}
	total := o.serverAliveInterval * time.Duration(o.serverAliveCountMax)
	secs := max(1, int(total/time.Second))
	return fmt.Sprintf("PT%dS", secs)
}

func newClient(o options, prompt func() (string, error)) (*winrm.Client, error) {
	password, err := resolvePassword(o, prompt)
	if err != nil {
		return nil, err
	}
	tlsFiles, err := cliauth.LoadTLSFiles(o.caFile, o.certFile, o.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS files: %w", err)
	}
	dial := buildNetworkDialer(o)
	proxyFunc, err := buildProxyFunc(o)
	if err != nil {
		return nil, err
	}
	endpoint := winrm.NewEndpoint(o.host, o.port, o.https, false, tlsFiles.CA, tlsFiles.Cert, tlsFiles.Key, o.timeout)
	endpoint.TLSServerName = o.identityHost
	endpoint.Path = o.path
	params := *winrm.DefaultParameters
	// Kerberos serializes requests, so idle Receive calls must yield to stdin.
	params.Timeout = "PT1S"
	params.Dial = dial
	decorator, err := buildTransportDecorator(o, password, dial, proxyFunc)
	if err != nil {
		return nil, err
	}
	params.TransportDecorator = decorator
	client, err := winrm.NewClientWithParameters(endpoint, o.user, password, &params)
	return client, withOperation("initialize WinRM transport", "Could not initialize the WinRM transport. Check the TLS certificates or Kerberos configuration in Details.", err)
}

func buildTransportDecorator(
	o options,
	password string,
	dial func(network, addr string) (net.Conn, error),
	proxyFunc func(*http.Request) (*url.URL, error),
) (func() winrm.Transporter, error) {
	switch o.auth {
	case authKerberos:
		return configureKerberosDecorator(o, password, dial, proxyFunc)
	case authCert:
		return func() winrm.Transporter {
			tr := &winrm.ClientAuthRequest{}
			if dial != nil {
				tr.SetDial(dial)
			}
			if proxyFunc != nil {
				tr.SetProxyFunc(proxyFunc)
			}
			return tr
		}, nil
	default:
		if proxyFunc == nil {
			return nil, nil
		}
		return func() winrm.Transporter {
			tr := winrm.NewClientWithProxyFunc(proxyFunc)
			if dial != nil {
				tr.SetDial(dial)
			}
			return tr
		}, nil
	}
}

func resolveKerberosPrincipalAndRealm(o options) (string, string, error) {
	username, realm, found := strings.Cut(o.user, "@")
	if found {
		if username == "" || realm == "" || strings.Contains(realm, "@") {
			return "", "", withOperation("configure Kerberos", "The Kerberos username is invalid. Use user@REALM with -l, or user@REALM@host as the destination.", errors.New("invalid user@REALM principal"))
		}
		if o.realm != "" && !strings.EqualFold(realm, o.realm) {
			return "", "", withOperation("configure Kerberos", "The username realm and -realm do not match. Use the same Kerberos realm for both.", errors.New("username realm does not match -realm"))
		}
		o.realm = realm
	}
	cfg, cfgErr := config.Load(o.krbConfig)
	if cfgErr != nil {
		return "", "", withOperation("load Kerberos configuration", "Could not load the Kerberos configuration. Check the -krb-config path, file permissions, and syntax.", cfgErr)
	}
	if o.realm == "" {
		o.realm = cfg.LibDefaults.DefaultRealm
	}
	if o.realm == "" && o.ccache == "" {
		return "", "", withOperation("configure Kerberos", "The Kerberos realm is missing. Supply -realm or configure default_realm in krb5.conf.", errors.New("provide -realm or configure default_realm in krb5.conf"))
	}
	return username, o.realm, nil
}

func configureKerberosDecorator(
	o options,
	password string,
	dial func(network, addr string) (net.Conn, error),
	proxyFunc func(*http.Request) (*url.URL, error),
) (func() winrm.Transporter, error) {
	applyNet := func(tr *winrm.ClientKerberos) winrm.Transporter {
		if dial != nil {
			tr.SetDial(dial)
		}
		if proxyFunc != nil {
			tr.SetProxyFunc(proxyFunc)
		}
		return tr
	}
	if o.useSSPI {
		return func() winrm.Transporter {
			return applyNet(&winrm.ClientKerberos{
				UseSSPI:           true,
				SPN:               "HTTP/" + targetIdentity(o),
				MessageEncryption: winrm.KerberosEncryptionAuto,
			})
		}, nil
	}
	username, realm, err := resolveKerberosPrincipalAndRealm(o)
	if err != nil {
		return nil, err
	}
	return func() winrm.Transporter {
		return applyNet(&winrm.ClientKerberos{
			Username: username, Password: password, Realm: realm,
			KrbConf: o.krbConfig, KrbCCache: o.ccache, KrbKeytab: o.keytab,
			SPN:               "HTTP/" + targetIdentity(o),
			MessageEncryption: winrm.KerberosEncryptionAuto,
		})
	}, nil
}

func shellCommand(o options) string {
	if o.command == "" {
		if o.shell == shellPowerShell {
			return "powershell.exe -NoLogo -NoProfile -File -"
		}
		return "cmd.exe /D /Q"
	}
	if o.shell == shellPowerShell {
		return winrm.Powershell(o.command)
	}
	return o.command
}

func configureDebugLogging(o options, stderr io.Writer) (func(), error) {
	prevDebug := winrm.HTTPDebugEnabled()
	prevUnsafe := winrm.HTTPDebugUnsafeEnabled()
	var logFile *os.File
	if o.logFile != "" {
		f, err := os.OpenFile(expandHomePath(o.logFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, logFileMode)
		if err != nil {
			return nil, fmt.Errorf("open log file %q: %w", o.logFile, err)
		}
		logFile = f
		winrm.SetHTTPDebugOutput(f)
	} else if o.verbosity > 0 {
		winrm.SetHTTPDebugOutput(stderr)
	}
	if o.verbosity > 0 && !o.quiet {
		winrm.SetHTTPDebug(true)
		if o.verbosity >= debugUnsafeVerbosityLevel {
			winrm.SetHTTPDebugUnsafe(true)
		}
	}
	return func() {
		winrm.SetHTTPDebug(prevDebug)
		winrm.SetHTTPDebugUnsafe(prevUnsafe)
		winrm.SetHTTPDebugOutput(nil)
		if logFile != nil {
			_ = logFile.Close()
		}
	}, nil
}

func resolveAmbientKerberosCredentials(ctx context.Context, o *options) error {
	if o.auth != authKerberos || o.keytab != "" || o.useSSPI || o.passwordFile != "" || os.Getenv("WINRM_PASSWORD") != "" {
		return nil
	}
	if o.ccache != "" {
		res, err := cliauth.ResolveCCachePath(o.ccache)
		if err != nil {
			return fmt.Errorf("resolve Kerberos ccache: %w", err)
		}
		if res.Path != "" {
			o.ccache = res.Path
		}
		return nil
	}
	reqPrincipal := ""
	if o.userExplicit {
		reqPrincipal = o.user
	}
	discovered, err := cliauth.DiscoverKerberosCCache(ctx, cliauth.KerberosDiscoveryOptions{
		Principal: reqPrincipal,
		Realm:     o.realm,
	})
	if err != nil {
		return fmt.Errorf("discover Kerberos ccache: %w", err)
	}
	if !discovered.Found {
		return nil
	}
	o.ccache = discovered.CCachePath
	if !o.userExplicit && discovered.Principal != "" {
		o.user = discovered.Principal
	}
	if o.realm == "" && discovered.Realm != "" {
		o.realm = discovered.Realm
	}
	return nil
}

func probeControlMasterTarget(ctx context.Context, client *winrm.Client, o options) error {
	probeTimeout := o.connectTimeout
	if probeTimeout <= 0 || (o.timeout > 0 && o.timeout < probeTimeout) {
		probeTimeout = o.timeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if _, err := wsman.NewClient(client).Identify(probeCtx); err != nil {
		return withOperation(
			"connect to "+o.host,
			"Could not reach WinRM on "+o.host+". Check the host, port (-p 5985 vs 5986/--https), firewall, and credentials; see Details.",
			err,
		)
	}
	return nil
}
