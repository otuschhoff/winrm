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
	"os/signal"
	"os/user"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/spf13/cobra"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/internal/cliauth"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	authKerberos              = "kerberos"
	authBasic                 = "basic"
	authCert                  = "cert"
	shellPowerShell           = "powershell"
	shellCmd                  = "cmd"
	shellPSAlias              = "ps"
	defaultWinRMHTTPPort      = 5985
	defaultWinRMHTTPSPort     = 5986
	maxNetworkPort            = 65535
	defaultCLIRequestTimeout  = 90 * time.Second
	defaultCLIConnectTimeout  = 30 * time.Second
	defaultServerAliveCount   = 3
	defaultEscapeChar         = "~"
	exitCodeGeneral           = 1
	exitCodeUsage             = 2
	exitCodeInterrupt         = 130
	maxPOSIXExitCode          = 255
	addressFamilyAny          = "any"
	addressFamilyInet         = "inet"
	addressFamilyInet6        = "inet6"
	controlMasterNo           = "no"
	controlMasterYes          = "yes"
	controlMasterAuto         = "auto"
	debugUnsafeVerbosityLevel = 2
	logFileMode               = 0o600
)

// version is overridable at build time via -ldflags "-X main.version=...".
var version = "0.4.1"

type options struct {
	host, user, auth, realm, krbConfig, ccache, passwordFile string
	caFile, certFile, keyFile, keytab                        string
	shell, command, identityHost, workDir, configFile        string
	configuration, path                                      string
	psrpReconnect                                            string
	cimNamespace, cimOp, cimClass, cimMethod, cimFormat      string
	eventChannel, eventXPath, eventBookmarkFile              string
	eventContentFormat, eventLocale                          string
	scpDest                                                  string
	scpSources                                               []string
	addressFamily, bindAddress, proxyURL, logFile            string
	escapeChar, controlMaster, controlPath, controlPersist   string
	controlCommand                                           string
	env                                                      map[string]string
	psrpParams                                               map[string]string
	cimKeys                                                  map[string]string
	port                                                     int
	verbosity                                                int
	serverAliveCountMax                                      int
	eventMaxEvents, eventMaxElements                         int
	https, useSSPI, batchMode, quiet, redirectNull           bool
	userExplicit                                             bool
	showVersion, showConfig, noCommand                       bool
	listCommands, cmdletMode, rawOutput                      bool
	psrpListSessions, psrpDisconnect                         bool
	scpRecursive, scpPreserve, scpCompress, scpUpload        bool
	eventFromStart, eventOnce                                bool
	timeout, connectTimeout, serverAliveInterval             time.Duration
	psrpDisconnectIdle                                       time.Duration
	eventExpires, eventHeartbeat, eventPullTimeout           time.Duration
}

func applyConfigAndOptions(o *options, b *flagBindings) error {
	if b.forceIPv4 && b.forceIPv6 {
		return errors.New("choose either -4 or -6, not both")
	}
	if err := applyKeyValueSpecs(o, b); err != nil {
		return err
	}
	if err := applyCLIOptionSpecs(o, b.optionSpecs, b.explicitKeys); err != nil {
		return err
	}
	blocks, err := loadConfigFile(o.configFile)
	if err != nil {
		return err
	}
	if len(blocks) > 0 && o.host != "" {
		if err := applyConfigBlocks(o, b.explicitKeys, o.host, blocks); err != nil {
			return err
		}
	}
	return nil
}

func applyKeyValueSpecs(o *options, b *flagBindings) error {
	for _, spec := range b.envSpecs {
		if err := addEnvPair(o, spec); err != nil {
			return err
		}
	}
	for _, spec := range b.paramSpecs {
		if err := addPSRPParamPair(o, spec); err != nil {
			return err
		}
	}
	for _, spec := range b.keySpecs {
		if err := addCIMKeyPair(o, spec); err != nil {
			return err
		}
	}
	return nil
}

func finalizeParsedOptions(o options) (options, error) {
	if err := normalizeHostOption(&o); err != nil {
		return o, err
	}
	if err := validateAuthAndUser(&o); err != nil {
		return o, err
	}
	if err := finalizeShellAndPort(&o); err != nil {
		return o, err
	}
	if err := validateExtendedOptions(&o); err != nil {
		return o, err
	}
	return o, nil
}

func validateExtendedOptions(o *options) error {
	if o.addressFamily != addressFamilyAny && o.addressFamily != addressFamilyInet && o.addressFamily != addressFamilyInet6 {
		return fmt.Errorf("invalid AddressFamily %q (use any, inet, or inet6)", o.addressFamily)
	}
	if o.bindAddress != "" && net.ParseIP(o.bindAddress) == nil {
		return fmt.Errorf("invalid -b bind address %q", o.bindAddress)
	}
	if o.proxyURL != "" {
		if _, err := url.Parse(o.proxyURL); err != nil {
			return fmt.Errorf("invalid proxy URL %q: %w", o.proxyURL, err)
		}
	}
	if o.connectTimeout <= 0 {
		return errors.New("ConnectTimeout must be positive")
	}
	if _, _, err := parseEscapeChar(o.escapeChar); err != nil {
		return err
	}
	if o.controlMaster != controlMasterNo && o.controlMaster != controlMasterYes && o.controlMaster != controlMasterAuto {
		return fmt.Errorf("invalid ControlMaster %q (use yes, no, or auto)", o.controlMaster)
	}
	if _, err := parseControlPersist(o.controlPersist); err != nil {
		return err
	}
	if o.noCommand && o.controlMaster == controlMasterNo {
		return errors.New("-N requires ControlMaster (-M or -o ControlMaster=yes)")
	}
	return validateShellModeOptions(o)
}

func validateShellModeOptions(o *options) error {
	if err := validatePSRPOptions(o); err != nil {
		return err
	}
	if err := validateCIMOptions(o); err != nil {
		return err
	}
	if err := validateEventOptions(o); err != nil {
		return err
	}
	return validateSCPOptions(o)
}

func validateSCPOptions(o *options) error {
	if (o.scpRecursive || o.scpPreserve) && o.shell != shellSCP {
		return errors.New("-r/--recursive and --preserve require -shell scp (or invoking via pscp symlink)")
	}
	return nil
}

func validatePSRPOptions(o *options) error {
	if (o.listCommands || o.cmdletMode || o.psrpListSessions || o.psrpDisconnect || o.psrpReconnect != "" || o.psrpDisconnectIdle != 0) && o.shell != shellPSRP {
		return errors.New("PSRP flags (--list-commands, --cmdlet, --list-sessions, --disconnect, --reconnect) require --shell psrp (or invoking via pssh/psrp symlink)")
	}
	if o.psrpDisconnectIdle < 0 {
		return errors.New("--disconnect-idle must not be negative")
	}
	if len(o.psrpParams) > 0 && o.shell != shellPSRP && o.shell != shellCIM {
		return errors.New("-param requires -shell psrp -cmdlet or -shell cim -op invoke")
	}
	if len(o.psrpParams) > 0 && o.shell == shellPSRP && !o.cmdletMode {
		return errors.New("-param requires -cmdlet in PSRP mode")
	}
	if o.cmdletMode && strings.TrimSpace(o.command) == "" {
		return errors.New("-cmdlet requires a command name")
	}
	return nil
}

func validateCIMOptions(o *options) error {
	hasCIMFlags := o.cimNamespace != "" || o.cimOp != "" || o.cimClass != "" || o.cimMethod != "" || len(o.cimKeys) > 0
	if hasCIMFlags && o.shell != shellCIM {
		return errors.New("-namespace, -op, -class, -method, and -key-selector require -shell cim (or invoking via cimsh symlink)")
	}
	if o.cimFormat != "" && o.shell != shellCIM && o.shell != shellEvents {
		return errors.New("-format requires -shell cim (cimsh) or -shell events (winev)")
	}
	if o.shell != shellCIM {
		return nil
	}
	if o.cimFormat != "" {
		f := strings.ToLower(strings.TrimSpace(o.cimFormat))
		if f != "json" && f != "text" {
			return fmt.Errorf("invalid -format %q (use json or text)", o.cimFormat)
		}
		o.cimFormat = f
	}
	return validateCIMOperation(o)
}

func validateEventOptions(o *options) error {
	hasEventFlags := o.eventChannel != "" || o.eventXPath != "" || o.eventBookmarkFile != "" ||
		o.eventFromStart || o.eventOnce || o.eventMaxEvents != 0 || o.eventMaxElements != 0 ||
		o.eventContentFormat != "" || o.eventLocale != "" || o.eventExpires != 0 ||
		o.eventHeartbeat != 0 || o.eventPullTimeout != 0
	if hasEventFlags && o.shell != shellEvents {
		return errors.New("-channel, -xpath, -bookmark-file, and other event flags require -shell events (or invoking via winev symlink)")
	}
	if o.shell != shellEvents {
		return nil
	}
	if o.cimFormat != "" {
		f := strings.ToLower(strings.TrimSpace(o.cimFormat))
		if f != "text" && f != "json" && f != "xml" {
			return fmt.Errorf("invalid -format %q for events (use text, json, or xml)", o.cimFormat)
		}
		o.cimFormat = f
	}
	if o.eventContentFormat != "" {
		cf := eventing.ContentFormat(o.eventContentFormat)
		if cf != eventing.FormatEvents && cf != eventing.FormatRenderedText {
			return fmt.Errorf("unsupported -content-format %q (use RenderedText or Events)", o.eventContentFormat)
		}
	}
	return nil
}

func validateCIMOperation(o *options) error {
	op := strings.ToLower(strings.TrimSpace(o.cimOp))
	o.cimOp = op
	switch op {
	case "":
		return nil
	case "query":
		if strings.TrimSpace(o.command) == "" {
			return errors.New("-op query requires a WQL query argument")
		}
	case "enumerate", "get":
		if strings.TrimSpace(o.cimClass) == "" {
			return fmt.Errorf("-class is required for -op %s", op)
		}
	case "invoke":
		if strings.TrimSpace(o.cimClass) == "" || strings.TrimSpace(o.cimMethod) == "" {
			return errors.New("-class and -method are required for -op invoke")
		}
	case "dsc-test", "dsc-status":
	default:
		return fmt.Errorf("unsupported -op %q (use query, enumerate, get, invoke, dsc-test, or dsc-status)", op)
	}
	return nil
}

func applyPositionalArgs(o *options, positional []string) error {
	if len(positional) == 0 {
		return nil
	}
	if o.host != "" {
		return errors.New("choose either a positional destination or -host, not both")
	}
	destination := positional[0]
	if at := strings.LastIndexByte(destination, '@'); at >= 0 {
		if at == 0 {
			return errors.New("destination username must not be empty")
		}
		if o.user == "" {
			o.user = destination[:at]
		}
		destination = destination[at+1:]
	}
	o.host = destination
	if len(positional) > 1 {
		if o.command != "" {
			return errors.New("choose either a positional command or -command, not both")
		}
		o.command = strings.Join(positional[1:], " ")
	}
	return nil
}

func normalizeHostOption(o *options) error {
	if strings.HasPrefix(o.host, "[") || strings.HasSuffix(o.host, "]") {
		if !strings.HasPrefix(o.host, "[") || !strings.HasSuffix(o.host, "]") {
			return errors.New("bracketed destination must be an IPv6 address")
		}
		o.host = o.host[1 : len(o.host)-1]
		if net.ParseIP(o.host) == nil || !strings.Contains(o.host, ":") {
			return errors.New("bracketed destination must be an IPv6 address")
		}
	}
	if strings.TrimSpace(o.host) == "" || strings.ContainsAny(o.host, "/\\ \t\r\n") {
		return errors.New("destination must be a hostname or IP address")
	}
	return nil
}

func validateAuthAndUser(o *options) error {
	if o.auth != authKerberos && o.auth != authBasic && o.auth != authCert {
		return errors.New("-auth must be kerberos, basic, or cert")
	}
	if (o.auth == authBasic || o.auth == authCert) && !o.https {
		return fmt.Errorf("%s authentication requires -https to protect credentials", o.auth)
	}
	if o.auth == authCert && (o.certFile == "" || o.keyFile == "") {
		return errors.New("cert authentication requires both -cert and -key")
	}
	if o.auth != authKerberos && (o.ccache != "" || o.keytab != "" || o.useSSPI) {
		return errors.New("-ccache, -i/-keytab, and -sspi require Kerberos authentication")
	}
	if err := validateKerberosCredConflicts(o); err != nil {
		return err
	}
	if o.user != "" {
		o.userExplicit = true
	}
	if o.ccache != "" || o.useSSPI || o.auth == authCert || o.user != "" {
		return nil
	}
	return resolveDefaultLocalUser(o)
}

func validateKerberosCredConflicts(o *options) error {
	sources := 0
	if o.ccache != "" {
		sources++
	}
	if o.keytab != "" {
		sources++
	}
	if o.useSSPI {
		sources++
	}
	if o.passwordFile != "" {
		sources++
	}
	if sources > 1 {
		return errors.New("choose only one of -ccache, -i/-keytab, -sspi, or -password-file")
	}
	return nil
}

func resolveDefaultLocalUser(o *options) error {
	currentUser, err := user.Current()
	if err != nil {
		return fmt.Errorf("determine local username; specify -l: %w", err)
	}
	o.user = currentUser.Username
	if slash := strings.LastIndexByte(o.user, '\\'); slash >= 0 {
		o.user = o.user[slash+1:]
	}
	if o.user == "" {
		return errors.New("local username is empty; specify -l")
	}
	return nil
}

func finalizeShellAndPort(o *options) error {
	if o.shell == shellPSAlias {
		o.shell = shellPowerShell
	}
	if o.shell != shellCmd && o.shell != shellPowerShell && o.shell != shellPSRP && o.shell != shellCIM && o.shell != shellEvents && o.shell != shellSCP {
		return errors.New("-shell must be cmd, powershell, ps, psrp, cim, events, or scp")
	}
	if o.port == 0 {
		o.port = defaultWinRMHTTPPort
		if o.https {
			o.port = defaultWinRMHTTPSPort
		}
	}
	if o.port < 1 || o.port > maxNetworkPort || o.timeout <= 0 {
		return errors.New("-p/-port must be 1..65535 and -timeout must be positive")
	}
	return nil
}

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

func run(ctx context.Context, args []string, stdin io.ReadCloser, stdout, stderr io.Writer) (int, error) {
	return runWithResolver(ctx, args, stdin, stdout, stderr, net.DefaultResolver.LookupAddr)
}

func runWithResolver(ctx context.Context, args []string, stdin io.ReadCloser, stdout, stderr io.Writer,
	lookupAddr func(context.Context, string) ([]string, error),
) (int, error) {
	return runSession(ctx, args, stdin, stdout, stderr, lookupAddr, nil)
}

func runSession(ctx context.Context, args []string, stdin io.ReadCloser, stdout, stderr io.Writer,
	lookupAddr func(context.Context, string) ([]string, error), interrupts *interruptHandler,
) (int, error) {
	prog := "winrm"
	if len(os.Args) > 0 {
		prog = os.Args[0]
	}
	o := defaultOptions()
	b := &flagBindings{explicitKeys: make(map[string]bool)}
	defaultShell := defaultShellForProgram(prog)
	exitCode := 0
	runCalled := false
	var runErr error
	cmd := newRootCommand(prog, &o, b, func(c *cobra.Command, positional []string) error {
		runCalled = true
		resolved, err := resolveCommandOptions(c.Flags(), positional, o, b, defaultShell)
		if err != nil {
			exitCode = exitCodeUsage
			runErr = withOperation("parse options", "Invalid command-line options. Run winrm --help for usage.", err)
			return runErr
		}
		exitCode, runErr = executeOptions(c.Context(), resolved, stdin, c.OutOrStdout(), c.ErrOrStderr(), lookupAddr, interrupts)
		return runErr
	})
	cmd.SetIn(stdin)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetArgs(normalizeLegacyFlags(args, cmd.Flags()))
	if err := cmd.ExecuteContext(ctx); err != nil {
		if !runCalled {
			return exitCodeUsage, withOperation("parse options", "Invalid command-line options. Run winrm --help for usage.", err)
		}
		return exitCode, runErr
	}
	if b.helpShown && b.helpWriteErr != nil {
		return exitCodeGeneral, withOperation("write help", "Could not display help. Check the stderr output destination.", b.helpWriteErr)
	}
	return exitCode, nil
}

func executeOptions(
	ctx context.Context,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	lookupAddr func(context.Context, string) ([]string, error),
	interrupts *interruptHandler,
) (int, error) {
	if o.showVersion {
		_, _ = fmt.Fprintf(stdout, "winrm version %s\n", version)
		return 0, nil
	}
	if o.showConfig {
		if writeErr := printEffectiveConfig(stdout, o); writeErr != nil {
			return exitCodeGeneral, writeErr
		}
		return 0, nil
	}
	cleanupDebug, err := configureDebugLogging(o, stderr)
	if err != nil {
		return exitCodeGeneral, err
	}
	defer cleanupDebug()

	socketPath := expandControlPath(o.controlPath, o)
	if o.controlCommand != "" {
		return sendControlCommand(ctx, socketPath, o.controlCommand, stdout)
	}
	if o.redirectNull {
		stdin = io.NopCloser(strings.NewReader(""))
	}
	if socketPath != "" && o.controlMaster != controlMasterYes && controlSocketAvailable(socketPath) {
		return runViaControlSocket(ctx, socketPath, o, stdin, stdout, stderr, interrupts)
	}
	return runDirectSession(ctx, o, socketPath, stdin, stdout, stderr, lookupAddr, interrupts)
}

func runDirectSession(
	ctx context.Context,
	o options,
	socketPath string,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	lookupAddr func(context.Context, string) ([]string, error),
	interrupts *interruptHandler,
) (int, error) {
	resolved, err := resolveTarget(ctx, o, lookupAddr)
	if err != nil {
		return exitCodeGeneral, err
	}
	if credErr := resolveAmbientKerberosCredentials(ctx, &resolved); credErr != nil {
		return exitCodeGeneral, withOperation("configure client", "Could not resolve Kerberos credentials. Check the -ccache path or run kinit; see Details.", credErr)
	}
	client, err := newClient(resolved, func() (string, error) {
		return promptPasswordForOptions(ctx, resolved, stdin, stderr)
	})
	if err != nil {
		return exitCodeGeneral, withOperation("configure client", "Could not configure the client. Check the authentication, credentials, and TLS or Kerberos settings in Details.", err)
	}
	code, sessionErr := dispatchClientSession(ctx, client, resolved, socketPath, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("close client", "Client cleanup failed. The remote session may need administrator attention.", client.Close())
	return code, errors.Join(sessionErr, closeErr)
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

func dispatchClientSession(
	ctx context.Context,
	client *winrm.Client,
	o options,
	socketPath string,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	startMaster := o.controlMaster == controlMasterYes || (o.controlMaster == controlMasterAuto && socketPath != "")
	if !startMaster {
		return runClientShell(ctx, client, o, stdin, stdout, stderr, interrupts)
	}
	if o.noCommand {
		if err := probeControlMasterTarget(ctx, client, o); err != nil {
			return exitCodeGeneral, err
		}
	}
	master, err := startControlMaster(ctx, client, o, socketPath)
	if err != nil {
		return exitCodeGeneral, err
	}
	if o.noCommand {
		master.armIdleTimer()
		master.wait()
		return 0, nil
	}
	code, sessionErr := runClientShell(ctx, client, o, stdin, stdout, stderr, interrupts)
	if master.persist != 0 {
		master.armIdleTimer()
		master.wait()
	} else {
		master.stop()
		master.wait()
	}
	return code, sessionErr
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

func runClientShell(ctx context.Context, client *winrm.Client, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	switch o.shell {
	case shellPSRP:
		return runClientPSRP(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellCIM:
		return runClientCIM(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellEvents:
		return runClientEvents(ctx, client, o, stdout, interrupts)
	case shellSCP:
		return runClientSCP(ctx, client, o, stdout, stderr, interrupts)
	}
	shell, err := client.CreateShellWithOptions(ctx, winrm.ShellOptions{
		Env:              o.env,
		WorkingDirectory: o.workDir,
		IdleTimeout:      shellIdleTimeout(o),
	})
	if err != nil {
		return exitCodeGeneral, withOperation("connect to "+o.host, "Could not open a remote shell on "+o.host+". Check the WinRM listener and access settings; see Details.", err)
	}
	code, cmdErr := runShellCommand(ctx, shell, o, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("delete remote shell", "Could not delete the remote shell. Ask an administrator to check for a leftover WinRM session.", shell.Close())
	return code, errors.Join(cmdErr, closeErr)
}

func runShellCommand(ctx context.Context, shell *winrm.Shell, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()
	cmd, err := shell.ExecuteWithContext(sessionCtx, shellCommand(o))
	if err != nil {
		return exitCodeGeneral, withOperation("start remote command", "Could not start the remote process. Check the command, shell executable, and server restrictions in Details.", err)
	}
	if interrupts != nil && interactiveInput(o, stdin) {
		interrupts.mu.Lock()
		previous := interrupts.handle
		interrupts.handle = forwardInterrupt(sessionCtx, cmd.InterruptWithContext, stderr)
		interrupts.mu.Unlock()
		defer interrupts.set(previous)
		var rawInput io.Reader = stdin
		if esc, enabled, _ := parseEscapeChar(o.escapeChar); enabled {
			rawInput = newEscapeFilter(stdin, esc, stderr, sessionCancel)
		}
		stdin = terminalStreamInput(rawInput)
	}
	return streamCommand(sessionCtx, cmd, stdin, stdout, stderr)
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupts := &interruptHandler{handle: cancel}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-signals:
				interrupts.dispatch()
			case <-done:
				return
			}
		}
	}()
	code, err := runSession(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, net.DefaultResolver.LookupAddr, interrupts)
	close(done)
	<-stopped
	return reportResult(ctx, code, err, os.Stderr)
}

func reportResult(ctx context.Context, code int, err error, stderr io.Writer) int {
	if err == nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if code != 0 {
			err = &remoteExitError{code: code}
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "winrm:", formatCLIError(err))
		if code == 0 {
			code = exitCodeGeneral
		}
	}
	if ctx.Err() != nil {
		return exitCodeInterrupt
	}
	if code < 0 || code > maxPOSIXExitCode {
		return exitCodeGeneral
	}
	return code
}
