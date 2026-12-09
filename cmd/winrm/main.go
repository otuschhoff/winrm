package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/config"

	"github.com/otuschhoff/winrm"
)

const (
	authKerberos             = "kerberos"
	authBasic                = "basic"
	shellPowerShell          = "powershell"
	shellCmd                 = "cmd"
	shellPSAlias             = "ps"
	defaultWinRMHTTPPort     = 5985
	defaultWinRMHTTPSPort    = 5986
	maxNetworkPort           = 65535
	defaultCLIRequestTimeout = 90 * time.Second
	exitCodeGeneral          = 1
	exitCodeUsage            = 2
	exitCodeInterrupt        = 130
	maxPOSIXExitCode         = 255
)

type options struct {
	host, user, auth, realm, krbConfig, ccache, passwordFile string
	caFile, shell, command, identityHost                     string
	port                                                     int
	https                                                    bool
	timeout                                                  time.Duration
}

func newOptionFlagSet(o *options, requestTTY, disableTTY *bool, parseOutput *bytes.Buffer) *flag.FlagSet {
	flags := flag.NewFlagSet("winrm", flag.ContinueOnError)
	flags.SetOutput(parseOutput)
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: winrm [options] [user@]host [command [argument ...]]")
		_, _ = fmt.Fprintln(flags.Output(), "       winrm [options] -host host [-command command]")
		_, _ = fmt.Fprintln(flags.Output(), "\nOptions must precede the destination. WinRM does not provide a PTY or port forwarding.")
		flags.PrintDefaults()
	}
	flags.StringVar(&o.host, "host", "", "destination hostname (legacy alternative to [user@]host)")
	flags.StringVar(&o.user, "l", "", "login username (defaults to destination user or local username)")
	flags.StringVar(&o.user, "user", "", "alias for -l; accepts user@REALM")
	flags.IntVar(&o.port, "p", 0, "WinRM port (default 5985, or 5986 with -https)")
	flags.BoolVar(disableTTY, "T", false, "disable pseudo-terminal allocation (WinRM always runs without a PTY)")
	flags.BoolVar(requestTTY, "t", false, "request a pseudo-terminal (unsupported by WinRM)")
	flags.StringVar(&o.auth, "auth", authKerberos, "authentication: kerberos or basic (requires HTTPS)")
	flags.StringVar(&o.realm, "realm", "", "Kerberos realm (defaults to user realm or krb5.conf)")
	flags.StringVar(&o.krbConfig, "krb-config", "/etc/krb5.conf", "Kerberos configuration file")
	flags.StringVar(&o.ccache, "ccache", "", "Kerberos FILE credential cache instead of a password")
	flags.StringVar(&o.passwordFile, "password-file", "", "password file (otherwise use WINRM_PASSWORD or prompt)")
	flags.StringVar(&o.caFile, "ca", "", "PEM CA certificate for HTTPS")
	flags.StringVar(&o.shell, "shell", shellPowerShell, "shell mode: powershell, ps (alias), or cmd")
	selectShell := func(enabledMode, disabledMode string) func(string) error {
		return func(value string) error {
			enabled, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("parse shell flag value: %w", err)
			}
			o.shell = disabledMode
			if enabled {
				o.shell = enabledMode
			}
			return nil
		}
	}
	flags.BoolFunc("ps", "use PowerShell mode (default)", selectShell(shellPowerShell, shellCmd))
	flags.BoolFunc("cmd", "use legacy cmd.exe mode (shortcut for -shell cmd)", selectShell(shellCmd, shellPowerShell))
	flags.StringVar(&o.command, "command", "", "run one command instead of an interactive shell")
	flags.IntVar(&o.port, "port", 0, "alias for -p")
	flags.BoolVar(&o.https, "https", false, "use certificate-verified HTTPS")
	flags.DurationVar(&o.timeout, "timeout", defaultCLIRequestTimeout, "timeout per HTTP request (not total session duration)")
	return flags
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var o options
	var requestTTY, disableTTY bool
	var parseOutput bytes.Buffer
	flags := newOptionFlagSet(&o, &requestTTY, &disableTTY, &parseOutput)
	if err := flags.Parse(normalizeSSHFlags(args, flags)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, writeErr := io.Copy(stderr, &parseOutput); writeErr != nil {
				return o, withOperation("write help", "Could not display help. Check the stderr output destination.", writeErr)
			}
			return o, flag.ErrHelp
		}
		return o, fmt.Errorf("parse flags: %w", err)
	}
	if requestTTY {
		return o, errors.New("-t is unsupported: WinRM does not provide a pseudo-terminal; use -T or omit -t")
	}
	if err := applyPositionalArgs(&o, flags.Args()); err != nil {
		return o, err
	}
	if err := normalizeHostOption(&o); err != nil {
		return o, err
	}
	if err := validateAuthAndUser(&o); err != nil {
		return o, err
	}
	if err := finalizeShellAndPort(&o); err != nil {
		return o, err
	}
	return o, nil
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
	if o.auth != authKerberos && o.auth != authBasic {
		return errors.New("-auth must be kerberos or basic")
	}
	if o.auth == authBasic && !o.https {
		return errors.New("basic authentication requires -https to protect credentials")
	}
	if o.auth == authBasic && o.ccache != "" {
		return errors.New("-ccache requires Kerberos authentication")
	}
	if o.ccache != "" && o.passwordFile != "" {
		return errors.New("choose either -ccache or -password-file")
	}
	if o.ccache != "" || o.user != "" {
		return nil
	}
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
	if o.shell != shellCmd && o.shell != shellPowerShell {
		return errors.New("-shell must be cmd, powershell, or ps")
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

func normalizeSSHFlags(args []string, flags *flag.FlagSet) []string {
	normalized := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			return append(normalized, args[i:]...)
		}
		if expanded, consumed, ok := normalizeKnownFlag(args, i, flags); ok {
			normalized = append(normalized, expanded...)
			i += consumed
			continue
		}
		// Expand SSH-style attached arguments and groups, e.g. -p5985 or -Tp5985.
		if expanded, consumed, ok := expandShortSSHFlag(args, i); ok {
			normalized = append(normalized, expanded...)
			i += consumed
			continue
		}
		normalized = append(normalized, arg)
	}
	return normalized
}

func normalizeKnownFlag(args []string, index int, flags *flag.FlagSet) ([]string, int, bool) {
	arg := args[index]
	name, _, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
	f := flags.Lookup(name)
	if f == nil {
		return nil, 0, false
	}
	boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
	if !hasValue && (!ok || !boolean.IsBoolFlag()) && index+1 < len(args) {
		return []string{arg, args[index+1]}, 1, true
	}
	return []string{arg}, 0, true
}

func expandShortSSHFlag(args []string, index int) ([]string, int, bool) {
	arg := args[index]
	if len(arg) <= 2 || arg[1] == '-' {
		return nil, 0, false
	}
	short := arg[1:]
	var expanded []string
	for len(short) > 0 && (short[0] == 'T' || short[0] == 't') {
		expanded = append(expanded, "-"+short[:1])
		short = short[1:]
	}
	if len(short) > 0 && (short[0] == 'l' || short[0] == 'p') {
		expanded = append(expanded, "-"+short[:1])
		if len(short) > 1 {
			return append(expanded, short[1:]), 0, true
		}
		if index+1 < len(args) {
			return append(expanded, args[index+1]), 1, true
		}
		return expanded, 0, true
	}
	if short == "" {
		return expanded, 0, true
	}
	if short != arg[1:] {
		return append(expanded, "-"+short), 0, true
	}
	return nil, 0, false
}

func newClient(o options, prompt func() (string, error)) (*winrm.Client, error) {
	password, err := resolvePassword(o, prompt)
	if err != nil {
		return nil, err
	}
	var ca []byte
	if o.caFile != "" {
		var readErr error
		ca, readErr = os.ReadFile(o.caFile)
		if readErr != nil {
			return nil, fmt.Errorf("read CA certificate: %w", readErr)
		}
	}
	endpoint := winrm.NewEndpoint(o.host, o.port, o.https, false, ca, nil, nil, o.timeout)
	endpoint.TLSServerName = o.identityHost
	params := *winrm.DefaultParameters
	// Kerberos serializes requests, so idle Receive calls must yield to stdin.
	params.Timeout = "PT1S"
	if o.auth == authKerberos {
		decorator, krbErr := configureKerberosDecorator(o, password)
		if krbErr != nil {
			return nil, krbErr
		}
		params.TransportDecorator = decorator
	}
	client, err := winrm.NewClientWithParameters(endpoint, o.user, password, &params)
	return client, withOperation("initialize WinRM transport", "Could not initialize the WinRM transport. Check the TLS certificates or Kerberos configuration in Details.", err)
}

func configureKerberosDecorator(o options, password string) (func() winrm.Transporter, error) {
	username, realm, found := strings.Cut(o.user, "@")
	if found {
		if username == "" || realm == "" || strings.Contains(realm, "@") {
			return nil, withOperation("configure Kerberos", "The Kerberos username is invalid. Use user@REALM with -l, or user@REALM@host as the destination.", errors.New("invalid user@REALM principal"))
		}
		if o.realm != "" && !strings.EqualFold(realm, o.realm) {
			return nil, withOperation("configure Kerberos", "The username realm and -realm do not match. Use the same Kerberos realm for both.", errors.New("username realm does not match -realm"))
		}
		o.realm = realm
	}
	cfg, cfgErr := config.Load(o.krbConfig)
	if cfgErr != nil {
		return nil, withOperation("load Kerberos configuration", "Could not load the Kerberos configuration. Check the -krb-config path, file permissions, and syntax.", cfgErr)
	}
	if o.realm == "" {
		o.realm = cfg.LibDefaults.DefaultRealm
	}
	if o.realm == "" && o.ccache == "" {
		return nil, withOperation("configure Kerberos", "The Kerberos realm is missing. Supply -realm or configure default_realm in krb5.conf.", errors.New("provide -realm or configure default_realm in krb5.conf"))
	}
	return func() winrm.Transporter {
		return &winrm.ClientKerberos{
			Username: username, Password: password, Realm: o.realm,
			KrbConf: o.krbConfig, KrbCCache: o.ccache,
			SPN:               "HTTP/" + targetIdentity(o),
			MessageEncryption: winrm.KerberosEncryptionAuto,
		}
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
	o, err := parseOptions(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0, nil
	}
	if err != nil {
		var operation *operationError
		if errors.As(err, &operation) && operation.operation == "write help" {
			return exitCodeGeneral, err
		}
		return exitCodeUsage, withOperation("parse options", "Invalid command-line options. Run winrm -help for usage.", err)
	}
	o, err = resolveTarget(ctx, o, lookupAddr)
	if err != nil {
		return exitCodeGeneral, err
	}
	client, err := newClient(o, func() (string, error) {
		return promptPassword(ctx, stdin, stderr)
	})
	if err != nil {
		return exitCodeGeneral, withOperation("configure client", "Could not configure the client. Check the authentication, credentials, and TLS or Kerberos settings in Details.", err)
	}
	code, sessionErr := runClientShell(ctx, client, o, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("close client", "Client cleanup failed. The remote session may need administrator attention.", client.Close())
	return code, errors.Join(sessionErr, closeErr)
}

func runClientShell(ctx context.Context, client *winrm.Client, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	shell, err := client.CreateShellWithContext(ctx)
	if err != nil {
		return exitCodeGeneral, withOperation("connect to "+o.host, "Could not open a remote shell on "+o.host+". Check the WinRM listener and access settings; see Details.", err)
	}
	code, cmdErr := runShellCommand(ctx, shell, o, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("delete remote shell", "Could not delete the remote shell. Ask an administrator to check for a leftover WinRM session.", shell.Close())
	return code, errors.Join(cmdErr, closeErr)
}

func runShellCommand(ctx context.Context, shell *winrm.Shell, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	cmd, err := shell.ExecuteWithContext(ctx, shellCommand(o))
	if err != nil {
		return exitCodeGeneral, withOperation("start remote command", "Could not start the remote process. Check the command, shell executable, and server restrictions in Details.", err)
	}
	if interrupts != nil && interactiveInput(o, stdin) {
		interrupts.mu.Lock()
		previous := interrupts.handle
		interrupts.handle = forwardInterrupt(ctx, cmd.InterruptWithContext, stderr)
		interrupts.mu.Unlock()
		defer interrupts.set(previous)
		stdin = terminalStreamInput(stdin)
	}
	return streamCommand(ctx, cmd, stdin, stdout, stderr)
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
