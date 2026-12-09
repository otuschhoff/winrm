package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/config"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/internal/cliauth"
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
var version = "0.3.0"

type options struct {
	host, user, auth, realm, krbConfig, ccache, passwordFile string
	caFile, certFile, keyFile, keytab                        string
	shell, command, identityHost, workDir, configFile        string
	configuration, path                                      string
	cimNamespace, cimOp, cimClass, cimMethod, cimFormat      string
	eventChannel, eventXPath, eventBookmarkFile              string
	eventContentFormat, eventLocale                          string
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
	showVersion, showConfig, noCommand                       bool
	listCommands, cmdletMode, rawOutput                      bool
	eventFromStart, eventOnce                                bool
	timeout, connectTimeout, serverAliveInterval             time.Duration
	eventExpires, eventHeartbeat, eventPullTimeout           time.Duration
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type flagBindings struct {
	requestTTY   bool
	disableTTY   bool
	forceIPv4    bool
	forceIPv6    bool
	controlMast  bool
	optionSpecs  stringListFlag
	envSpecs     stringListFlag
	paramSpecs   stringListFlag
	keySpecs     stringListFlag
	parseOutput  bytes.Buffer
	explicitKeys map[string]bool
}

func defaultShellForProgram(progName string) string {
	normalized := strings.ReplaceAll(progName, `\`, "/")
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(normalized), ".exe"))
	switch base {
	case "pssh", shellPSRP:
		return shellPSRP
	case "cimsh", "winrm-cim":
		return shellCIM
	case "winev", "winrm-events":
		return shellEvents
	default:
		return shellPowerShell
	}
}

func newOptionFlagSet(o *options, b *flagBindings, defaultShell string) *flag.FlagSet {
	flags := flag.NewFlagSet("winrm", flag.ContinueOnError)
	flags.SetOutput(&b.parseOutput)
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: winrm [options] [user@]host [command [argument ...]]")
		_, _ = fmt.Fprintln(flags.Output(), "       winrm [options] -host host [-command command]")
		_, _ = fmt.Fprintln(flags.Output(), "\nOptions must precede the destination. WinRM does not provide a PTY or port forwarding.")
		flags.PrintDefaults()
	}
	registerCoreFlags(flags, o, b, defaultShell)
	registerEventFlags(flags, o)
	registerAuthAndNetFlags(flags, o, b)
	registerSessionAndControlFlags(flags, o, b)
	return flags
}

func registerEventFlags(flags *flag.FlagSet, o *options) {
	flags.StringVar(&o.eventChannel, "channel", "", "Windows Event Log channel (default System, requires -shell events or winev)")
	flags.StringVar(&o.eventXPath, "xpath", "", "MS-EVEN6 XPath filter selector (default *)")
	flags.StringVar(&o.eventBookmarkFile, "bookmark-file", "", "path to persist and resume MS-EVEN6 BookmarkList XML")
	flags.BoolVar(&o.eventFromStart, "from-start", false, "read existing events from start/bookmark (ReadExistingEvents)")
	flags.BoolVar(&o.eventOnce, "once", false, "exit after first non-empty event batch or heartbeat")
	flags.IntVar(&o.eventMaxEvents, "max-events", 0, "stop after printing N events (0 = unlimited)")
	flags.IntVar(&o.eventMaxElements, "max-elements", 0, "maximum events requested per Pull batch (default 100)")
	flags.StringVar(&o.eventContentFormat, "content-format", "", "WS-Eventing ContentFormat: RenderedText (default) or Events")
	flags.StringVar(&o.eventLocale, "locale", "", "locale for RenderedText event messages (default en-US)")
	flags.DurationVar(&o.eventExpires, "expires", 0, "event subscription lease duration (default 10m)")
	flags.DurationVar(&o.eventHeartbeat, "heartbeat", 0, "event subscription heartbeat interval (default 60s)")
	flags.DurationVar(&o.eventPullTimeout, "pull-timeout", 0, "per-Pull MaxTime duration (default 30s)")
}

func registerCoreFlags(flags *flag.FlagSet, o *options, b *flagBindings, defaultShell string) {
	flags.StringVar(&o.host, "host", "", "destination hostname (legacy alternative to [user@]host)")
	flags.StringVar(&o.user, "l", "", "login username (defaults to destination user or local username)")
	flags.StringVar(&o.user, "user", "", "alias for -l; accepts user@REALM")
	flags.IntVar(&o.port, "p", 0, "WinRM port (default 5985, or 5986 with -https)")
	flags.IntVar(&o.port, "port", 0, "alias for -p")
	flags.BoolVar(&b.disableTTY, "T", false, "disable pseudo-terminal allocation (WinRM always runs without a PTY)")
	flags.BoolVar(&b.requestTTY, "t", false, "request a pseudo-terminal (unsupported by WinRM)")
	flags.StringVar(&o.shell, "shell", defaultShell, "shell mode: powershell, ps (alias), psrp, cim, events, or cmd")
	flags.StringVar(&o.configuration, "configuration", "", "PSRP session configuration name (e.g. Microsoft.PowerShell, Microsoft.Exchange, or JEA endpoint)")
	flags.StringVar(&o.path, "path", "", "WinRM HTTP endpoint path (default /wsman, e.g. /PowerShell for Exchange)")
	flags.BoolVar(&o.listCommands, "list-commands", false, "list remote commands via PSRP GetCommandMetadata (requires -shell psrp)")
	flags.BoolVar(&o.cmdletMode, "cmdlet", false, "invoke command as a structured PSRP cmdlet instead of a script (for JEA NoLanguage endpoints)")
	flags.Var(&b.paramSpecs, "param", "parameter NAME=VALUE for PSRP -cmdlet or CIM -op invoke (repeatable)")
	flags.BoolVar(&o.rawOutput, "raw", false, "disable automatic Out-String formatting for PSRP scripts")
	flags.StringVar(&o.cimNamespace, "namespace", "", "CIM/WMI namespace (default root/cimv2, requires -shell cim or cimsh)")
	flags.StringVar(&o.cimOp, "op", "", "CIM operation: query, enumerate, get, invoke, dsc-test, or dsc-status")
	flags.StringVar(&o.cimClass, "class", "", "CIM class name (for -op enumerate, get, invoke)")
	flags.StringVar(&o.cimMethod, "method", "", "CIM method name (for -op invoke)")
	flags.Var(&b.keySpecs, "key-selector", "CIM instance key selector KEY=VALUE (repeatable, for -op get or invoke)")
	flags.StringVar(&o.cimFormat, "format", "", "output format: json or text (cim); text, json, or xml (events)")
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
	flags.StringVar(&o.workDir, "workdir", "", "initial remote working directory")
	flags.Var(&b.envSpecs, "env", "set remote environment variable KEY=VALUE (repeatable)")
	flags.StringVar(&o.configFile, "F", "", "configuration file (default ~/.winrm/config, or none to disable)")
	flags.Var(&b.optionSpecs, "o", "set configuration option Key=Value (repeatable)")
	flags.BoolVar(&o.showConfig, "G", false, "print effective resolved configuration and exit")
	flags.BoolVar(&o.showVersion, "V", false, "print client version and exit")
}

func registerAuthAndNetFlags(flags *flag.FlagSet, o *options, b *flagBindings) {
	flags.StringVar(&o.auth, "auth", authKerberos, "authentication: kerberos, basic (requires HTTPS), or cert (requires HTTPS)")
	flags.StringVar(&o.realm, "realm", "", "Kerberos realm (defaults to user realm or krb5.conf)")
	flags.StringVar(&o.krbConfig, "krb-config", "/etc/krb5.conf", "Kerberos configuration file")
	flags.StringVar(&o.ccache, "ccache", "", "Kerberos FILE credential cache instead of a password")
	flags.StringVar(&o.keytab, "i", "", "Kerberos keytab file for authentication")
	flags.StringVar(&o.keytab, "keytab", "", "alias for -i")
	flags.BoolVar(&o.useSSPI, "sspi", false, "use current Windows user SSPI Kerberos credentials (Windows only)")
	flags.StringVar(&o.passwordFile, "password-file", "", "password file (otherwise use WINRM_PASSWORD or prompt)")
	flags.BoolVar(&o.https, "https", false, "use certificate-verified HTTPS")
	flags.StringVar(&o.caFile, "ca", "", "PEM CA certificate for HTTPS")
	flags.StringVar(&o.certFile, "cert", "", "PEM client certificate for HTTPS mutual authentication (-auth cert)")
	flags.StringVar(&o.keyFile, "key", "", "PEM client private key for HTTPS mutual authentication (-auth cert)")
	flags.DurationVar(&o.timeout, "timeout", defaultCLIRequestTimeout, "timeout per HTTP request (not total session duration)")
	flags.BoolVar(&b.forceIPv4, "4", false, "force IPv4 addresses only")
	flags.BoolVar(&b.forceIPv6, "6", false, "force IPv6 addresses only")
	flags.StringVar(&o.bindAddress, "b", "", "local source IP address to bind")
	flags.StringVar(&o.proxyURL, "proxy", "", "HTTP/HTTPS proxy URL")
}

func registerSessionAndControlFlags(flags *flag.FlagSet, o *options, b *flagBindings) {
	flags.BoolFunc("v", "increase debug verbosity (-v redacted HTTP, -vv raw HTTP)", func(value string) error {
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("parse -v flag: %w", err)
		}
		if enabled {
			o.verbosity++
		}
		return nil
	})
	flags.BoolVar(&o.quiet, "q", false, "quiet mode (suppress non-fatal diagnostic warnings)")
	flags.StringVar(&o.logFile, "E", "", "append debug logs to file instead of stderr")
	flags.BoolVar(&o.redirectNull, "n", false, "redirect stdin from /dev/null")
	flags.StringVar(&o.escapeChar, "e", defaultEscapeChar, "escape character for interactive sessions (or none)")
	flags.BoolVar(&b.controlMast, "M", false, "place client into ControlMaster mode for connection sharing")
	flags.StringVar(&o.controlPath, "S", "", "Unix domain socket path for ControlMaster connection sharing")
	flags.StringVar(&o.controlCommand, "O", "", "control an active ControlMaster process: check, exit, or stop")
	flags.BoolVar(&o.noCommand, "N", false, "do not execute a remote command (valid with -M)")
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	prog := "winrm"
	if len(os.Args) > 0 {
		prog = os.Args[0]
	}
	return parseOptionsForProgram(prog, args, stderr)
}

func parseOptionsForProgram(progName string, args []string, stderr io.Writer) (options, error) {
	defaultShell := defaultShellForProgram(progName)
	o := options{
		connectTimeout:      defaultCLIConnectTimeout,
		addressFamily:       addressFamilyAny,
		escapeChar:          defaultEscapeChar,
		controlMaster:       controlMasterNo,
		serverAliveCountMax: defaultServerAliveCount,
	}
	b := &flagBindings{explicitKeys: make(map[string]bool)}
	flags := newOptionFlagSet(&o, b, defaultShell)
	if err := flags.Parse(normalizeSSHFlags(args, flags)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, writeErr := io.Copy(stderr, &b.parseOutput); writeErr != nil {
				return o, withOperation("write help", "Could not display help. Check the stderr output destination.", writeErr)
			}
			return o, flag.ErrHelp
		}
		return o, fmt.Errorf("parse flags: %w", err)
	}
	if o.showVersion {
		return o, nil
	}
	if b.requestTTY {
		return o, errors.New("-t is unsupported: WinRM does not provide a pseudo-terminal; use -T or omit -t")
	}
	if defaultShell == shellPSRP || defaultShell == shellCIM || defaultShell == shellEvents {
		b.explicitKeys["shell"] = true
	}
	recordExplicitFlags(flags, &o, b)
	if err := applyPositionalArgs(&o, flags.Args()); err != nil {
		return o, err
	}
	if err := applyConfigAndOptions(&o, b); err != nil {
		return o, err
	}
	if o.controlCommand != "" && o.host == "" && o.controlPath != "" {
		return o, nil
	}
	return finalizeParsedOptions(o)
}

func recordExplicitFlags(flags *flag.FlagSet, o *options, b *flagBindings) {
	flagToConfigKey := map[string]string{
		"host": "hostname", "l": "user", "user": "user", "p": "port", "port": "port",
		"auth": "auth", "realm": "realm", "krb-config": "krbconfig", "ccache": "ccache",
		"i": "keytab", "keytab": "keytab", "sspi": "usesspi", "password-file": "passwordfile",
		"https": "https", "ca": "cafile", "cert": "certfile", "key": "keyfile",
		"shell": "shell", "ps": "shell", "cmd": "shell", "configuration": "configurationname",
		"path": "path", "namespace": "namespace", "workdir": "workingdirectory",
		"timeout": "timeout", "b": "bindaddress", "proxy": "proxy",
		"e": "escapechar", "S": "controlpath",
	}
	flags.Visit(func(f *flag.Flag) {
		if k, ok := flagToConfigKey[f.Name]; ok {
			b.explicitKeys[k] = true
		}
	})
	if b.forceIPv4 && !b.forceIPv6 {
		o.addressFamily = addressFamilyInet
		b.explicitKeys["addressfamily"] = true
	} else if b.forceIPv6 && !b.forceIPv4 {
		o.addressFamily = addressFamilyInet6
		b.explicitKeys["addressfamily"] = true
	}
	if b.controlMast {
		o.controlMaster = controlMasterYes
		b.explicitKeys["controlmaster"] = true
	}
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
	return validateEventOptions(o)
}

func validatePSRPOptions(o *options) error {
	if (o.listCommands || o.cmdletMode) && o.shell != shellPSRP {
		return errors.New("-list-commands and -cmdlet require -shell psrp (or invoking via pssh/psrp symlink)")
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
	if o.shell != shellCmd && o.shell != shellPowerShell && o.shell != shellPSRP && o.shell != shellCIM && o.shell != shellEvents {
		return errors.New("-shell must be cmd, powershell, ps, psrp, cim, or events")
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

func isShortBoolSSHFlag(ch byte) bool {
	return strings.IndexByte("Ttvnq46MNGV", ch) >= 0
}

func isShortValueSSHFlag(ch byte) bool {
	return strings.IndexByte("lpFoibeESO", ch) >= 0
}

func expandShortSSHFlag(args []string, index int) ([]string, int, bool) {
	arg := args[index]
	if len(arg) <= 2 || arg[1] == '-' {
		return nil, 0, false
	}
	short := arg[1:]
	var expanded []string
	for len(short) > 0 && isShortBoolSSHFlag(short[0]) {
		expanded = append(expanded, "-"+short[:1])
		short = short[1:]
	}
	if len(short) > 0 && isShortValueSSHFlag(short[0]) {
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
	client, err := newClient(resolved, func() (string, error) {
		return promptPassword(ctx, stdin, stderr)
	})
	if err != nil {
		return exitCodeGeneral, withOperation("configure client", "Could not configure the client. Check the authentication, credentials, and TLS or Kerberos settings in Details.", err)
	}
	code, sessionErr := dispatchClientSession(ctx, client, resolved, socketPath, stdin, stdout, stderr, interrupts)
	closeErr := withOperation("close client", "Client cleanup failed. The remote session may need administrator attention.", client.Close())
	return code, errors.Join(sessionErr, closeErr)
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

func runClientShell(ctx context.Context, client *winrm.Client, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	switch o.shell {
	case shellPSRP:
		return runClientPSRP(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellCIM:
		return runClientCIM(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellEvents:
		return runClientEvents(ctx, client, o, stdout, interrupts)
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
