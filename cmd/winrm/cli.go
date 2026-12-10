package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const rootUsageTemplate = `Usage: {{.UseLine}}
       winrm [options] --host host [--command command]

Options must precede the destination. WinRM does not provide a PTY or port forwarding.
{{if .HasAvailableSubCommands}}
Available Commands:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}
{{end}}{{if .HasAvailableLocalFlags}}
Flags:
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Global Flags:
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableSubCommands}}

Use "{{.CommandPath}} [command] --help" for more information about a command.{{end}}
`

type shellToggleValue struct {
	target       *string
	enabledMode  string
	disabledMode string
}

func (v *shellToggleValue) String() string {
	if v == nil || v.target == nil {
		return "false"
	}
	return strconv.FormatBool(*v.target == v.enabledMode)
}

func (v *shellToggleValue) Set(value string) error {
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return fmt.Errorf("parse shell flag value: %w", err)
	}
	if enabled {
		*v.target = v.enabledMode
	} else {
		*v.target = v.disabledMode
	}
	return nil
}

func (v *shellToggleValue) Type() string { return "bool" }

type flagBindings struct {
	requestTTY   bool
	disableTTY   bool
	forceIPv4    bool
	forceIPv6    bool
	controlMast  bool
	batchFlag    bool
	scpLimit     int
	optionSpecs  []string
	envSpecs     []string
	paramSpecs   []string
	keySpecs     []string
	explicitKeys map[string]bool
	helpShown    bool
	helpWriteErr error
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
	case "pscp", "wincp", "winrm-scp":
		return shellSCP
	default:
		return shellPowerShell
	}
}

func defaultOptions() options {
	return options{
		connectTimeout:      defaultCLIConnectTimeout,
		addressFamily:       addressFamilyAny,
		escapeChar:          defaultEscapeChar,
		controlMaster:       controlMasterNo,
		serverAliveCountMax: defaultServerAliveCount,
	}
}

func newRootCommand(progName string, o *options, b *flagBindings, runFn func(cmd *cobra.Command, args []string) error) *cobra.Command {
	defaultShell := defaultShellForProgram(progName)
	useLine := "winrm [options] [user@]host [command [argument ...]]"
	if defaultShell == shellSCP {
		useLine = "pscp [options] source ... target"
	}
	cmd := &cobra.Command{
		Use:           useLine,
		Short:         "Run commands, PowerShell (PSRP), file copy (pscp), CIM/WMI, and Event Log streams over WinRM",
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          runFn,
	}
	cmd.SetUsageTemplate(rootUsageTemplate)
	cmd.SetHelpFunc(func(c *cobra.Command, _ []string) {
		b.helpShown = true
		if _, err := io.WriteString(c.ErrOrStderr(), c.UsageString()); err != nil {
			b.helpWriteErr = err
		}
	})

	flags := cmd.Flags()
	flags.SetInterspersed(false)
	registerCoreFlags(flags, o, b, defaultShell)
	registerEventFlags(flags, o)
	registerAuthAndNetFlags(flags, o, b)
	registerSessionAndControlFlags(flags, o, b)
	registerFlagCompletions(cmd)
	cmd.InitDefaultHelpFlag()
	return cmd
}

func registerEventFlags(flags *pflag.FlagSet, o *options) {
	flags.StringVar(&o.eventChannel, "channel", "", "Windows Event Log channel (default System, requires --shell events or winev)")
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

func registerCoreFlags(flags *pflag.FlagSet, o *options, b *flagBindings, defaultShell string) {
	flags.StringVar(&o.host, "host", "", "destination hostname (legacy alternative to [user@]host)")
	if defaultShell == shellSCP {
		flags.StringVar(&o.user, "user", "", "login username; accepts user@REALM (defaults to destination user or local username)")
		flags.IntVarP(&o.port, "port", "P", 0, "WinRM port (default 5985, or 5986 with --https)")
		flags.BoolVarP(&o.scpPreserve, "preserve", "p", false, "preserve modification times of copied files (scp -p)")
		flags.IntVarP(&b.scpLimit, "limit", "l", 0, "bandwidth limit in Kbit/s (accepted for scp compatibility)")
	} else {
		flags.StringVarP(&o.user, "user", "l", "", "login username; accepts user@REALM (defaults to destination user or local username)")
		flags.IntVarP(&o.port, "port", "p", 0, "WinRM port (default 5985, or 5986 with --https)")
		flags.BoolVar(&o.scpPreserve, "preserve", false, "preserve modification times of copied files (requires --shell scp or pscp)")
	}
	flags.BoolVarP(&o.scpRecursive, "recursive", "r", false, "recursively copy entire directories (requires --shell scp or pscp)")
	flags.BoolVarP(&b.batchFlag, "batch", "B", false, "batch mode (disables interactive password prompts; scp -B)")
	flags.BoolVarP(&o.scpCompress, "compress", "C", false, "enable compression (accepted as no-op for scp compatibility)")
	flags.BoolVarP(&b.disableTTY, "disable-tty", "T", false, "disable pseudo-terminal allocation (WinRM always runs without a PTY)")
	flags.BoolVarP(&b.requestTTY, "request-tty", "t", false, "request a pseudo-terminal (unsupported by WinRM)")
	flags.StringVar(&o.shell, "shell", defaultShell, "shell mode: powershell, ps (alias), psrp, cim, events, scp, or cmd")
	flags.StringVar(&o.configuration, "configuration", "", "PSRP session configuration name (e.g. Microsoft.PowerShell, Microsoft.Exchange, or JEA endpoint)")
	flags.StringVar(&o.path, "path", "", "WinRM HTTP endpoint path (default /wsman, e.g. /PowerShell for Exchange)")
	flags.BoolVar(&o.listCommands, "list-commands", false, "list remote commands via PSRP GetCommandMetadata (requires --shell psrp)")
	flags.BoolVar(&o.cmdletMode, "cmdlet", false, "invoke command as a structured PSRP cmdlet instead of a script (for JEA NoLanguage endpoints)")
	flags.BoolVar(&o.psrpListSessions, "list-sessions", false, "list active and disconnected remote WS-Man/PSRP sessions (requires --shell psrp)")
	flags.BoolVar(&o.psrpDisconnect, "disconnect", false, "disconnect PSRP session on exit instead of deleting it (prints ShellId)")
	flags.StringVar(&o.psrpReconnect, "reconnect", "", "reconnect to a disconnected PSRP session by ShellId (requires --shell psrp)")
	flags.DurationVar(&o.psrpDisconnectIdle, "disconnect-idle", 0, "idle timeout to request when disconnecting a PSRP session (e.g. 2h)")
	flags.StringArrayVar(&b.paramSpecs, "param", nil, "parameter NAME=VALUE for PSRP --cmdlet or CIM --op invoke (repeatable)")
	flags.BoolVar(&o.rawOutput, "raw", false, "disable automatic Out-String formatting for PSRP scripts")
	flags.StringVar(&o.cimNamespace, "namespace", "", "CIM/WMI namespace (default root/cimv2, requires --shell cim or cimsh)")
	flags.StringVar(&o.cimOp, "op", "", "CIM operation: query, enumerate, get, invoke, dsc-test, or dsc-status")
	flags.StringVar(&o.cimClass, "class", "", "CIM class name (for --op enumerate, get, invoke)")
	flags.StringVar(&o.cimMethod, "method", "", "CIM method name (for --op invoke)")
	flags.StringArrayVar(&b.keySpecs, "key-selector", nil, "CIM instance key selector KEY=VALUE (repeatable, for --op get or invoke)")
	flags.StringVar(&o.cimFormat, "format", "", "output format: json or text (cim); text, json, or xml (events)")

	psFlag := flags.VarPF(&shellToggleValue{target: &o.shell, enabledMode: shellPowerShell, disabledMode: shellCmd}, "ps", "", "use PowerShell mode (default)")
	psFlag.NoOptDefVal = "true"
	cmdFlag := flags.VarPF(&shellToggleValue{target: &o.shell, enabledMode: shellCmd, disabledMode: shellPowerShell}, "cmd", "", "use legacy cmd.exe mode (shortcut for --shell cmd)")
	cmdFlag.NoOptDefVal = "true"

	flags.StringVar(&o.command, "command", "", "run one command instead of an interactive shell")
	flags.StringVar(&o.workDir, "workdir", "", "initial remote working directory")
	flags.StringArrayVar(&b.envSpecs, "env", nil, "set remote environment variable KEY=VALUE (repeatable)")
	flags.StringVarP(&o.configFile, "config", "F", "", "configuration file (default ~/.winrm/config, or none to disable)")
	flags.StringArrayVarP(&b.optionSpecs, "option", "o", nil, "set configuration option Key=Value (repeatable)")
	flags.BoolVarP(&o.showConfig, "print-config", "G", false, "print effective resolved configuration and exit")
	flags.BoolVarP(&o.showVersion, "version", "V", false, "print client version and exit")
}

func registerAuthAndNetFlags(flags *pflag.FlagSet, o *options, b *flagBindings) {
	flags.StringVar(&o.auth, "auth", authKerberos, "authentication: kerberos, basic (requires HTTPS), or cert (requires HTTPS)")
	flags.StringVar(&o.realm, "realm", "", "Kerberos realm (defaults to user realm or krb5.conf)")
	flags.StringVar(&o.krbConfig, "krb-config", "/etc/krb5.conf", "Kerberos configuration file")
	flags.StringVar(&o.ccache, "ccache", "", "Kerberos FILE credential cache instead of a password")
	flags.StringVarP(&o.keytab, "keytab", "i", "", "Kerberos keytab file for authentication")
	flags.BoolVar(&o.useSSPI, "sspi", false, "use current Windows user SSPI Kerberos credentials (Windows only)")
	flags.StringVar(&o.passwordFile, "password-file", "", "password file (otherwise use WINRM_PASSWORD or prompt)")
	flags.BoolVar(&o.https, "https", false, "use certificate-verified HTTPS")
	flags.StringVar(&o.caFile, "ca", "", "PEM CA certificate for HTTPS")
	flags.StringVar(&o.certFile, "cert", "", "PEM client certificate for HTTPS mutual authentication (--auth cert)")
	flags.StringVar(&o.keyFile, "key", "", "PEM client private key for HTTPS mutual authentication (--auth cert)")
	flags.DurationVar(&o.timeout, "timeout", defaultCLIRequestTimeout, "timeout per HTTP request (not total session duration)")
	flags.BoolVarP(&b.forceIPv4, "ipv4", "4", false, "force IPv4 addresses only")
	flags.BoolVarP(&b.forceIPv6, "ipv6", "6", false, "force IPv6 addresses only")
	flags.StringVarP(&o.bindAddress, "bind-address", "b", "", "local source IP address to bind")
	flags.StringVar(&o.proxyURL, "proxy", "", "HTTP/HTTPS proxy URL")
}

func registerSessionAndControlFlags(flags *pflag.FlagSet, o *options, b *flagBindings) {
	flags.CountVarP(&o.verbosity, "verbose", "v", "increase debug verbosity (-v redacted HTTP, -vv raw HTTP)")
	flags.BoolVarP(&o.quiet, "quiet", "q", false, "quiet mode (suppress non-fatal diagnostic warnings)")
	flags.StringVarP(&o.logFile, "log-file", "E", "", "append debug logs to file instead of stderr")
	flags.BoolVarP(&o.redirectNull, "redirect-null", "n", false, "redirect stdin from /dev/null")
	flags.StringVarP(&o.escapeChar, "escape-char", "e", defaultEscapeChar, "escape character for interactive sessions (or none)")
	flags.BoolVarP(&b.controlMast, "control-master", "M", false, "place client into ControlMaster mode for connection sharing")
	flags.StringVarP(&o.controlPath, "control-path", "S", "", "Unix domain socket path for ControlMaster connection sharing")
	flags.StringVarP(&o.controlCommand, "control-command", "O", "", "control an active ControlMaster process: check, exit, or stop")
	flags.BoolVarP(&o.noCommand, "no-command", "N", false, "do not execute a remote command (valid with -M)")
}

func registerFlagCompletions(cmd *cobra.Command) {
	staticCompletions := map[string][]string{
		"shell":           {shellPowerShell, shellPSAlias, shellPSRP, shellCIM, shellEvents, shellSCP, shellCmd},
		"auth":            {authKerberos, authBasic, authCert},
		"op":              {"query", "enumerate", "get", "invoke", "dsc-test", "dsc-status"},
		"format":          {"text", "json", "xml"},
		"content-format":  {"RenderedText", "Events"},
		"control-command": {"check", "exit", "stop"},
	}
	for name, values := range staticCompletions {
		choices := values
		_ = cmd.RegisterFlagCompletionFunc(name, func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
			return choices, cobra.ShellCompDirectiveNoFileComp
		})
	}
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	prog := "winrm"
	if len(os.Args) > 0 {
		prog = os.Args[0]
	}
	return parseOptionsForProgram(prog, args, stderr)
}

func parseOptionsForProgram(progName string, args []string, stderr io.Writer) (options, error) {
	o := defaultOptions()
	b := &flagBindings{explicitKeys: make(map[string]bool)}
	defaultShell := defaultShellForProgram(progName)
	var parsed options
	cmd := newRootCommand(progName, &o, b, func(c *cobra.Command, positional []string) error {
		var err error
		parsed, err = resolveCommandOptions(c.Flags(), positional, o, b, defaultShell)
		return err
	})
	cmd.SetOut(stderr)
	cmd.SetErr(stderr)
	cmd.SetArgs(normalizeLegacyFlags(args, cmd.Flags()))
	if err := cmd.Execute(); err != nil {
		return o, fmt.Errorf("parse flags: %w", err)
	}
	if b.helpShown {
		if b.helpWriteErr != nil {
			return o, withOperation("write help", "Could not display help. Check the stderr output destination.", b.helpWriteErr)
		}
		return o, pflag.ErrHelp
	}
	return parsed, nil
}

func resolveCommandOptions(flags *pflag.FlagSet, positional []string, o options, b *flagBindings, defaultShell string) (options, error) {
	if o.showVersion {
		return o, nil
	}
	if b.requestTTY {
		return o, errors.New("-t is unsupported: WinRM does not provide a pseudo-terminal; use -T or omit -t")
	}
	if defaultShell == shellPSRP || defaultShell == shellCIM || defaultShell == shellEvents || defaultShell == shellSCP {
		b.explicitKeys["shell"] = true
	}
	recordExplicitFlags(flags, &o, b)
	if o.shell == shellSCP {
		if err := applySCPPositionalArgs(&o, positional); err != nil {
			return o, err
		}
	} else if err := applyPositionalArgs(&o, positional); err != nil {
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

func recordExplicitFlags(flags *pflag.FlagSet, o *options, b *flagBindings) {
	flagToConfigKey := map[string]string{
		"host": "hostname", "user": "user", "port": "port",
		"auth": "auth", "realm": "realm", "krb-config": "krbconfig", "ccache": "ccache",
		"keytab": "keytab", "sspi": "usesspi", "password-file": "passwordfile",
		"https": "https", "ca": "cafile", "cert": "certfile", "key": "keyfile",
		"shell": "shell", "ps": "shell", "cmd": "shell", "configuration": "configurationname",
		"path": "path", "namespace": "namespace", "workdir": "workingdirectory",
		"timeout": "timeout", "bind-address": "bindaddress", "proxy": "proxy",
		"escape-char": "escapechar", "control-path": "controlpath",
	}
	flags.Visit(func(f *pflag.Flag) {
		if k, ok := flagToConfigKey[f.Name]; ok {
			b.explicitKeys[k] = true
		}
	})
	if b.batchFlag {
		o.batchMode = true
		b.explicitKeys["batchmode"] = true
	}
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

// normalizeLegacyFlags rewrites single-dash long flags (e.g. -host, -https,
// -help, -ps=false) to POSIX double-dash form before handing args to pflag,
// stopping at "--" or the first positional argument so remote command flags
// are never modified.
func normalizeLegacyFlags(args []string, flags *pflag.FlagSet) []string {
	normalized := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			return append(normalized, args[i:]...)
		}
		rewritten, consumesNext := normalizeFlagToken(arg, flags)
		normalized = append(normalized, rewritten)
		if consumesNext && i+1 < len(args) {
			i++
			normalized = append(normalized, args[i])
		}
	}
	return normalized
}

func normalizeFlagToken(arg string, flags *pflag.FlagSet) (string, bool) {
	if strings.HasPrefix(arg, "--") {
		return arg, longFlagConsumesNext(arg[2:], flags)
	}
	body := arg[1:]
	name, _, hasEq := strings.Cut(body, "=")
	if len(name) > 1 {
		if f := flags.Lookup(name); f != nil {
			return "--" + body, !hasEq && f.NoOptDefVal == ""
		}
	}
	return arg, shortClusterConsumesNext(body, flags)
}

func longFlagConsumesNext(body string, flags *pflag.FlagSet) bool {
	name, _, hasEq := strings.Cut(body, "=")
	if hasEq {
		return false
	}
	f := flags.Lookup(name)
	return f != nil && f.NoOptDefVal == ""
}

func shortClusterConsumesNext(cluster string, flags *pflag.FlagSet) bool {
	for idx := 0; idx < len(cluster); idx++ {
		f := flags.ShorthandLookup(cluster[idx : idx+1])
		if f == nil {
			return false
		}
		if f.NoOptDefVal == "" {
			return idx == len(cluster)-1
		}
	}
	return false
}
