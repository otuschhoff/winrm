package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/user"
	"strings"
	"time"

	"github.com/otuschhoff/winrm/eventing"
)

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
