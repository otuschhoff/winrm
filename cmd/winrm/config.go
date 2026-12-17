// Command winrm provides a streaming SSH-like Windows Remote Management client.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type configEntry struct {
	key   string
	value string
}

type configBlock struct {
	patterns []string
	entries  []configEntry
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".winrm", "config")
}

func loadConfigFile(configPath string) ([]configBlock, error) {
	if strings.EqualFold(configPath, "none") {
		return nil, nil
	}
	explicitPath := configPath != ""
	if !explicitPath {
		configPath = defaultConfigPath()
		if configPath == "" {
			return nil, nil
		}
	}
	configPath = expandHomePath(configPath)
	info, statErr := os.Lstat(configPath)
	if statErr != nil {
		if !explicitPath && errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat config file %q: %w", configPath, statErr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config file %q must not be a symlink", configPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config file %q must be a regular file", configPath)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("config file %q has insecure permissions %04o (must not be group- or world-writable)", configPath, info.Mode().Perm())
	}
	file, err := os.Open(configPath) //nolint:gosec // Config file path is explicitly specified by the user or ~/.winrm/config.
	if err != nil {
		return nil, fmt.Errorf("open config file %q: %w", configPath, err)
	}
	blocks, parseErr := parseConfigReader(file)
	closeErr := file.Close()
	if parseErr != nil {
		return nil, errors.Join(parseErr, closeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close config file %q: %w", configPath, closeErr)
	}
	return blocks, nil
}

func parseConfigReader(r io.Reader) ([]configBlock, error) {
	scanner := bufio.NewScanner(r)
	var blocks []configBlock
	current := configBlock{patterns: []string{"*"}}
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(stripConfigComment(scanner.Text()))
		if line == "" {
			continue
		}
		key, value, ok := splitConfigKeyValue(line)
		if !ok {
			return nil, fmt.Errorf("config line %d: invalid directive %q", lineNum, line)
		}
		if strings.EqualFold(key, "include") {
			return nil, fmt.Errorf("config line %d: Include directive is not supported", lineNum)
		}
		if strings.EqualFold(key, "host") {
			if len(current.entries) > 0 {
				blocks = append(blocks, current)
			}
			current = configBlock{patterns: strings.Fields(value)}
			continue
		}
		current.entries = append(current.entries, configEntry{
			key:   strings.ToLower(key),
			value: unquoteConfigValue(value),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(current.entries) > 0 {
		blocks = append(blocks, current)
	}
	return blocks, nil
}

func stripConfigComment(line string) string {
	inQuotes := false
	for i := range len(line) {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case '#':
			if !inQuotes {
				return line[:i]
			}
		}
	}
	return line
}

func splitConfigKeyValue(line string) (string, string, bool) {
	for i := range len(line) {
		if line[i] == '=' || line[i] == ' ' || line[i] == '\t' {
			key := strings.TrimSpace(line[:i])
			rest := strings.TrimSpace(line[i+1:])
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
			if key == "" || rest == "" {
				return "", "", false
			}
			return key, rest, true
		}
	}
	return "", "", false
}

func unquoteConfigValue(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

func matchHostPatterns(host string, patterns []string) bool {
	matched := false
	for _, pat := range patterns {
		if neg, isNeg := strings.CutPrefix(pat, "!"); isNeg {
			if ok, _ := path.Match(strings.ToLower(neg), strings.ToLower(host)); ok {
				return false
			}
			continue
		}
		if ok, _ := path.Match(strings.ToLower(pat), strings.ToLower(host)); ok {
			matched = true
		}
	}
	return matched
}

func applyConfigBlocks(o *options, explicit map[string]bool, host string, blocks []configBlock) error {
	applied := make(map[string]bool)
	for _, block := range blocks {
		if !matchHostPatterns(host, block.patterns) {
			continue
		}
		if err := applyConfigBlockEntries(o, explicit, applied, block.entries); err != nil {
			return err
		}
	}
	return nil
}

func applyConfigBlockEntries(o *options, explicit, applied map[string]bool, entries []configEntry) error {
	for _, entry := range entries {
		isMulti := entry.key == "setenv" || entry.key == "sendenv"
		if !isMulti && (explicit[entry.key] || applied[entry.key]) {
			continue
		}
		if err := applyNamedOption(o, entry.key, entry.value); err != nil {
			return fmt.Errorf("config option %q: %w", entry.key, err)
		}
		applied[entry.key] = true
	}
	return nil
}

func applyCLIOptionSpecs(o *options, specs []string, explicit map[string]bool) error {
	for _, spec := range specs {
		key, value, ok := splitConfigKeyValue(spec)
		if !ok {
			return fmt.Errorf("invalid -o option %q (expected Key=Value)", spec)
		}
		lowerKey := strings.ToLower(key)
		if err := applyNamedOption(o, lowerKey, unquoteConfigValue(value)); err != nil {
			return fmt.Errorf("option %q: %w", key, err)
		}
		explicit[lowerKey] = true
	}
	return nil
}

func applyNamedOption(o *options, key, value string) error {
	if handled, err := applyCoreOption(o, key, value); handled {
		return err
	}
	if handled, err := applyAuthAndNetOption(o, key, value); handled {
		return err
	}
	if handled, err := applySessionAndControlOption(o, key, value); handled {
		return err
	}
	return fmt.Errorf("unsupported option %q", key)
}

func applyCoreOption(o *options, key, value string) (bool, error) {
	switch key {
	case "hostname":
		o.host = value
	case "user":
		o.user = value
	case "port":
		port, err := strconv.Atoi(value)
		if err != nil {
			return true, fmt.Errorf("parse port %q: %w", value, err)
		}
		o.port = port
	case "https":
		b, err := parseSSHBool(value)
		if err != nil {
			return true, err
		}
		o.https = b
	case "timeout", "requesttimeout":
		d, err := parseSSHDuration(value)
		if err != nil {
			return true, err
		}
		o.timeout = d
	case "connecttimeout":
		d, err := parseSSHDuration(value)
		if err != nil {
			return true, err
		}
		o.connectTimeout = d
	case "shell":
		o.shell = value
	case "configurationname":
		o.configuration = value
	case "path":
		o.path = value
	case "namespace":
		o.cimNamespace = value
	case "workingdirectory":
		o.workDir = value
	case "setenv":
		return true, addEnvPair(o, value)
	case "sendenv":
		applySendEnv(o, value)
	default:
		return false, nil
	}
	return true, nil
}

func applyAuthAndNetOption(o *options, key, value string) (bool, error) {
	switch key {
	case "auth":
		o.auth = strings.ToLower(value)
	case "realm":
		o.realm = value
	case "krbconfig":
		o.krbConfig = expandHomePath(value)
	case "ccache":
		o.ccache = expandHomePath(value)
	case "keytab", "identityfile":
		o.keytab = expandHomePath(value)
	case "usesspi":
		b, err := parseSSHBool(value)
		if err != nil {
			return true, err
		}
		o.useSSPI = b
	case "passwordfile":
		o.passwordFile = expandHomePath(value)
	case "cafile":
		o.caFile = expandHomePath(value)
	case "certfile":
		o.certFile = expandHomePath(value)
	case "keyfile":
		o.keyFile = expandHomePath(value)
	case "batchmode":
		b, err := parseSSHBool(value)
		if err != nil {
			return true, err
		}
		o.batchMode = b
	case "addressfamily":
		o.addressFamily = strings.ToLower(value)
	case "bindaddress":
		o.bindAddress = value
	case "proxy":
		o.proxyURL = value
	default:
		return false, nil
	}
	return true, nil
}

func applySessionAndControlOption(o *options, key, value string) (bool, error) {
	switch key {
	case "escapechar":
		o.escapeChar = value
	case "controlmaster":
		o.controlMaster = strings.ToLower(value)
	case "controlpath":
		o.controlPath = value
	case "controlpersist":
		o.controlPersist = value
	case "serveraliveinterval":
		d, err := parseSSHDuration(value)
		if err != nil {
			return true, err
		}
		o.serverAliveInterval = d
	case "serveralivecountmax":
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid ServerAliveCountMax %q", value)
		}
		o.serverAliveCountMax = n
	default:
		return false, nil
	}
	return true, nil
}

func parseSSHBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1", "on":
		return true, nil
	case "no", "false", "0", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q (use yes or no)", v)
	}
}

func parseSSHDuration(v string) (time.Duration, error) {
	trimmed := strings.TrimSpace(v)
	if secs, err := strconv.Atoi(trimmed); err == nil {
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", v, err)
	}
	return d, nil
}

func addEnvPair(o *options, raw string) error {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid environment variable %q (expected KEY=VALUE)", raw)
	}
	if o.env == nil {
		o.env = make(map[string]string)
	}
	o.env[k] = v
	return nil
}

func addPSRPParamPair(o *options, raw string) error {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid PSRP parameter %q (expected NAME=VALUE)", raw)
	}
	if o.psrpParams == nil {
		o.psrpParams = make(map[string]string)
	}
	o.psrpParams[strings.TrimSpace(k)] = v
	return nil
}

func addCIMKeyPair(o *options, raw string) error {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid CIM key selector %q (expected KEY=VALUE)", raw)
	}
	if o.cimKeys == nil {
		o.cimKeys = make(map[string]string)
	}
	o.cimKeys[strings.TrimSpace(k)] = v
	return nil
}

func applySendEnv(o *options, pattern string) {
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if matched, _ := path.Match(pattern, k); matched {
			if o.env == nil {
				o.env = make(map[string]string)
			}
			if _, exists := o.env[k]; !exists {
				o.env[k] = v
			}
		}
	}
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func expandControlPath(pattern string, o options) string {
	if pattern == "" || strings.EqualFold(pattern, "none") {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", o.host, o.port, o.user)))
	hash := hex.EncodeToString(sum[:])[:16]
	var out strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '%' && i+1 < len(pattern) {
			i++
			switch pattern[i] {
			case '%':
				out.WriteByte('%')
			case 'h':
				out.WriteString(o.host)
			case 'p':
				out.WriteString(strconv.Itoa(o.port))
			case 'r':
				out.WriteString(o.user)
			case 'C':
				out.WriteString(hash)
			default:
				out.WriteByte('%')
				out.WriteByte(pattern[i])
			}
			continue
		}
		out.WriteByte(pattern[i])
	}
	return expandHomePath(out.String())
}

func printEffectiveConfig(w io.Writer, o options) error {
	lines := []string{
		"hostname " + o.host,
		"user " + o.user,
		fmt.Sprintf("port %d", o.port),
		fmt.Sprintf("https %t", o.https),
		"auth " + o.auth,
		"realm " + o.realm,
		"krbconfig " + o.krbConfig,
		"ccache " + o.ccache,
		"keytab " + o.keytab,
		fmt.Sprintf("usesspi %t", o.useSSPI),
		"cafile " + o.caFile,
		"certfile " + o.certFile,
		"keyfile " + o.keyFile,
		"shell " + o.shell,
		"configurationname " + o.configuration,
		"path " + o.path,
		"namespace " + o.cimNamespace,
		"workingdirectory " + o.workDir,
		"timeout " + o.timeout.String(),
		"connecttimeout " + o.connectTimeout.String(),
		"addressfamily " + o.addressFamily,
		"bindaddress " + o.bindAddress,
		"proxy " + o.proxyURL,
		fmt.Sprintf("batchmode %t", o.batchMode),
		"escapechar " + o.escapeChar,
		"controlmaster " + o.controlMaster,
		"controlpath " + expandControlPath(o.controlPath, o),
		"controlpersist " + o.controlPersist,
		"serveraliveinterval " + o.serverAliveInterval.String(),
		fmt.Sprintf("serveralivecountmax %d", o.serverAliveCountMax),
	}
	if len(o.env) > 0 {
		keys := make([]string, 0, len(o.env))
		for k := range o.env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			lines = append(lines, "setenv "+k+"="+o.env[k])
		}
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return fmt.Errorf("write config output: %w", err)
		}
	}
	return nil
}
