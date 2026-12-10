package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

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

func TestCobraLongFlagsAndMixedSyntax(t *testing.T) {
	o, err := parseOptions([]string{
		"--config", "none",
		"--user", "alice",
		"--port", "5986",
		"--https",
		"--shell", "psrp",
		"--configuration", "JEA.Ops",
		"--verbose", "--verbose",
		"--quiet",
		"host.example", "Get-Service", "--Name", "WinRM",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseOptions long flags: %v", err)
	}
	if o.host != "host.example" || o.user != "alice" || o.port != 5986 || !o.https {
		t.Fatalf("unexpected target options: %+v", o)
	}
	if o.shell != shellPSRP || o.configuration != "JEA.Ops" || o.verbosity != 2 || !o.quiet {
		t.Fatalf("unexpected shell/verbosity options: %+v", o)
	}
	if o.command != "Get-Service --Name WinRM" {
		t.Fatalf("remote command flags were altered: %q", o.command)
	}

	// Short cluster with separate value argument (-Tp 1234) and legacy single-dash long flags.
	o2, err := parseOptions([]string{"-F", "none", "-Tp", "1234", "-https", "-user=bob", "win.example"}, io.Discard)
	if err != nil {
		t.Fatalf("parseOptions mixed short/legacy: %v", err)
	}
	if o2.port != 1234 || !o2.https || o2.user != "bob" || o2.host != "win.example" {
		t.Fatalf("unexpected mixed options: %+v", o2)
	}
}

func TestCobraCompletionSubcommand(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, err := run(
				context.Background(),
				[]string{"completion", shell},
				io.NopCloser(strings.NewReader("")),
				&stdout,
				&stderr,
			)
			if code != 0 || err != nil {
				t.Fatalf("completion %s failed: code=%d err=%v stderr=%q", shell, code, err, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatalf("completion %s produced empty stdout", shell)
			}
		})
	}
}

func TestCobraFlagCompletions(t *testing.T) {
	for _, tc := range []struct {
		flagName string
		want     string
	}{
		{"--shell", "psrp"},
		{"--auth", "kerberos"},
		{"--op", "enumerate"},
		{"--format", "json"},
		{"--content-format", "RenderedText"},
		{"--control-command", "check"},
	} {
		t.Run(tc.flagName, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, err := run(
				context.Background(),
				[]string{"__complete", tc.flagName, ""},
				io.NopCloser(strings.NewReader("")),
				&stdout,
				&stderr,
			)
			if code != 0 || err != nil {
				t.Fatalf("__complete %s failed: code=%d err=%v stderr=%q", tc.flagName, code, err, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.want) {
				t.Fatalf("__complete %s stdout=%q missing %q", tc.flagName, stdout.String(), tc.want)
			}
		})
	}
}

func TestShellToggleValueString(t *testing.T) {
	var nilVal *shellToggleValue
	if nilVal.String() != "false" {
		t.Fatalf("nil shellToggleValue.String() = %q", nilVal.String())
	}
	mode := shellPowerShell
	v := &shellToggleValue{target: &mode, enabledMode: shellPowerShell, disabledMode: shellCmd}
	if v.String() != "true" || v.Type() != "bool" {
		t.Fatalf("unexpected String/Type: %q / %q", v.String(), v.Type())
	}
}

func TestKerberosPromptRequestAndErrorSummaries(t *testing.T) {
	req := buildKerberosPromptRequest(options{
		user:  "ot@eu.socionext.com",
		auth:  authKerberos,
		realm: "",
	})
	if req.ExpectedPrincipal != "ot@EU.SOCIONEXT.COM" || req.Realm != "eu.socionext.com" || !req.SuppressPersistNotice {
		t.Fatalf("unexpected prompt request: %+v", req)
	}

	// Explicit FILE: prefix is stripped by resolveAmbientKerberosCredentials.
	o := options{auth: authKerberos, ccache: "FILE:/tmp/krb5cc_12345"}
	if err := resolveAmbientKerberosCredentials(context.Background(), &o); err != nil {
		t.Fatalf("resolveAmbientKerberosCredentials(FILE:): %v", err)
	}
	if o.ccache != "/tmp/krb5cc_12345" {
		t.Fatalf("expected stripped FILE: path, got %q", o.ccache)
	}

	// Prompt sentinel errors map to clean CLI summaries.
	for _, tc := range []struct {
		err  error
		want string
	}{
		{adprompt.ErrNoTerminal, "interactive terminal"},
		{adprompt.ErrEmptyPassword, "No password was entered"},
		{adprompt.ErrInvalidUsername, "Kerberos username is invalid"},
	} {
		if got := formatCLIError(tc.err); !strings.Contains(got, tc.want) {
			t.Fatalf("formatCLIError(%v) = %q, want substring %q", tc.err, got, tc.want)
		}
	}
}
