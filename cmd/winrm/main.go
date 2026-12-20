package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/winrm"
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
	signalChannelBuffer       = 2
)

// version is overridable at build time via -ldflags "-X main.version=...".
var version = "0.5.14"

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
	if socketPath != "" && o.controlMaster != controlMasterYes && controlSocketAvailable(ctx, socketPath) {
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

func runClientShell(ctx context.Context, client *winrm.Client, o options, stdin io.ReadCloser, stdout, stderr io.Writer, interrupts *interruptHandler) (int, error) {
	switch o.shell {
	case shellPSRP:
		return runClientPSRP(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellCIM:
		return runClientCIM(ctx, client, o, stdin, stdout, stderr, interrupts)
	case shellEvents:
		return runClientEvents(ctx, client, o, stdout, interrupts)
	case shellSCP:
		return runClientSCP(ctx, client, o, stderr)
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
		defer interrupts.push(forwardInterrupt(sessionCtx, cmd.InterruptWithContext, stderr))()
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
	signals := make(chan os.Signal, signalChannelBuffer)
	signal.Notify(signals, shutdownSignals()...)
	defer signal.Stop(signals)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case sig := <-signals:
				if isTerminateSignal(sig) {
					interrupts.rawTerm.restore()
					cancel()
					continue
				}
				go interrupts.dispatch()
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
