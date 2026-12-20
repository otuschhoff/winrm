package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"golang.org/x/term"

	"github.com/otuschhoff/winrm/internal/cliauth"
)

var (
	errPasswordPromptUnavailable = errors.New("password prompt requires terminal stdin; provide -password-file or WINRM_PASSWORD, or use -ccache")
	errBatchModeNoPassword       = errors.New("BatchMode is enabled and no non-interactive credential was provided")
	errEmptyPassword             = errors.New("password must not be empty")
)

func resolvePassword(o options, prompt func() (string, error)) (string, error) {
	if o.ccache != "" || o.keytab != "" || o.useSSPI || o.auth == authCert {
		return "", nil
	}
	password := os.Getenv("WINRM_PASSWORD")
	if o.passwordFile != "" {
		data, err := os.ReadFile(o.passwordFile)
		if err != nil {
			return "", withOperation("read password file", "Could not read the password file. Check the -password-file path and file permissions.", err)
		}
		password = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	}
	if password == "" {
		if o.batchMode {
			return "", errBatchModeNoPassword
		}
		var err error
		password, err = prompt()
		if err != nil {
			return "", withOperation("read password", "Could not read a password. Check terminal input or supply -password-file, WINRM_PASSWORD, or -ccache.", err)
		}
		if password == "" {
			return "", errEmptyPassword
		}
	}
	return password, nil
}

func promptPassword(ctx context.Context, stdin io.ReadCloser, stderr io.Writer) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	input, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(input.Fd())) {
		return "", errPasswordPromptUnavailable
	}
	return readTerminalSecret(ctx, input, "Password: ", stderr)
}

func readTerminalSecret(ctx context.Context, input *os.File, prompt string, stderr io.Writer) (string, error) {
	fd := int(input.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read terminal state: %w", err)
	}
	if prompt != "" {
		if _, writeErr := fmt.Fprint(stderr, prompt); writeErr != nil {
			return "", fmt.Errorf("write password prompt: %w", writeErr)
		}
	}
	type result struct {
		password []byte
		err      error
	}
	done := make(chan result, 1)
	go func() {
		password, readErr := term.ReadPassword(fd)
		done <- result{password, readErr}
	}()
	var password []byte
	select {
	case r := <-done:
		password, err = r.password, r.err
	case <-ctx.Done():
		// ReadPassword may still be blocked when the process exits.
		err = errors.Join(ctx.Err(), term.Restore(fd, state))
	}
	_, newlineErr := fmt.Fprintln(stderr)
	if err = errors.Join(err, newlineErr); err != nil {
		clear(password)
		return "", err
	}
	secret := string(password)
	clear(password)
	return secret, nil
}

func promptPasswordForOptions(ctx context.Context, o options, stdin io.ReadCloser, stderr io.Writer) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	input, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(input.Fd())) {
		return "", errPasswordPromptUnavailable
	}
	if o.auth != authKerberos {
		return promptPassword(ctx, stdin, stderr)
	}
	req := buildKerberosPromptRequest(o)
	_, secret, err := cliauth.PromptKerberosPassword(ctx, req)
	if err != nil {
		return "", fmt.Errorf("read Kerberos password: %w", err)
	}
	return secret, nil
}

func buildKerberosPromptRequest(o options) adprompt.PasswordRequest {
	username, realm, err := resolveKerberosPrincipalAndRealm(o)
	if err != nil {
		var inlineRealm string
		var hasAt bool
		username, inlineRealm, hasAt = strings.Cut(o.user, "@")
		realm = o.realm
		if hasAt && inlineRealm != "" {
			realm = inlineRealm
		}
	}
	req := adprompt.PasswordRequest{
		Realm:                 realm,
		DefaultUsername:       username,
		SuppressPersistNotice: true,
	}
	if username != "" && realm != "" {
		req.ExpectedPrincipal = username + "@" + strings.ToUpper(strings.TrimSpace(realm))
	}
	return req
}
