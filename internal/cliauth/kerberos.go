package cliauth

import (
	"context"
	"errors"
	"fmt"

	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/gokrb5/v9/credentials"

	"github.com/otuschhoff/winrm"
)

// KerberosDiscoveryOptions aliases winrm.KerberosCCacheOptions.
type KerberosDiscoveryOptions = winrm.KerberosCCacheOptions

// KerberosDiscoveryResult aliases winrm.KerberosCCacheResult.
type KerberosDiscoveryResult = winrm.KerberosCCacheResult

// ResolveCCachePath delegates to winrm.ResolveKerberosCCachePath.
func ResolveCCachePath(override string) (credentials.DefaultCCacheResolution, error) {
	res, err := winrm.ResolveKerberosCCachePath(override)
	if err != nil {
		return res, fmt.Errorf("resolve Kerberos ccache path: %w", err)
	}
	return res, nil
}

// DiscoverKerberosCCache delegates to winrm.DiscoverKerberosCCache.
func DiscoverKerberosCCache(ctx context.Context, opts KerberosDiscoveryOptions) (KerberosDiscoveryResult, error) {
	res, err := winrm.DiscoverKerberosCCache(ctx, opts)
	if err != nil {
		return res, fmt.Errorf("discover Kerberos ccache: %w", err)
	}
	return res, nil
}

// PromptKerberosPassword prompts for a Kerberos password on the controlling
// terminal via ad/kerberos/prompt, zeroing the returned password byte slice
// before returning.
func PromptKerberosPassword(ctx context.Context, req adprompt.PasswordRequest) (string, string, error) {
	principal, secret, err := adprompt.Password(ctx, req)
	defer clear(secret)
	if err != nil {
		return "", "", fmt.Errorf("prompt Kerberos password: %w", err)
	}
	return principal, string(secret), nil
}

// PromptKerberosPasswordWithTerminal prompts for a Kerberos password using an
// injected ad/kerberos/prompt.Terminal (primarily for deterministic testing).
func PromptKerberosPasswordWithTerminal(ctx context.Context, terminal adprompt.Terminal, req adprompt.PasswordRequest) (string, string, error) {
	principal, secret, err := adprompt.PasswordWithTerminal(ctx, terminal, req)
	defer clear(secret)
	if err != nil {
		return "", "", fmt.Errorf("prompt Kerberos password: %w", err)
	}
	return principal, string(secret), nil
}

// IsPromptNoTerminal reports whether err indicates an unavailable interactive terminal.
func IsPromptNoTerminal(err error) bool {
	return errors.Is(err, adprompt.ErrNoTerminal)
}

// IsPromptEmptyPassword reports whether err indicates an empty password submission.
func IsPromptEmptyPassword(err error) bool {
	return errors.Is(err, adprompt.ErrEmptyPassword)
}

// IsPromptInvalidUsername reports whether err indicates an invalid Kerberos username.
func IsPromptInvalidUsername(err error) bool {
	return errors.Is(err, adprompt.ErrInvalidUsername)
}
