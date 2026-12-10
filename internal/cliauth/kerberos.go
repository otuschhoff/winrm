package cliauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

// KerberosDiscoveryOptions controls ambient or explicit FILE ccache discovery
// via github.com/otuschhoff/gokrb5/v9/credentials.
type KerberosDiscoveryOptions struct {
	// CCacheOverride is an optional explicit FILE ccache path (with or without
	// a "FILE:" prefix). When empty, gokrb5 inspects KRB5CCNAME, krb5.conf,
	// and the platform default cache location (e.g. /tmp/krb5cc_<euid>).
	CCacheOverride string
	// Principal optionally constrains discovery to a matching username or
	// user@REALM principal. Leave empty to accept any valid principal in cache.
	Principal string
	// Realm optionally constrains discovery to a specific Kerberos realm.
	Realm string
}

// KerberosDiscoveryResult reports a resolved and validated FILE ccache.
type KerberosDiscoveryResult struct {
	Found      bool
	CCachePath string
	Source     credentials.CCacheSource
	Principal  string
	Realm      string
}

// ResolveCCachePath resolves a FILE ccache path (stripping any "FILE:" prefix)
// using credentials.ResolveDefaultCCache.
func ResolveCCachePath(override string) (credentials.DefaultCCacheResolution, error) {
	res, err := credentials.ResolveDefaultCCache(credentials.WithCCacheOverride(override))
	if err != nil {
		return res, fmt.Errorf("resolve Kerberos FILE ccache: %w", err)
	}
	return res, nil
}

// DiscoverKerberosCCache locates and validates a Kerberos FILE ccache using
// gokrb5/v9/credentials. When CCacheOverride is empty and no usable matching
// ccache is available, it returns Found=false and a nil error so callers can
// fall back to interactive password prompting. When CCacheOverride is
// non-empty, validation errors are returned directly.
func DiscoverKerberosCCache(_ context.Context, opts KerberosDiscoveryOptions) (KerberosDiscoveryResult, error) {
	explicit := strings.TrimSpace(opts.CCacheOverride) != ""
	res, err := credentials.ResolveDefaultCCache(credentials.WithCCacheOverride(opts.CCacheOverride))
	if err != nil {
		if explicit {
			return KerberosDiscoveryResult{}, fmt.Errorf("resolve Kerberos ccache %q: %w", opts.CCacheOverride, err)
		}
		return KerberosDiscoveryResult{}, nil
	}
	if res.Path == "" {
		return KerberosDiscoveryResult{}, nil
	}
	if _, statErr := os.Stat(res.Path); statErr != nil {
		if explicit {
			return KerberosDiscoveryResult{}, fmt.Errorf("stat Kerberos ccache %q: %w", res.Path, statErr)
		}
		return KerberosDiscoveryResult{}, nil
	}

	inspectOpts := []credentials.InspectOption{
		credentials.InspectRequireValidTGT(true),
		credentials.InspectWithAESOnly(),
	}
	if opts.Principal != "" {
		inspectOpts = append(inspectOpts, credentials.InspectWithUsername(opts.Principal))
	}
	if opts.Realm != "" {
		inspectOpts = append(inspectOpts, credentials.InspectWithRealm(opts.Realm))
	}
	info, inspectErr := credentials.InspectCCache(res.Path, inspectOpts...)
	if inspectErr != nil {
		if explicit {
			return KerberosDiscoveryResult{}, fmt.Errorf("inspect Kerberos ccache %q: %w", res.Path, inspectErr)
		}
		return KerberosDiscoveryResult{}, nil
	}
	principal := info.Principal.PrincipalNameString()
	if info.Realm != "" {
		principal += "@" + info.Realm
	}
	return KerberosDiscoveryResult{
		Found:      true,
		CCachePath: res.Path,
		Source:     res.Source,
		Principal:  principal,
		Realm:      info.Realm,
	}, nil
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
