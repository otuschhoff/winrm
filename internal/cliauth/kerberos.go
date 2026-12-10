package cliauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	adkerberos "github.com/otuschhoff/adbind/ad/kerberos"
	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

const ccacheDiscoveryTimeout = 5 * time.Second

// KerberosDiscoveryOptions controls ambient or explicit FILE ccache discovery
// via github.com/otuschhoff/adbind/ad/kerberos.
type KerberosDiscoveryOptions struct {
	// CCacheOverride is an optional explicit FILE ccache path (with or without
	// a "FILE:" prefix). When empty, ad/kerberos inspects KRB5CCNAME and the
	// platform default cache location (e.g. /tmp/krb5cc_<euid>).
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
	Source     adkerberos.CCacheResolutionSource
	Principal  string
	Realm      string
}

// ResolveCCachePath resolves a FILE ccache path (stripping any "FILE:" prefix)
// using ad/kerberos.ResolveFileCCacheDetailed.
func ResolveCCachePath(override string) (adkerberos.CCacheResolution, error) {
	res, err := adkerberos.ResolveFileCCacheDetailed(override)
	if err != nil {
		return res, fmt.Errorf("resolve Kerberos FILE ccache: %w", err)
	}
	return res, nil
}

// DiscoverKerberosCCache locates and validates a Kerberos FILE ccache using
// ad/kerberos. When CCacheOverride is empty and no usable matching ccache is
// available, it returns Found=false and a nil error so callers can fall back to
// interactive password prompting. When CCacheOverride is non-empty, validation
// errors are returned directly.
func DiscoverKerberosCCache(ctx context.Context, opts KerberosDiscoveryOptions) (KerberosDiscoveryResult, error) {
	explicit := strings.TrimSpace(opts.CCacheOverride) != ""
	res, err := adkerberos.ResolveFileCCacheDetailed(opts.CCacheOverride)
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

	identity, acquireErr := validateCCacheIdentity(ctx, res.Path, opts.Principal, opts.Realm)
	if acquireErr != nil {
		if explicit {
			return KerberosDiscoveryResult{}, acquireErr
		}
		return KerberosDiscoveryResult{}, nil
	}
	return KerberosDiscoveryResult{
		Found:      true,
		CCachePath: res.Path,
		Source:     res.Source,
		Principal:  identity.Principal,
		Realm:      identity.Realm,
	}, nil
}

func validateCCacheIdentity(ctx context.Context, ccachePath, principal, realm string) (adkerberos.Identity, error) {
	// ad/kerberos requires a realm whenever Principal is non-empty. When the
	// caller only passed a bare username (e.g. "ot" from ot@host) with no
	// explicit realm, acquire the ccache identity first and verify the username
	// match directly.
	reqPrincipal := principal
	bareUser := ""
	if principal != "" && !strings.Contains(principal, "@") && realm == "" {
		reqPrincipal = ""
		bareUser = principal
	}

	creds, err := adkerberos.New(adkerberos.Options{
		Source:    adkerberos.SourceCCache,
		CCache:    ccachePath,
		Principal: reqPrincipal,
		Realm:     realm,
		KDCProvider: adkerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return nil, errors.New("KDC lookup not required for local ccache validation")
		}),
	})
	if err != nil {
		return adkerberos.Identity{}, fmt.Errorf("configure Kerberos ccache %q: %w", ccachePath, err)
	}
	acquireCtx, cancel := context.WithTimeout(ctx, ccacheDiscoveryTimeout)
	defer cancel()
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx), ccacheDiscoveryTimeout)
		_ = creds.Close(closeCtx)
		closeCancel()
	}()

	lease, err := creds.Acquire(acquireCtx)
	if err != nil {
		return adkerberos.Identity{}, fmt.Errorf("acquire Kerberos ccache %q: %w", ccachePath, err)
	}
	defer lease.Release()

	identity, err := lease.Identity()
	if err != nil {
		return adkerberos.Identity{}, fmt.Errorf("read Kerberos ccache identity: %w", err)
	}
	if bareUser != "" {
		idUser, _, _ := strings.Cut(identity.Principal, "@")
		if !strings.EqualFold(idUser, bareUser) {
			return adkerberos.Identity{}, fmt.Errorf("ccache principal %q does not match requested user %q", identity.Principal, bareUser)
		}
	}
	return identity, nil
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
