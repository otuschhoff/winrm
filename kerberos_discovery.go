package winrm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

// KerberosCCacheOptions controls ambient or explicit FILE ccache discovery
// via github.com/otuschhoff/gokrb5/v9/credentials.
type KerberosCCacheOptions struct {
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

// KerberosCCacheResult reports a resolved and validated Kerberos FILE ccache.
type KerberosCCacheResult struct {
	Found      bool
	CCachePath string
	Source     credentials.CCacheSource
	Principal  string
	Realm      string
}

// ResolveKerberosCCachePath resolves a FILE ccache path (stripping any "FILE:"
// prefix) using credentials.ResolveDefaultCCache.
func ResolveKerberosCCachePath(override string) (credentials.DefaultCCacheResolution, error) {
	res, err := credentials.ResolveDefaultCCache(credentials.WithCCacheOverride(override))
	if err != nil {
		return res, fmt.Errorf("resolve Kerberos FILE ccache: %w", err)
	}
	return res, nil
}

// DiscoverKerberosCCache locates and validates an AES-only Kerberos FILE ccache
// containing a valid TGT. When CCacheOverride is empty and no usable matching
// ccache is available, it returns Found=false and a nil error so callers can
// fall back to other credential sources. When CCacheOverride is non-empty,
// validation errors are returned directly.
func DiscoverKerberosCCache(_ context.Context, opts KerberosCCacheOptions) (KerberosCCacheResult, error) {
	explicit := strings.TrimSpace(opts.CCacheOverride) != ""
	res, err := credentials.ResolveDefaultCCache(credentials.WithCCacheOverride(opts.CCacheOverride))
	if err != nil {
		if explicit {
			return KerberosCCacheResult{}, fmt.Errorf("resolve Kerberos ccache %q: %w", opts.CCacheOverride, err)
		}
		return KerberosCCacheResult{}, nil
	}
	if res.Path == "" {
		return KerberosCCacheResult{}, nil
	}
	if _, statErr := os.Stat(res.Path); statErr != nil {
		if explicit {
			return KerberosCCacheResult{}, fmt.Errorf("stat Kerberos ccache %q: %w", res.Path, statErr)
		}
		return KerberosCCacheResult{}, nil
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
			return KerberosCCacheResult{}, fmt.Errorf("inspect Kerberos ccache %q: %w", res.Path, inspectErr)
		}
		return KerberosCCacheResult{}, nil
	}
	principal := info.Principal.PrincipalNameString()
	if info.Realm != "" {
		principal += "@" + info.Realm
	}
	return KerberosCCacheResult{
		Found:      true,
		CCachePath: res.Path,
		Source:     res.Source,
		Principal:  principal,
		Realm:      info.Realm,
	}, nil
}

// ResolveKerberosPrincipal splits an optional inline user@REALM principal,
// validates consistency against explicitRealm, and falls back to krb5.conf's
// default_realm when no realm is provided and krbConfigPath is non-empty.
func ResolveKerberosPrincipal(user, explicitRealm, krbConfigPath string) (string, string, error) {
	username, inlineRealm, found := strings.Cut(user, "@")
	realm := explicitRealm
	if found {
		if username == "" || inlineRealm == "" || strings.Contains(inlineRealm, "@") {
			return "", "", errors.New("invalid user@REALM principal")
		}
		if realm != "" && !strings.EqualFold(inlineRealm, realm) {
			return "", "", fmt.Errorf("username realm %q does not match explicit realm %q", inlineRealm, realm)
		}
		realm = inlineRealm
	}
	if realm == "" && krbConfigPath != "" {
		cfg, err := config.Load(krbConfigPath)
		if err != nil {
			return "", "", fmt.Errorf("load Kerberos configuration %q: %w", krbConfigPath, err)
		}
		realm = cfg.LibDefaults.DefaultRealm
	}
	return username, realm, nil
}

const (
	maxHostnameLength = 253
	maxDNSLabelLength = 63
)

// ResolveKerberosHost returns a DNS hostname suitable for Kerberos SPN
// construction ("HTTP/<host>"). If host is already a DNS hostname, it is
// returned unchanged. If host is an IP address, a reverse-DNS PTR lookup is
// performed using net.DefaultResolver.
func ResolveKerberosHost(ctx context.Context, host string) (string, error) {
	return ResolveKerberosHostWithLookup(ctx, host, net.DefaultResolver.LookupAddr)
}

// ResolveKerberosHostWithLookup behaves like ResolveKerberosHost using the
// provided reverse-DNS lookup function.
func ResolveKerberosHostWithLookup(
	ctx context.Context,
	host string,
	lookupAddr func(context.Context, string) ([]string, error),
) (string, error) {
	if net.ParseIP(host) == nil {
		return host, nil
	}
	if lookupAddr == nil {
		lookupAddr = net.DefaultResolver.LookupAddr
	}
	names, err := lookupAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("reverse-DNS lookup for %s: %w", host, err)
	}
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		if isValidDNSHostname(name) {
			return name, nil
		}
	}
	return "", fmt.Errorf("reverse lookup for %s returned no usable hostname", host)
}

func isValidDNSHostname(name string) bool {
	if name == "" || len(name) > maxHostnameLength || net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !isValidDNSLabel(label) {
			return false
		}
	}
	return true
}

func isValidDNSLabel(label string) bool {
	if label == "" || len(label) > maxDNSLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, char := range label {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}
