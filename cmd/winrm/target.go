package main

import (
	"context"
	"net"

	"github.com/otuschhoff/winrm"
)

func targetIdentity(o options) string {
	if o.identityHost != "" {
		return o.identityHost
	}
	return o.host
}

func resolveTarget(ctx context.Context, o options, lookupAddr func(context.Context, string) ([]string, error)) (options, error) {
	if net.ParseIP(o.host) == nil {
		return o, nil
	}
	lookupContext, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	resolved, err := winrm.ResolveKerberosHostWithLookup(lookupContext, o.host, lookupAddr)
	if err != nil {
		hint := "Could not determine a hostname for IP " + o.host + ". Configure a reverse-DNS PTR record or connect using the server's hostname."
		return o, withOperation("resolve target hostname", hint, err)
	}
	o.identityHost = resolved
	return o, nil
}
