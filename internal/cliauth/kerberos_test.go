package cliauth

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	adprompt "github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func writeSyntheticCCache(t *testing.T, username, realm string) string {
	t.Helper()
	now := time.Now().UTC()
	kt := keytab.New()
	krbtgtName := "krbtgt/" + realm
	if err := kt.AddEntry(krbtgtName, realm, []byte("krbtgt-secret-pass"), now, 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	clientPN := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, username)
	serverPN := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, krbtgtName)
	flags := types.NewKrbFlags()
	ticket, sessionKey, err := messages.NewTicket(
		clientPN, realm, serverPN, realm, flags, kt,
		etypeid.AES256_CTS_HMAC_SHA1_96, 1,
		now, now, now.Add(time.Hour), now.Add(2*time.Hour),
	)
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}
	ticketBytes, err := ticket.Marshal()
	if err != nil {
		t.Fatalf("ticket.Marshal: %v", err)
	}
	cache := credentials.NewCCache(clientPN, realm)
	cache.AddCredential(&credentials.Credential{
		Client:      credentials.Principal{Realm: realm, PrincipalName: clientPN},
		Server:      credentials.Principal{Realm: realm, PrincipalName: serverPN},
		Key:         sessionKey,
		AuthTime:    now,
		StartTime:   now,
		EndTime:     now.Add(time.Hour),
		RenewTill:   now.Add(2 * time.Hour),
		TicketFlags: flags,
		Ticket:      ticketBytes,
	})
	raw, err := cache.Marshal()
	if err != nil {
		t.Fatalf("cache.Marshal: %v", err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod temp dir: %v", err)
	}
	path := filepath.Join(dir, "krb5cc_test")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile ccache: %v", err)
	}
	return path
}

func TestDiscoverKerberosCCache(t *testing.T) {
	ccachePath := writeSyntheticCCache(t, "ot", "EU.SOCIONEXT.COM")
	t.Setenv("KRB5CCNAME", "FILE:"+ccachePath)

	// 0. Explicit FILE: prefix resolves and validates cleanly.
	resExplicit, err := DiscoverKerberosCCache(context.Background(), KerberosDiscoveryOptions{
		CCacheOverride: "FILE:" + ccachePath,
	})
	if err != nil || !resExplicit.Found || resExplicit.CCachePath != ccachePath {
		t.Fatalf("explicit FILE: discovery: res=%+v err=%v", resExplicit, err)
	}

	// 1. Ambient discovery without explicit principal adopts ccache principal & realm.
	res, err := DiscoverKerberosCCache(context.Background(), KerberosDiscoveryOptions{})
	if err != nil {
		t.Fatalf("ambient discover: %v", err)
	}
	if !res.Found || res.CCachePath != ccachePath || res.Principal != "ot@EU.SOCIONEXT.COM" || res.Realm != "EU.SOCIONEXT.COM" {
		t.Fatalf("unexpected ambient discovery result: %+v", res)
	}

	// 2. Ambient discovery with matching principal succeeds.
	resMatch, err := DiscoverKerberosCCache(context.Background(), KerberosDiscoveryOptions{Principal: "ot"})
	if err != nil || !resMatch.Found || resMatch.Principal != "ot@EU.SOCIONEXT.COM" {
		t.Fatalf("matching principal discovery: res=%+v err=%v", resMatch, err)
	}

	// 3. Ambient discovery with DIFFERENT principal returns Found=false, nil err (allows password fallback).
	resMismatch, err := DiscoverKerberosCCache(context.Background(), KerberosDiscoveryOptions{Principal: "alice"})
	if err != nil || resMismatch.Found {
		t.Fatalf("mismatched principal should fall back cleanly: res=%+v err=%v", resMismatch, err)
	}

	// 4. Explicit missing ccache returns an error.
	if _, err := DiscoverKerberosCCache(context.Background(), KerberosDiscoveryOptions{
		CCacheOverride: filepath.Join(t.TempDir(), "does-not-exist"),
	}); err == nil {
		t.Fatal("expected error for explicit missing ccache")
	}
}

type fakePromptTerminal struct {
	in       bytes.Buffer
	out      bytes.Buffer
	password []byte
	pwErr    error
}

func (f *fakePromptTerminal) Read(p []byte) (int, error)  { return f.in.Read(p) }
func (f *fakePromptTerminal) Write(p []byte) (int, error) { return f.out.Write(p) }
func (f *fakePromptTerminal) Close() error                { return nil }
func (f *fakePromptTerminal) ReadPassword(_ context.Context) ([]byte, error) {
	if f.pwErr != nil {
		return nil, f.pwErr
	}
	return append([]byte(nil), f.password...), nil
}

func TestPromptKerberosPasswordWithTerminal(t *testing.T) {
	term := &fakePromptTerminal{password: []byte("top-secret-pw")}
	principal, pw, err := PromptKerberosPasswordWithTerminal(context.Background(), term, adprompt.PasswordRequest{
		ExpectedPrincipal:     "ot@EU.SOCIONEXT.COM",
		SuppressPersistNotice: true,
	})
	if err != nil {
		t.Fatalf("PromptKerberosPasswordWithTerminal: %v", err)
	}
	if principal != "ot@EU.SOCIONEXT.COM" || pw != "top-secret-pw" {
		t.Fatalf("got principal=%q pw=%q", principal, pw)
	}

	emptyTerm := &fakePromptTerminal{password: nil}
	_, _, err = PromptKerberosPasswordWithTerminal(context.Background(), emptyTerm, adprompt.PasswordRequest{
		ExpectedPrincipal:     "ot@EU.SOCIONEXT.COM",
		SuppressPersistNotice: true,
	})
	if !IsPromptEmptyPassword(err) {
		t.Fatalf("expected IsPromptEmptyPassword, got %v", err)
	}
}
