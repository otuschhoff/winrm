package cliauth

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/winrm"
)

func TestLoadTLSFilesAndReadPassword(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	pwPath := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(caPath, []byte("CA-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwPath, []byte("s3cr3t\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tlsFiles, err := LoadTLSFiles(caPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(tlsFiles.CA) != "CA-DATA" || tlsFiles.Cert != nil || tlsFiles.Key != nil {
		t.Fatalf("unexpected TLSFiles: %+v", tlsFiles)
	}
	if _, err := LoadTLSFiles(filepath.Join(dir, "missing.pem"), "", ""); err == nil {
		t.Fatal("expected error for missing CA file")
	}

	pw, err := ReadPassword(pwPath)
	if err != nil || pw != "s3cr3t" {
		t.Fatalf("ReadPassword(file) = %q, %v", pw, err)
	}
	t.Setenv("WINRM_PASSWORD", "env-pw")
	pwEnv, err := ReadPassword("")
	if err != nil || pwEnv != "env-pw" {
		t.Fatalf("ReadPassword(env) = %q, %v", pwEnv, err)
	}
	if _, err := ReadPassword(filepath.Join(dir, "missing.pw")); err == nil {
		t.Fatal("expected error for missing password file")
	}
}

func TestBuildKerberosDecorator(t *testing.T) {
	dir := t.TempDir()
	krbPath := filepath.Join(dir, "krb5.conf")
	if err := os.WriteFile(krbPath, []byte("[libdefaults]\n  default_realm = EXAMPLE.COM\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dec1, err := BuildKerberosDecorator(KerberosOptions{
		User:      "alice@CORP.LOCAL",
		Password:  "pw",
		KrbConfig: krbPath,
		SPNHost:   "win01.corp.local",
	})
	if err != nil {
		t.Fatalf("BuildKerberosDecorator (inline realm): %v", err)
	}
	tr1 := dec1().(*winrm.ClientKerberos)
	if tr1.Username != "alice" || tr1.Realm != "CORP.LOCAL" || tr1.SPN != "HTTP/win01.corp.local" {
		t.Fatalf("unexpected ClientKerberos (inline realm): %+v", tr1)
	}

	dec2, err := BuildKerberosDecorator(KerberosOptions{
		User:      "bob",
		KrbConfig: krbPath,
		SPNHost:   "win02.example.com",
	})
	if err != nil {
		t.Fatalf("BuildKerberosDecorator (krb5.conf realm): %v", err)
	}
	tr2 := dec2().(*winrm.ClientKerberos)
	if tr2.Username != "bob" || tr2.Realm != "EXAMPLE.COM" || tr2.SPN != "HTTP/win02.example.com" {
		t.Fatalf("unexpected ClientKerberos (krb5.conf realm): %+v", tr2)
	}

	if _, err := BuildKerberosDecorator(KerberosOptions{
		User:      "bob",
		KrbConfig: filepath.Join(t.TempDir(), "missing-krb5.conf"),
		SPNHost:   "win02.example.com",
	}); err == nil {
		t.Fatal("expected error when KrbConfig cannot be loaded and Realm is empty")
	}
}

func TestLiveTargetHelpers(t *testing.T) {
	if got := FormatLatency(12500 * time.Microsecond); got != "12.5ms" {
		t.Fatalf("FormatLatency = %q, want 12.5ms", got)
	}

	// Missing host/user fails.
	t.Setenv("WINRM_HOST", "")
	t.Setenv("WINRM_USER", "")
	if _, err := newLiveTargetFromEnv(); err == nil {
		t.Fatal("expected error when WINRM_HOST/WINRM_USER missing")
	}

	// Basic auth over HTTPS succeeds.
	t.Setenv("WINRM_HOST", "win01.corp.local")
	t.Setenv("WINRM_USER", "alice")
	t.Setenv("WINRM_AUTH", "basic")
	t.Setenv("WINRM_HTTPS", "1")
	t.Setenv("WINRM_PORT", "5986")
	t.Setenv("WINRM_PASSWORD", "secret")
	target, err := newLiveTargetFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	_ = target.Client.Close()
	if target.ShortName != "win01" {
		t.Fatalf("ShortName = %q, want win01", target.ShortName)
	}

	// Invalid port fails.
	t.Setenv("WINRM_PORT", "99999")
	if _, err := newLiveTargetFromEnv(); err == nil {
		t.Fatal("expected error for invalid WINRM_PORT")
	}

	// Basic without HTTPS fails.
	t.Setenv("WINRM_PORT", "")
	t.Setenv("WINRM_HTTPS", "0")
	if _, err := newLiveTargetFromEnv(); err == nil {
		t.Fatal("expected error for basic without HTTPS")
	}
}
