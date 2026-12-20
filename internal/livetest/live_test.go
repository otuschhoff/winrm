package livetest

import (
	"testing"
	"time"
)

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
