package winrm

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveKerberosPrincipal(t *testing.T) {
	krbPath := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(krbPath, []byte("[libdefaults]\n\tdefault_realm = EXAMPLE.COM\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	user, realm, err := ResolveKerberosPrincipal("alice@CORP.LOCAL", "", krbPath)
	if err != nil || user != "alice" || realm != "CORP.LOCAL" {
		t.Fatalf("inline realm: got (%q, %q, %v)", user, realm, err)
	}

	user, realm, err = ResolveKerberosPrincipal("bob", "", krbPath)
	if err != nil || user != "bob" || realm != "EXAMPLE.COM" {
		t.Fatalf("krb5.conf realm: got (%q, %q, %v)", user, realm, err)
	}

	if _, _, err := ResolveKerberosPrincipal("alice@CORP.LOCAL", "OTHER.LOCAL", krbPath); err == nil {
		t.Fatal("expected error for mismatched realms")
	}
	if _, _, err := ResolveKerberosPrincipal("@CORP.LOCAL", "", krbPath); err == nil {
		t.Fatal("expected error for empty username")
	}
}

func TestResolveKerberosHostWithLookup(t *testing.T) {
	host, err := ResolveKerberosHostWithLookup(context.Background(), "win01.example.com", nil)
	if err != nil || host != "win01.example.com" {
		t.Fatalf("hostname passthrough: got (%q, %v)", host, err)
	}

	host, err = ResolveKerberosHostWithLookup(context.Background(), "192.0.2.10", func(context.Context, string) ([]string, error) {
		return []string{"win01.example.com."}, nil
	})
	if err != nil || host != "win01.example.com" {
		t.Fatalf("PTR resolve: got (%q, %v)", host, err)
	}

	if _, err := ResolveKerberosHostWithLookup(context.Background(), "192.0.2.10", func(context.Context, string) ([]string, error) {
		return []string{"-invalid-.example.com"}, nil
	}); err == nil {
		t.Fatal("expected error for unusable PTR hostname")
	}
}

func TestErrorInspectionHelpers(t *testing.T) {
	if !IsAccessDenied(&SOAPFaultError{WSManCode: WSManCodeAccessDenied}) {
		t.Fatal("expected IsAccessDenied for code 5")
	}
	if !IsAccessDenied(&SOAPFaultError{WSManCode: "0x80070005"}) {
		t.Fatal("expected IsAccessDenied for 0x80070005")
	}
	if IsAccessDenied(&SOAPFaultError{WSManCode: WSManCodeOperationTimeout}) {
		t.Fatal("did not expect IsAccessDenied for OperationTimeout")
	}
	if !IsInvalidSelectors(&SOAPFaultError{WSManCode: WSManCodeInvalidSelectors}) {
		t.Fatal("expected IsInvalidSelectors for 2150858843")
	}
	if code, ok := HTTPStatusCode(&httpResponseError{statusCode: http.StatusUnauthorized}); !ok || code != http.StatusUnauthorized {
		t.Fatalf("HTTPStatusCode(httpResponseError) = (%d, %v), want (401, true)", code, ok)
	}
	if code, ok := HTTPStatusCode(&KerberosError{Stage: kerberosStageHTTP, StatusCode: http.StatusForbidden, Err: errors.New("denied")}); !ok || code != http.StatusForbidden {
		t.Fatalf("HTTPStatusCode(KerberosError) = (%d, %v), want (403, true)", code, ok)
	}
	if _, ok := HTTPStatusCode(errors.New("plain")); ok {
		t.Fatal("did not expect HTTPStatusCode for plain error")
	}
}
