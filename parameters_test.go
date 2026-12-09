package winrm

import (
	"testing"
)

func TestDefaultParameters(t *testing.T) {
	params := DefaultParameters
	if params.Locale != "en-US" {
		t.Fatalf("Locale = %q, want %q", params.Locale, "en-US")
	}
	if params.Timeout != "PT60S" {
		t.Fatalf("Timeout = %q, want %q", params.Timeout, "PT60S")
	}
	if params.EnvelopeSize != 153600 {
		t.Fatalf("EnvelopeSize = %d, want %d", params.EnvelopeSize, 153600)
	}
}

func TestParameters(t *testing.T) {
	params := NewParameters("PT120S", "fr-FR", 128)
	if params.Locale != "fr-FR" {
		t.Fatalf("Locale = %q, want %q", params.Locale, "fr-FR")
	}
	if params.Timeout != "PT120S" {
		t.Fatalf("Timeout = %q, want %q", params.Timeout, "PT120S")
	}
	if params.EnvelopeSize != 128 {
		t.Fatalf("EnvelopeSize = %d, want %d", params.EnvelopeSize, 128)
	}
}
