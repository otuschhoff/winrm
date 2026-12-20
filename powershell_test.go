package winrm

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/otuschhoff/winrm/soap"
)

func TestPowershell(t *testing.T) {
	psCmd := Powershell("dir")
	want := "powershell.exe -EncodedCommand JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAnAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAJwA7AGQAaQByAA=="
	if psCmd != want {
		t.Fatalf("Powershell(%q) = %q, want %q", "dir", psCmd, want)
	}
}

func TestPowershellUTF16LEEncoding(t *testing.T) {
	const prefix = "powershell.exe -EncodedCommand "
	const progressPrefix = "$ProgressPreference = 'SilentlyContinue';"

	cases := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "ascii", input: "Write-Output 'hello'"},
		{name: "bmp_unicode", input: "Write-Output 'Grüße 日本語'"},
		{name: "surrogate_pair_emoji", input: "Write-Output '🚀🎉'"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Powershell(tc.input)
			encoded, ok := strings.CutPrefix(got, prefix)
			if !ok {
				t.Fatalf("Powershell(%q) = %q, missing prefix %q", tc.input, got, prefix)
			}
			raw, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatalf("base64 decode failed: %v", err)
			}
			if len(raw)%2 != 0 {
				t.Fatalf("UTF-16LE byte length %d is not even", len(raw))
			}
			units := make([]uint16, len(raw)/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(raw[i*2:])
			}
			decoded := string(utf16.Decode(units))
			want := progressPrefix + tc.input
			if decoded != want {
				t.Fatalf("decoded = %q, want %q", decoded, want)
			}
		})
	}
}

func TestGenUUID(t *testing.T) {
	uuidPattern := regexp.MustCompile(`^uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := make(map[string]struct{}, 128)
	for range 128 {
		id := soap.NewUUID()
		if !uuidPattern.MatchString(id) {
			t.Fatalf("soap.NewUUID() = %q, does not match RFC 4122 v4 pattern", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("soap.NewUUID() produced duplicate value %q", id)
		}
		seen[id] = struct{}{}
	}
}
