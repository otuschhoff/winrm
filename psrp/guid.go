// Package psrp implements the Microsoft PowerShell Remoting Protocol (MS-PSRP)
// over WS-Management (wsman).
package psrp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	guidByteLen        = 16
	guidStringLen      = 36
	uuidVersion4Mask   = 0x0f
	uuidVersion4Bits   = 0x40
	uuidVariantMask    = 0x3f
	uuidVariantRFC4122 = 0x80
)

// GUID represents a 128-bit UUID stored in canonical RFC 4122 big-endian order
// with helpers to convert to/from the mixed-endian .NET Guid wire format used
// by MS-PSRP message headers.
type GUID [guidByteLen]byte

// ZeroGUID is the all-zero GUID used as PipelineID for RunspacePool-level messages.
var ZeroGUID GUID //nolint:gochecknoglobals // Immutable zero-value sentinel GUID.

// NewGUID generates a random RFC 4122 version 4 GUID.
func NewGUID() GUID {
	var g GUID
	if _, err := rand.Read(g[:]); err != nil {
		panic(fmt.Sprintf("generate psrp guid: %v", err))
	}
	g[6] = (g[6] & uuidVersion4Mask) | uuidVersion4Bits
	g[8] = (g[8] & uuidVariantMask) | uuidVariantRFC4122
	return g
}

// ParseGUID parses a canonical hyphenated GUID string (case-insensitive, with
// optional surrounding braces or "uuid:" prefix).
func ParseGUID(raw string) (GUID, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 5 && strings.EqualFold(s[:5], "uuid:") {
		s = s[5:]
	}
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	if len(s) != guidStringLen || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ZeroGUID, fmt.Errorf("invalid GUID %q", raw)
	}
	compact := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	var g GUID
	if _, err := hex.Decode(g[:], []byte(compact)); err != nil {
		return ZeroGUID, fmt.Errorf("invalid GUID %q: %w", raw, err)
	}
	return g, nil
}

// IsZero reports whether g is the all-zero GUID.
func (g GUID) IsZero() bool {
	return g == ZeroGUID
}

// String formats g in canonical lowercase hyphenated RFC 4122 form.
func (g GUID) String() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", g[0:4], g[4:6], g[6:8], g[8:10], g[10:16])
}

// MarshalDotNet encodes g in the 16-byte mixed-endian .NET Guid.ToByteArray()
// layout required by MS-PSRP §2.2.1 (Data1/Data2/Data3 little-endian, Data4 raw).
func (g GUID) MarshalDotNet() [guidByteLen]byte {
	return [guidByteLen]byte{
		g[3], g[2], g[1], g[0],
		g[5], g[4],
		g[7], g[6],
		g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15],
	}
}

// UnmarshalDotNetGUID decodes a 16-byte mixed-endian .NET Guid into canonical order.
func UnmarshalDotNetGUID(b []byte) (GUID, error) {
	if len(b) < guidByteLen {
		return ZeroGUID, errors.New("dot-net GUID buffer is shorter than 16 bytes")
	}
	return GUID{
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
	}, nil
}
