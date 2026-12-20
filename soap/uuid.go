package soap

import (
	"crypto/rand"
	"fmt"
)

const (
	uuidByteLen        = 16
	uuidVersion4Mask   = 0x0f
	uuidVersion4Bits   = 0x40
	uuidVariantMask    = 0x3f
	uuidVariantRFC4122 = 0x80
)

// NewUUID generates a random RFC 4122 version 4 UUID formatted with the
// WS-Addressing "uuid:" URI prefix.
func NewUUID() string {
	var b [uuidByteLen]byte
	// Go 1.24+ crypto/rand.Read never returns an error.
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & uuidVersion4Mask) | uuidVersion4Bits
	b[8] = (b[8] & uuidVariantMask) | uuidVariantRFC4122
	return fmt.Sprintf("uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
