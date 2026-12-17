package psrp

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"unicode/utf16"
)

const (
	psrpRSAKeyBits        = 2048
	cryptoAPIPubKeyBlob   = 0x06
	cryptoAPICurBlobVer   = 0x02
	cryptoAPICalgRSAKeyX  = 0x0000A400
	cryptoAPIRSA1Magic    = 0x31415352 // "RSA1" in little-endian
	cryptoAPIHeaderLength = 20
	aes256KeyLength       = 32
	bitsPerByte           = 8
	utf16UnitBytes        = 2
)

// MarshalRSAPublicKeyBlob encodes pub in the Windows CryptoAPI PUBLICKEYBLOB
// format expected by MS-PSRP §3.1.5.2 PUBLIC_KEY messages.
func MarshalRSAPublicKeyBlob(pub *rsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.N == nil {
		return nil, errors.New("RSA public key is nil")
	}
	keyBytes := (pub.N.BitLen() + bitsPerByte - 1) / bitsPerByte
	modBE := pub.N.FillBytes(make([]byte, keyBytes))
	modLE := reverseBytes(modBE)

	out := make([]byte, cryptoAPIHeaderLength+len(modLE))
	out[0] = cryptoAPIPubKeyBlob
	out[1] = cryptoAPICurBlobVer
	binary.LittleEndian.PutUint16(out[2:4], 0)
	binary.LittleEndian.PutUint32(out[4:8], cryptoAPICalgRSAKeyX)
	binary.LittleEndian.PutUint32(out[8:12], cryptoAPIRSA1Magic)
	binary.LittleEndian.PutUint32(out[12:16], uint32(keyBytes*bitsPerByte)) //nolint:gosec // RSA modulus bit length fits in uint32.
	binary.LittleEndian.PutUint32(out[16:20], uint32(pub.E))                //nolint:gosec // RSA public exponent fits in uint32.
	copy(out[cryptoAPIHeaderLength:], modLE)
	return out, nil
}

// ParseRSAPublicKeyBlob decodes a Windows CryptoAPI PUBLICKEYBLOB into *rsa.PublicKey.
func ParseRSAPublicKeyBlob(blob []byte) (*rsa.PublicKey, error) {
	if len(blob) < cryptoAPIHeaderLength+1 {
		return nil, fmt.Errorf("truncated PUBLICKEYBLOB: %d bytes", len(blob))
	}
	if blob[0] != cryptoAPIPubKeyBlob || blob[1] != cryptoAPICurBlobVer {
		return nil, fmt.Errorf("unexpected PUBLICKEYBLOB header 0x%02x 0x%02x", blob[0], blob[1])
	}
	if magic := binary.LittleEndian.Uint32(blob[8:12]); magic != cryptoAPIRSA1Magic {
		return nil, fmt.Errorf("unexpected RSA magic 0x%08x", magic)
	}
	bitLen := int(binary.LittleEndian.Uint32(blob[12:16]))
	byteLen := bitLen / bitsPerByte
	if bitLen <= 0 || bitLen%bitsPerByte != 0 || len(blob) < cryptoAPIHeaderLength+byteLen {
		return nil, fmt.Errorf("invalid PUBLICKEYBLOB bit length %d", bitLen)
	}
	pubExp := int(binary.LittleEndian.Uint32(blob[16:20]))
	modBE := reverseBytes(blob[cryptoAPIHeaderLength : cryptoAPIHeaderLength+byteLen])
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(modBE),
		E: pubExp,
	}, nil
}

// ExchangeSessionKey completes the MS-PSRP §3.1.5.2 PUBLIC_KEY /
// ENCRYPTED_SESSION_KEY handshake so SecureString values can be transmitted.
// Calling ExchangeSessionKey after a key is already negotiated is a no-op, and
// concurrent callers coalesce onto a single in-flight handshake.
func (p *RunspacePool) ExchangeSessionKey(ctx context.Context) error {
	if p == nil {
		return errors.New("runspace pool is nil")
	}
	for {
		p.mu.Lock()
		if len(p.sessionKey) == aes256KeyLength {
			p.mu.Unlock()
			return nil
		}
		if waitCh := p.keyExchangeDone; waitCh != nil {
			p.mu.Unlock()
			select {
			case <-waitCh:
				p.mu.Lock()
				hasKey := len(p.sessionKey) == aes256KeyLength
				err := p.keyExchangeErr
				p.mu.Unlock()
				if hasKey {
					return nil
				}
				if err != nil {
					return err
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		doneCh := make(chan struct{})
		p.keyExchangeDone = doneCh
		p.keyExchangeErr = nil
		p.mu.Unlock()

		err := p.performSessionKeyExchange(ctx)

		p.mu.Lock()
		if err != nil {
			p.rsaKey = nil
		}
		p.keyExchangeErr = err
		p.keyExchangeDone = nil
		close(doneCh)
		p.mu.Unlock()
		return err
	}
}

func (p *RunspacePool) performSessionKeyExchange(ctx context.Context) error {
	priv, err := rsa.GenerateKey(rand.Reader, psrpRSAKeyBits)
	if err != nil {
		return fmt.Errorf("generate PSRP RSA key: %w", err)
	}
	pubBlob, err := MarshalRSAPublicKeyBlob(&priv.PublicKey)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.rsaKey = priv
	p.mu.Unlock()

	payload := &PSObject{
		Extended: map[string]any{
			"PublicKey": base64.StdEncoding.EncodeToString(pubBlob),
		},
	}
	if sendErr := p.sendMessage(ctx, "pr", "", MessagePublicKey, ZeroGUID, payload); sendErr != nil {
		return fmt.Errorf("send PSRP PUBLIC_KEY: %w", sendErr)
	}
	return p.waitForSessionKey(ctx)
}

func (p *RunspacePool) waitForSessionKey(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err := p.shell.receive(ctx, "")
		if err != nil {
			return fmt.Errorf("receive PSRP ENCRYPTED_SESSION_KEY: %w", err)
		}
		if err := p.processReceiveChunks(ctx, res.Chunks, nil); err != nil {
			return err
		}
		p.mu.Lock()
		hasKey := len(p.sessionKey) == aes256KeyLength
		p.mu.Unlock()
		if hasKey {
			return nil
		}
		if res.Done {
			return errors.New("PSRP shell ended before ENCRYPTED_SESSION_KEY was received")
		}
	}
}

func (p *RunspacePool) applyEncryptedSessionKey(data []byte) error {
	obj, ok := decodeCLIXMLObject(data)
	if !ok {
		return errors.New("invalid ENCRYPTED_SESSION_KEY CLIXML payload")
	}
	b64 := obj.StringProperty("EncryptedSessionKey")
	if b64 == "" {
		return errors.New("ENCRYPTED_SESSION_KEY missing EncryptedSessionKey property")
	}
	encBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("decode ENCRYPTED_SESSION_KEY base64: %w", err)
	}
	p.mu.Lock()
	priv := p.rsaKey
	p.mu.Unlock()
	if priv == nil {
		return errors.New("received ENCRYPTED_SESSION_KEY without an active RSA key")
	}
	// Windows CryptoAPI CryptEncrypt outputs PKCS#1 v1.5 ciphertext in little-endian order.
	cipherBE := reverseBytes(encBytes)
	defer clear(cipherBE)
	plainKey, err := rsa.DecryptPKCS1v15(rand.Reader, priv, cipherBE) //nolint:staticcheck // MS-PSRP §3.1.5.2 mandates CryptoAPI RSA PKCS#1 v1.5 for ENCRYPTED_SESSION_KEY.
	if err != nil {
		return fmt.Errorf("decrypt PSRP session key: %w", err)
	}
	if len(plainKey) != aes256KeyLength {
		clear(plainKey)
		return fmt.Errorf("unexpected PSRP session key length %d, want %d", len(plainKey), aes256KeyLength)
	}
	p.mu.Lock()
	clear(p.sessionKey)
	p.sessionKey = plainKey
	p.rsaKey = nil
	p.mu.Unlock()
	return nil
}

// HasSessionKey reports whether a 256-bit PSRP session key has been negotiated.
func (p *RunspacePool) HasSessionKey() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sessionKey) == aes256KeyLength
}

// EncryptSecureString encrypts plaintext (as UTF-16LE) with the negotiated
// AES-256-CBC session key (MS-PSRP §3.1.5.2). Fails closed if key exchange has
// not been completed.
func (p *RunspacePool) EncryptSecureString(plaintext string) (SecureString, error) {
	key, err := p.requireSessionKey()
	if err != nil {
		return SecureString{}, err
	}
	defer clear(key)
	raw := encodeUTF16LE(plaintext)
	defer clear(raw)
	padded := pkcs7Pad(raw, aes.BlockSize)
	defer clear(padded)
	block, err := aes.NewCipher(key)
	if err != nil {
		return SecureString{}, fmt.Errorf("create AES cipher: %w", err)
	}
	ciphertext := make([]byte, len(padded))
	iv := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded) //nolint:gosec // MS-PSRP §3.1.5.2 specifies a zero IV for SecureString AES-CBC encryption.
	return SecureString{EncryptedBase64: base64.StdEncoding.EncodeToString(ciphertext)}, nil
}

// DecryptSecureString decrypts a SecureString using the negotiated AES-256-CBC
// session key. Fails closed if key exchange has not been completed.
func (p *RunspacePool) DecryptSecureString(s SecureString) (string, error) {
	key, err := p.requireSessionKey()
	if err != nil {
		return "", err
	}
	defer clear(key)
	ciphertext, err := base64.StdEncoding.DecodeString(s.EncryptedBase64)
	if err != nil {
		return "", fmt.Errorf("decode SecureString base64: %w", err)
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return "", fmt.Errorf("invalid SecureString ciphertext length %d", len(ciphertext))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create AES cipher: %w", err)
	}
	plain := make([]byte, len(ciphertext))
	defer clear(plain)
	iv := make([]byte, aes.BlockSize)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	unpadded, err := pkcs7Unpad(plain, aes.BlockSize)
	if err != nil {
		return "", err
	}
	return decodeUTF16LE(unpadded)
}

func (p *RunspacePool) requireSessionKey() ([]byte, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sessionKey) != aes256KeyLength {
		return nil, errors.New("PSRP session key not negotiated; call ExchangeSessionKey first")
	}
	keyCopy := make([]byte, len(p.sessionKey))
	copy(keyCopy, p.sessionKey)
	return keyCopy, nil
}

func reverseBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	return out
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	return append(append([]byte(nil), data...), bytes.Repeat([]byte{byte(pad)}, pad)...) //nolint:gosec // pad is in 1..aes.BlockSize (16).
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid PKCS#7 padded length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("invalid PKCS#7 padding byte")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, errors.New("corrupt PKCS#7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*utf16UnitBytes)
	for i, code := range u16 {
		binary.LittleEndian.PutUint16(out[i*utf16UnitBytes:], code)
	}
	return out
}

func decodeUTF16LE(b []byte) (string, error) {
	if len(b)%utf16UnitBytes != 0 {
		return "", errors.New("odd UTF-16LE byte length")
	}
	u16 := make([]uint16, len(b)/utf16UnitBytes)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*utf16UnitBytes:])
	}
	return string(utf16.Decode(u16)), nil
}
