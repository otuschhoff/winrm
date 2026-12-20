package psrp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRSAPublicKeyBlobRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := MarshalRSAPublicKeyBlob(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRSAPublicKeyBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.N.Cmp(priv.N) != 0 || parsed.E != priv.E {
		t.Fatalf("parsed key does not match original")
	}
}

func TestExchangeSessionKeyAndSecureString(t *testing.T) {
	fake := newFakePSRPServer()
	sessionKey := make([]byte, aes256KeyLength)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 1)
	}

	keySent := false
	fake.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID != "" {
			return nil, true
		}
		if !keySent {
			if encrypted, ok := encryptReceivedPublicKey(t, fake.receivedMsgs, sessionKey); ok {
				keySent = true
				return [][]byte{
					fake.encodeServerMsg(MessageEncryptedSessionKey, ZeroGUID, &PSObject{
						Extended: map[string]any{"EncryptedSessionKey": encrypted},
					}),
				}, false
			}
		}
		return [][]byte{
			fake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{
				Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)},
			}),
		}, false
	}

	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()

	pool, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, srv, 0), PoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	// Fail closed before key exchange.
	if pool.HasSessionKey() {
		t.Fatal("expected HasSessionKey() == false before ExchangeSessionKey")
	}
	if _, encErr := pool.EncryptSecureString("secret"); encErr == nil {
		t.Fatal("expected EncryptSecureString to fail closed before key exchange")
	}

	if err := pool.ExchangeSessionKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !pool.HasSessionKey() {
		t.Fatal("expected HasSessionKey() == true after ExchangeSessionKey")
	}
	// Second call is idempotent.
	if err := pool.ExchangeSessionKey(context.Background()); err != nil {
		t.Fatalf("second ExchangeSessionKey should be no-op: %v", err)
	}

	secret := "P@ssw0rd!🔑"
	ss, err := pool.EncryptSecureString(secret)
	if err != nil {
		t.Fatal(err)
	}
	if ss.EncryptedBase64 == "" {
		t.Fatal("expected non-empty EncryptedBase64")
	}
	roundTrip, err := pool.DecryptSecureString(ss)
	if err != nil {
		t.Fatal(err)
	}
	if roundTrip != secret {
		t.Fatalf("DecryptSecureString = %q, want %q", roundTrip, secret)
	}

	// Verify Close zeroes the in-memory session key bytes and clears HasSessionKey.
	pool.mu.Lock()
	keyRef := pool.sessionKey
	pool.mu.Unlock()
	if closeErr := pool.Close(context.Background()); closeErr != nil {
		t.Fatal(closeErr)
	}
	if pool.HasSessionKey() {
		t.Fatal("expected HasSessionKey() == false after Close")
	}
	for i, b := range keyRef {
		if b != 0 {
			t.Fatalf("sessionKey byte %d was not zeroed on Close: 0x%02x", i, b)
		}
	}
}

func encryptReceivedPublicKey(t *testing.T, msgs []*Message, sessionKey []byte) (string, bool) {
	t.Helper()
	for _, m := range msgs {
		if m.Type != MessagePublicKey {
			continue
		}
		obj, ok := decodeCLIXMLObject(m.Data)
		if !ok {
			t.Errorf("invalid PUBLIC_KEY CLIXML")
			return "", false
		}
		blob, err := base64.StdEncoding.DecodeString(obj.StringProperty("PublicKey"))
		if err != nil {
			t.Errorf("decode PublicKey base64: %v", err)
			return "", false
		}
		pub, err := ParseRSAPublicKeyBlob(blob)
		if err != nil {
			t.Errorf("ParseRSAPublicKeyBlob: %v", err)
			return "", false
		}
		//lint:ignore SA1019 MS-PSRP §3.1.5.2 mandates CryptoAPI RSA PKCS#1 v1.5 for ENCRYPTED_SESSION_KEY test fixture.
		cipherBE, err := rsa.EncryptPKCS1v15(rand.Reader, pub, sessionKey) //nolint:staticcheck // MS-PSRP §3.1.5.2 wire-protocol test fixture.
		if err != nil {
			t.Errorf("EncryptPKCS1v15: %v", err)
			return "", false
		}
		return base64.StdEncoding.EncodeToString(reverseBytes(cipherBE)), true
	}
	return "", false
}

func TestGetCommandMetadata(t *testing.T) {
	fake := newFakePSRPServer()
	fake.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return [][]byte{
				fake.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{
					Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)},
				}),
			}, false
		}
		var plID GUID
		for _, m := range fake.receivedMsgs {
			if m.Type == MessageGetCommandMetadata {
				plID = m.PipelineID
			}
		}
		return [][]byte{
			// Initial Count summary object (should be skipped).
			fake.encodeServerMsg(MessagePipelineOutput, plID, &PSObject{Extended: map[string]any{"Count": int32(2)}}),
			fake.encodeServerMsg(MessagePipelineOutput, plID, &PSObject{Extended: map[string]any{
				"Name":        "Get-Service",
				"CommandType": "Cmdlet",
				"Parameters":  &PSObject{Dictionary: map[string]any{"Name": nil, "ComputerName": nil}},
			}}),
			fake.encodeServerMsg(MessagePipelineOutput, plID, &PSObject{Extended: map[string]any{
				"Name":        "Restart-Service",
				"CommandType": "Cmdlet",
				"Parameters":  &PSObject{Dictionary: map[string]any{"InputObject": nil}},
			}}),
			fake.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()

	pool, err := OpenRunspacePool(context.Background(), newTestWSManClient(t, srv, 0), PoolOptions{ConfigurationName: "JEA.Services"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	cmds, err := pool.GetCommandMetadata(context.Background(), []string{"*-Service"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 2 || cmds[0].Name != "Get-Service" || cmds[1].Name != "Restart-Service" {
		t.Fatalf("unexpected metadata: %+v", cmds)
	}
	if len(cmds[0].Parameters) != 2 || cmds[0].Parameters[0] != "ComputerName" || cmds[0].Parameters[1] != "Name" {
		t.Fatalf("unexpected Get-Service parameters: %+v", cmds[0].Parameters)
	}
}
