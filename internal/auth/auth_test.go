package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

func generateTestKey(t *testing.T) (*ecdsa.PrivateKey, PublicKeyJwk, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var xBuf, yBuf [32]byte
	priv.X.FillBytes(xBuf[:])
	priv.Y.FillBytes(yBuf[:])
	jwk := PublicKeyJwk{
		Kty: "EC",
		Crv: "P-256",
		X:   Base64URLEncode(xBuf[:]),
		Y:   Base64URLEncode(yBuf[:]),
	}
	return priv, jwk, DeriveServerID(jwk)
}

func TestCanonicalJWKAndServerID(t *testing.T) {
	_, jwk, id := generateTestKey(t)
	canonical := CanonicalJWK(jwk)
	expected := `{"crv":"P-256","kty":"EC","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`
	if canonical != expected {
		t.Fatalf("canonical mismatch:\ngot:  %s\nwant: %s", canonical, expected)
	}
	if len(id) != 43 {
		t.Fatalf("expected 43-char serverId, got %d (%q)", len(id), id)
	}
	pkParam := Base64URLEncode([]byte(canonical))
	parsed, ok := ParsePublicKeyParam(pkParam)
	if !ok {
		t.Fatal("ParsePublicKeyParam failed")
	}
	if DeriveServerID(parsed) != id {
		t.Fatal("derived serverId mismatch after round-trip")
	}
}

func TestSignAndVerify(t *testing.T) {
	priv, jwk, serverID := generateTestKey(t)
	ts := time.Now().UnixMilli()
	payload := BuildSignaturePayload(ts, serverID, "host-control", "")
	sig, err := SignMessage(priv, payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !VerifySignature(jwk, payload, sig) {
		t.Fatal("expected valid signature")
	}
	if VerifySignature(jwk, payload+"x", sig) {
		t.Fatal("expected modified payload to fail")
	}
	if VerifySignature(jwk, payload, Base64URLEncode([]byte("garbage"))) {
		t.Fatal("expected garbage signature to fail")
	}
}

func TestIsFreshTimestamp(t *testing.T) {
	now := int64(1_700_000_000_000)
	if !IsFreshTimestamp(now, now) {
		t.Fatal("current timestamp must be fresh")
	}
	if !IsFreshTimestamp(now-SignatureWindowMS, now) {
		t.Fatal("boundary timestamp must be fresh")
	}
	if IsFreshTimestamp(now-SignatureWindowMS-1, now) {
		t.Fatal("expired timestamp must be rejected")
	}
	if IsFreshTimestamp(now+SignatureWindowMS+1, now) {
		t.Fatal("far-future timestamp must be rejected")
	}
}
