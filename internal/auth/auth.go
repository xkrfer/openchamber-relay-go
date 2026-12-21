// Package auth implements OpenChamber's self-certifying ECDSA P-256 host authentication.
//
// Each OpenChamber host holds an ECDSA P-256 keypair. The SHA-256 of its canonical
// public JWK (`{"crv":"P-256","kty":"EC","x":"...","y":"..."}`), base64url-encoded
// without padding, is its `serverId`. Signed requests carry `ts`, `sig`, and `pk`
// (base64url-encoded JSON JWK), with IEEE P1363 raw 64-byte (r||s) ECDSA-SHA256 signatures
// matching WebCrypto's SubtleCrypto format.
package auth

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// SignatureWindow is the allowed clock skew (±5 minutes) for signed requests.
const SignatureWindow = 5 * time.Minute

// SignatureWindowMS is SignatureWindow in milliseconds.
const SignatureWindowMS int64 = 5 * 60 * 1000

// PublicKeyJwk represents an ECDSA/ECDH P-256 public key in JWK format.
type PublicKeyJwk struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Base64URLDecode decodes a base64url string, tolerating optional padding just like
// the upstream TypeScript implementation.
func Base64URLDecode(value string) ([]byte, error) {
	if value == "" {
		return []byte{}, nil
	}
	trimmed := strings.TrimRight(value, "=")
	return base64.RawURLEncoding.DecodeString(trimmed)
}

// Base64URLEncode encodes bytes as unpadded base64url.
func Base64URLEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// SHA256Base64URL returns the base64url-encoded SHA-256 digest of data.
func SHA256Base64URL(data []byte) string {
	sum := sha256.Sum256(data)
	return Base64URLEncode(sum[:])
}

// CanonicalJWK serializes a PublicKeyJwk with the fixed key order (crv, kty, x, y).
func CanonicalJWK(jwk PublicKeyJwk) string {
	// Struct field order is Crv, Kty, X, Y — guaranteed by encoding/json.
	b, _ := json.Marshal(PublicKeyJwk{
		Crv: jwk.Crv,
		Kty: jwk.Kty,
		X:   jwk.X,
		Y:   jwk.Y,
	})
	return string(b)
}

// DeriveServerID computes the self-certifying serverId for a P-256 public JWK.
func DeriveServerID(jwk PublicKeyJwk) string {
	return SHA256Base64URL([]byte(CanonicalJWK(jwk)))
}

// ParseTimestamp parses a millisecond epoch timestamp header/query parameter.
func ParseTimestamp(raw string) (int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return n, true
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return int64(f), true
}

// IsFreshTimestamp reports whether ts (epoch ms) is within ±5 minutes of nowMs.
func IsFreshTimestamp(ts, nowMs int64) bool {
	diff := nowMs - ts
	if diff < 0 {
		diff = -diff
	}
	return diff <= SignatureWindowMS
}

// BuildSignaturePayload builds the WS handshake signature payload.
// `connectionID` is empty for host-control.
func BuildSignaturePayload(ts int64, serverID, role, connectionID string) string {
	return fmt.Sprintf("%d.%s.%s.%s", ts, serverID, role, connectionID)
}

// BuildUsagePayload builds the signature payload for GET /usage/:serverId.
func BuildUsagePayload(ts int64, serverID string) string {
	return fmt.Sprintf("%d.usage.%s", ts, serverID)
}

// BuildSharePayload builds the signature payload for host calls under /p.
func BuildSharePayload(ts int64, serverID, method, path, bodySHA256, meta string) string {
	return fmt.Sprintf("%d.share.%s.%s.%s.%s.%s", ts, serverID, method, path, bodySHA256, meta)
}

// BuildHookPayload builds the signature payload for host calls under /h.
func BuildHookPayload(ts int64, serverID, method, path, bodySHA256 string) string {
	return fmt.Sprintf("%d.hook.%s.%s.%s.%s", ts, serverID, method, path, bodySHA256)
}

// ParsePublicKeyParam decodes base64url(JSON(JWK)) with strict shape validation.
func ParsePublicKeyParam(value string) (PublicKeyJwk, bool) {
	raw, err := Base64URLDecode(value)
	if err != nil {
		return PublicKeyJwk{}, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return PublicKeyJwk{}, false
	}
	kty, ok1 := obj["kty"].(string)
	crv, ok2 := obj["crv"].(string)
	x, ok3 := obj["x"].(string)
	y, ok4 := obj["y"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || kty != "EC" || crv != "P-256" {
		return PublicKeyJwk{}, false
	}
	return PublicKeyJwk{Kty: "EC", Crv: "P-256", X: x, Y: y}, true
}

// ParseECDSAPublicKey converts a P-256 PublicKeyJwk into a validated *ecdsa.PublicKey.
func ParseECDSAPublicKey(jwk PublicKeyJwk) (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported jwk key type")
	}
	xBytes, err := Base64URLDecode(jwk.X)
	if err != nil || len(xBytes) != 32 {
		return nil, fmt.Errorf("invalid jwk x coordinate")
	}
	yBytes, err := Base64URLDecode(jwk.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, fmt.Errorf("invalid jwk y coordinate")
	}
	// Validate the point lies on P-256 using crypto/ecdh.
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xBytes)
	copy(uncompressed[33:65], yBytes)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("invalid p-256 curve point: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// VerifySignature verifies an IEEE P1363 raw (r||s, 64 bytes) ECDSA-P256-SHA256
// base64url signature against message, matching WebCrypto SubtleCrypto.
func VerifySignature(jwk PublicKeyJwk, message, signatureB64URL string) bool {
	pub, err := ParseECDSAPublicKey(jwk)
	if err != nil {
		return false
	}
	sig, err := Base64URLDecode(signatureB64URL)
	if err != nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return false
	}
	digest := sha256.Sum256([]byte(message))
	return ecdsa.Verify(pub, digest[:], r, s)
}

// SignMessage signs message with an ECDSA P-256 private key and returns the
// base64url-encoded 64-byte IEEE P1363 (r||s) signature. Used in tests and tooling.
func SignMessage(priv *ecdsa.PrivateKey, message string) (string, error) {
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	var raw [64]byte
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return Base64URLEncode(raw[:]), nil
}
