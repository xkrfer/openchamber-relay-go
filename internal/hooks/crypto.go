package hooks

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

const (
	envelopeVersion byte = 1
	hkdfInfo             = "openchamber-hook-v1"
)

// HostEncryptionJwk is the host's ECDH P-256 public key registered with each sync.
type HostEncryptionJwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ParseHostEncryptionJwk validates an untrusted JSON object as a P-256 HostEncryptionJwk.
func ParseHostEncryptionJwk(raw any) (HostEncryptionJwk, bool) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return HostEncryptionJwk{}, false
	}
	kty, ok1 := m["kty"].(string)
	crv, ok2 := m["crv"].(string)
	x, ok3 := m["x"].(string)
	y, ok4 := m["y"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || kty != "EC" || crv != "P-256" {
		return HostEncryptionJwk{}, false
	}
	if !EncCoordPattern.MatchString(x) || !EncCoordPattern.MatchString(y) {
		return HostEncryptionJwk{}, false
	}
	return HostEncryptionJwk{Kty: "EC", Crv: "P-256", X: x, Y: y}, true
}

// EventPlaintext builds the binary plaintext envelope:
// uint32be(len(headJSON)) || headJSON || body.
func EventPlaintext(receivedAt int64, headers map[string]string, body []byte) ([]byte, error) {
	if headers == nil {
		headers = map[string]string{}
	}
	var headBuf bytes.Buffer
	enc := json.NewEncoder(&headBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		V          int               `json:"v"`
		ReceivedAt int64             `json:"receivedAt"`
		Headers    map[string]string `json:"headers"`
	}{
		V:          1,
		ReceivedAt: receivedAt,
		Headers:    headers,
	}); err != nil {
		return nil, err
	}
	head := bytes.TrimSuffix(headBuf.Bytes(), []byte{'\n'})
	out := make([]byte, 4+len(head)+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(head)))
	copy(out[4:4+len(head)], head)
	copy(out[4+len(head):], body)
	return out, nil
}

// EncryptToHost seals plaintext to the host's ECDH P-256 public key using a fresh ephemeral
// keypair, HKDF-SHA-256 (salt = 65-byte raw ephemeral pubkey, info = "openchamber-hook-v1"),
// and AES-256-GCM bound to aad.
//
// Output format: 0x01 || ephemeralRaw(65) || iv(12) || ciphertext+tag.
func EncryptToHost(hostKey HostEncryptionJwk, plaintext []byte, aad string) ([]byte, error) {
	xBytes, err := auth.Base64URLDecode(hostKey.X)
	if err != nil || len(xBytes) != 32 {
		return nil, fmt.Errorf("invalid host encryption key x")
	}
	yBytes, err := auth.Base64URLDecode(hostKey.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, fmt.Errorf("invalid host encryption key y")
	}
	hostRaw := make([]byte, 65)
	hostRaw[0] = 0x04
	copy(hostRaw[1:33], xBytes)
	copy(hostRaw[33:65], yBytes)

	curve := ecdh.P256()
	hostPub, err := curve.NewPublicKey(hostRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid host p-256 public key: %w", err)
	}

	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	ephemeralRaw := ephemeral.PublicKey().Bytes() // 65 bytes uncompressed (0x04 || X || Y)

	shared, err := ephemeral.ECDH(hostPub)
	if err != nil {
		return nil, fmt.Errorf("ecdh derive: %w", err)
	}

	aesKey, err := hkdf.Key(sha256.New, shared, ephemeralRaw, hkdfInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf derive: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	sealed := gcm.Seal(nil, iv, plaintext, []byte(aad))
	blob := make([]byte, 1+len(ephemeralRaw)+len(iv)+len(sealed))
	blob[0] = envelopeVersion
	copy(blob[1:1+len(ephemeralRaw)], ephemeralRaw)
	copy(blob[1+len(ephemeralRaw):1+len(ephemeralRaw)+len(iv)], iv)
	copy(blob[1+len(ephemeralRaw)+len(iv):], sealed)
	return blob, nil
}
