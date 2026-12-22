package wsquery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

func makeHost(t *testing.T) (*ecdsa.PrivateKey, auth.PublicKeyJwk, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var xb, yb [32]byte
	priv.X.FillBytes(xb[:])
	priv.Y.FillBytes(yb[:])
	jwk := auth.PublicKeyJwk{Kty: "EC", Crv: "P-256", X: auth.Base64URLEncode(xb[:]), Y: auth.Base64URLEncode(yb[:])}
	serverID := auth.DeriveServerID(jwk)
	pk := auth.Base64URLEncode([]byte(auth.CanonicalJWK(jwk)))
	return priv, jwk, serverID, pk
}

func TestValidateHostAndClient(t *testing.T) {
	priv, _, serverID, pk := makeHost(t)
	now := time.Now().UnixMilli()

	// Valid client with optional metadata params
	clientParams := url.Values{
		"v":          {"1"},
		"role":       {"client"},
		"serverId":   {serverID},
		"appId":      {"openchamber"},
		"appVersion": {"1.23.0"},
		"platform":   {"ios"},
	}
	if v := ValidateAt(clientParams, now); !v.OK {
		t.Fatalf("expected valid client, got %+v", v)
	}

	// host-data missing connectionId -> 400
	badData := url.Values{"v": {"1"}, "role": {"host-data"}, "serverId": {serverID}}
	if v := ValidateAt(badData, now); v.OK || v.Status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %+v", v)
	}

	// Valid host-control
	payload := auth.BuildSignaturePayload(now, serverID, "host-control", "")
	sig, err := auth.SignMessage(priv, payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	hostParams := url.Values{
		"v":        {"1"},
		"role":     {"host-control"},
		"serverId": {serverID},
		"ts":       {strconv.FormatInt(now, 10)},
		"sig":      {sig},
		"pk":       {pk},
	}
	if v := ValidateAt(hostParams, now); !v.OK {
		t.Fatalf("expected valid host-control, got %+v", v)
	}

	// Expired signature -> 401
	if v := ValidateAt(hostParams, now+auth.SignatureWindowMS+1000); v.OK || v.Status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %+v", v)
	}

	// Garbage signature -> 403
	hostParams.Set("sig", auth.Base64URLEncode([]byte("garbage")))
	if v := ValidateAt(hostParams, now); v.OK || v.Status != http.StatusForbidden {
		t.Fatalf("expected 403, got %+v", v)
	}
}

func TestReplayGuardOneTimeUseAndExpiry(t *testing.T) {
	g := NewReplayGuard()
	now := time.Now().UnixMilli()

	q := Query{
		V:        "1",
		Role:     RoleHostControl,
		ServerID: "srv_1",
		TS:       strconv.FormatInt(now, 10),
		Sig:      "sig_abc",
	}

	if !g.CheckAndMark(q, now) {
		t.Fatal("first use should succeed")
	}
	if g.CheckAndMark(q, now+1000) {
		t.Fatal("replayed handshake within TTL must be rejected")
	}

	// Different signature succeeds
	q2 := q
	q2.Sig = "sig_def"
	if !g.CheckAndMark(q2, now+1000) {
		t.Fatal("fresh signature should succeed")
	}

	// Client role is never blocked by replay guard
	clientQ := Query{V: "1", Role: RoleClient, ServerID: "srv_1"}
	if !g.CheckAndMark(clientQ, now) || !g.CheckAndMark(clientQ, now) {
		t.Fatal("client role should not be rejected by replay guard")
	}

	// Expired entry can be pruned and no longer blocks after TTL
	g.Prune(now + DefaultReplayTTLMS + 1)
	if !g.CheckAndMark(q, now+DefaultReplayTTLMS+1) {
		t.Fatal("entry past TTL should be allowed after expiry")
	}
}
