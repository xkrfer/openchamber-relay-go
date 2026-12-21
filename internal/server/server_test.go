package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

type testIdentity struct {
	priv     *ecdsa.PrivateKey
	jwk      auth.PublicKeyJwk
	serverID string
	pk       string
}

func newTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	var xb, yb [32]byte
	priv.X.FillBytes(xb[:])
	priv.Y.FillBytes(yb[:])
	jwk := auth.PublicKeyJwk{Kty: "EC", Crv: "P-256", X: auth.Base64URLEncode(xb[:]), Y: auth.Base64URLEncode(yb[:])}
	return testIdentity{
		priv:     priv,
		jwk:      jwk,
		serverID: auth.DeriveServerID(jwk),
		pk:       auth.Base64URLEncode([]byte(auth.CanonicalJWK(jwk))),
	}
}

func (id testIdentity) wsURL(t *testing.T, baseWS, role, connID, sigOverride string) string {
	t.Helper()
	ts := time.Now().UnixMilli()
	sig := sigOverride
	if sig == "" {
		var err error
		sig, err = auth.SignMessage(id.priv, auth.BuildSignaturePayload(ts, id.serverID, role, connID))
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
	}
	q := url.Values{
		"v":        {"1"},
		"role":     {role},
		"serverId": {id.serverID},
		"ts":       {strconv.FormatInt(ts, 10)},
		"sig":      {sig},
		"pk":       {id.pk},
	}
	if connID != "" {
		q.Set("connectionId", connID)
	}
	return baseWS + "/ws?" + q.Encode()
}

func TestEndToEndWebSocketHealthUsageAndHooksDisabled(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Config{
		UsageDBPath:   filepath.Join(dir, "usage.sqlite"),
		ShareDir:      filepath.Join(dir, "shares"),
		HookDir:       filepath.Join(dir, "hooks"),
		HooksDisabled: true,
		FlushInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// Health
	resp, err := http.Get(ts.URL + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health failed: err=%v status=%v", err, resp)
	}
	var healthBuf bytes.Buffer
	_, _ = healthBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if healthBuf.String() != `{"ok":true}` {
		t.Fatalf("unexpected health body: %s", healthBuf.String())
	}

	// Plain GET /ws -> 426
	resp, err = http.Get(ts.URL + "/ws")
	if err != nil || resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("GET /ws expected 426, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Hooks disabled -> 404 for both HTTP and WS upgrade
	resp, err = http.Post(ts.URL+"/h/sync", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled /h/sync expected 404, got %v %v", resp, err)
	}
	resp.Body.Close()

	_, wsResp, err := websocket.DefaultDialer.Dial(wsBase+"/h/sync", nil)
	if err == nil || wsResp == nil || wsResp.StatusCode != http.StatusNotFound {
		t.Fatalf("WS upgrade on /h/sync expected 404, got err=%v resp=%v", err, wsResp)
	}

	// Host auth failure -> 403
	id := newTestIdentity(t)
	_, wsResp, err = websocket.DefaultDialer.Dial(id.wsURL(t, wsBase, "host-control", "", auth.Base64URLEncode([]byte("garbage"))), nil)
	if err == nil || wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on bad sig, got err=%v resp=%v", err, wsResp)
	}

	// Valid host-control -> sync
	ctrl, _, err := websocket.DefaultDialer.Dial(id.wsURL(t, wsBase, "host-control", "", ""), nil)
	if err != nil {
		t.Fatalf("dial host-control: %v", err)
	}
	defer ctrl.Close()

	mt, data, err := ctrl.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		t.Fatalf("read sync: mt=%d err=%v", mt, err)
	}
	var syncMsg map[string]any
	_ = json.Unmarshal(data, &syncMsg)
	if syncMsg["type"] != "sync" {
		t.Fatalf("expected sync, got %v", syncMsg)
	}

	// Client connects, buffers 2 frames, host-data attaches and receives them in order
	connID := "conn_test1234"
	client, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws?v=1&role=client&serverId="+id.serverID+"&connectionId="+connID, nil)
	if err != nil {
		t.Fatalf("dial client: %v", err)
	}
	defer client.Close()

	_, data, err = ctrl.ReadMessage()
	if err != nil || !strings.Contains(string(data), `"connected"`) {
		t.Fatalf("expected connected notification, got %q err=%v", string(data), err)
	}

	_ = client.WriteMessage(websocket.TextMessage, []byte("buf-text"))
	_ = client.WriteMessage(websocket.BinaryMessage, []byte{1, 2, 3})
	time.Sleep(50 * time.Millisecond)

	hostData, _, err := websocket.DefaultDialer.Dial(id.wsURL(t, wsBase, "host-data", connID, ""), nil)
	if err != nil {
		t.Fatalf("dial host-data: %v", err)
	}
	defer hostData.Close()

	mt1, f1, err := hostData.ReadMessage()
	if err != nil || mt1 != websocket.TextMessage || string(f1) != "buf-text" {
		t.Fatalf("frame 1 mismatch: mt=%d data=%q err=%v", mt1, string(f1), err)
	}
	mt2, f2, err := hostData.ReadMessage()
	if err != nil || mt2 != websocket.BinaryMessage || len(f2) != 3 || f2[1] != 2 {
		t.Fatalf("frame 2 mismatch: mt=%d data=%v err=%v", mt2, f2, err)
	}

	// Host -> client forwarding
	_ = hostData.WriteMessage(websocket.TextMessage, []byte("from-host"))
	mt3, f3, err := client.ReadMessage()
	if err != nil || mt3 != websocket.TextMessage || string(f3) != "from-host" {
		t.Fatalf("host->client mismatch: mt=%d data=%q err=%v", mt3, string(f3), err)
	}

	// Wait for periodic flush and read signed /usage/:serverId
	time.Sleep(120 * time.Millisecond)
	now := time.Now().UnixMilli()
	sig, _ := auth.SignMessage(id.priv, auth.BuildUsagePayload(now, id.serverID))
	u := ts.URL + "/usage/" + id.serverID + "?ts=" + strconv.FormatInt(now, 10) + "&sig=" + sig + "&pk=" + id.pk
	usageResp, err := http.Get(u)
	if err != nil || usageResp.StatusCode != 200 {
		t.Fatalf("GET /usage failed: err=%v resp=%v", err, usageResp)
	}
	defer usageResp.Body.Close()
	var usageBody struct {
		ServerID string `json:"serverId"`
		Usage    []struct {
			BytesUp        int64 `json:"bytes_up"`
			BytesDown      int64 `json:"bytes_down"`
			ClientConnects int64 `json:"client_connects"`
		} `json:"usage"`
	}
	_ = json.NewDecoder(usageResp.Body).Decode(&usageBody)
	if usageBody.ServerID != id.serverID || len(usageBody.Usage) != 1 || usageBody.Usage[0].ClientConnects != 1 || usageBody.Usage[0].BytesUp != 11 || usageBody.Usage[0].BytesDown != 9 {
		t.Fatalf("unexpected usage body: %+v", usageBody)
	}
}
