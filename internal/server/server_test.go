package server

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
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
	"github.com/xkrfer/openchamber-relay-go/internal/hooks"
	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
	"github.com/xkrfer/openchamber-relay-go/internal/relay"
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

func TestSecurityHardening(t *testing.T) {
	dir := t.TempDir()
	hookLimits := hooks.DefaultStoreLimits()
	hookLimits.MaxPendingPerHost = 1

	srv, err := New(Config{
		ShareDir:        filepath.Join(dir, "shares"),
		HookDir:         filepath.Join(dir, "hooks"),
		HookLimits:      hookLimits,
		HookReadTimeout: 250 * time.Millisecond,
		FlushInterval:   50 * time.Millisecond,
		MaxWSFrameBytes: 1024,
		MaxConnsGlobal:  6,
		MaxConnsPerIP:   4,
		MaxRooms:        2,
		AllowedOrigins:  []string{"https://allowed.example"},
		RoomOptions: relay.RoomOptions{
			StuckTimeout: 150 * time.Millisecond,
			ControlGrace: 150 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	defer srv.Close()

	// Use a real http.Server with tight ReadTimeout/WriteTimeout to verify both
	// HTTP slow-request protection AND that upgraded WebSockets clear deadlines.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 500 * time.Millisecond,
		ReadTimeout:       500 * time.Millisecond,
		WriteTimeout:      500 * time.Millisecond,
		IdleTimeout:       time.Second,
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseHTTP := "http://" + ln.Addr().String()
	baseWS := "ws://" + ln.Addr().String()
	id := newTestIdentity(t)

	// 1. Origin allowlist: evil origin rejected with 403, allowed origin & empty origin accepted.
	evilHeaders := http.Header{"Origin": {"https://evil.example"}}
	_, resp, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId="+id.serverID, evilHeaders)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil origin expected 403, got err=%v resp=%v", err, resp)
	}

	// 2. Host handshake replay rejected with 409; live host stays connected (not kicked with 4001).
	signedHostURL := id.wsURL(t, baseWS, "host-control", "", "")
	ctrl, _, err := websocket.DefaultDialer.Dial(signedHostURL, nil)
	if err != nil {
		t.Fatalf("initial host-control dial: %v", err)
	}
	defer ctrl.Close()
	if _, _, err := ctrl.ReadMessage(); err != nil {
		t.Fatalf("read initial sync: %v", err)
	}

	_, replayResp, err := websocket.DefaultDialer.Dial(signedHostURL, nil)
	if err == nil || replayResp == nil || replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("replayed host-control expected 409, got err=%v resp=%v", err, replayResp)
	}

	// 3. Upgraded WebSocket survives past http.Server ReadTimeout/WriteTimeout (500ms).
	time.Sleep(650 * time.Millisecond)
	allowedHeaders := http.Header{"Origin": {"https://allowed.example"}}
	client, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId="+id.serverID+"&connectionId=c_ok", allowedHeaders)
	if err != nil {
		t.Fatalf("allowed origin client dial: %v", err)
	}
	defer client.Close()

	_ = ctrl.SetReadDeadline(time.Now().Add(time.Second))
	_, msg, err := ctrl.ReadMessage()
	if err != nil || !strings.Contains(string(msg), `"c_ok"`) {
		t.Fatalf("host-control should still be alive past HTTP ReadTimeout, got msg=%q err=%v", string(msg), err)
	}
	_ = ctrl.SetReadDeadline(time.Time{})

	// 4. Oversized WS frame triggers CloseMessageTooBig (1009) instead of buffering arbitrarily.
	oversized := bytes.Repeat([]byte("A"), 2048)
	_ = client.WriteMessage(websocket.BinaryMessage, oversized)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	_, _, readErr := client.ReadMessage()
	var closeErr *websocket.CloseError
	if !errors.As(readErr, &closeErr) || closeErr.Code != websocket.CloseMessageTooBig {
		t.Fatalf("expected CloseMessageTooBig (1009), got %v", readErr)
	}
	_ = client.Close()
	// Wait briefly for server connection counter to release.
	time.Sleep(50 * time.Millisecond)

	// 5. Unauthenticated client in a room with NO host closes after StuckTimeout (4008).
	orphanClient, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId=no_host_room", nil)
	if err != nil {
		t.Fatalf("dial orphan client: %v", err)
	}
	defer orphanClient.Close()
	_ = orphanClient.SetReadDeadline(time.Now().Add(time.Second))
	_, _, orphanErr := orphanClient.ReadMessage()
	if !errors.As(orphanErr, &closeErr) || closeErr.Code != protocol.CloseHostUnavailable {
		t.Fatalf("expected orphan client closed with 4008, got %v", orphanErr)
	}
	_ = orphanClient.Close()
	time.Sleep(120 * time.Millisecond) // allow flush/evict of empty room

	// 6. Per-IP connection cap (MaxConnsPerIP=4, ctrl is #1, open 3 more -> #5 gets 429).
	var extra []*websocket.Conn
	for i := 0; i < 3; i++ {
		c, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId="+id.serverID+"&connectionId=lim_"+strconv.Itoa(i), nil)
		if err != nil {
			t.Fatalf("client %d dial: %v", i, err)
		}
		extra = append(extra, c)
	}
	_, limResp, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId="+id.serverID+"&connectionId=lim_over", nil)
	if err == nil || limResp == nil || limResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on MaxConnsPerIP, got err=%v resp=%v", err, limResp)
	}
	for _, c := range extra {
		_ = c.Close()
	}
	time.Sleep(50 * time.Millisecond)

	// 7. MaxRooms cap (MaxRooms=2: id.serverID + room_2 -> room_3 gets 503).
	r2Client, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId=room_two_active", nil)
	if err != nil {
		t.Fatalf("room 2 dial: %v", err)
	}
	defer r2Client.Close()
	_, roomCapResp, err := websocket.DefaultDialer.Dial(baseWS+"/ws?v=1&role=client&serverId=room_three_over", nil)
	if err == nil || roomCapResp == nil || roomCapResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on MaxRooms, got err=%v resp=%v", err, roomCapResp)
	}
	_ = r2Client.Close()

	// 8. Slow webhook request times out with 408 and frees the admission slot (MaxPendingPerHost=1).
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("raw tcp dial: %v", err)
	}
	defer rawConn.Close()
	_, _ = rawConn.Write([]byte("POST /h/" + id.serverID + "/AAAAAAAAAAAAAAAAAAAAAA HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"partial\":"))

	// While slow request holds the single slot, a concurrent request sees 503 busy.
	time.Sleep(40 * time.Millisecond)
	busyResp, err := http.Post(baseHTTP+"/h/"+id.serverID+"/AAAAAAAAAAAAAAAAAAAAAA", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("busy post: %v", err)
	}
	busyResp.Body.Close()
	if busyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while slow request holds slot, got %d", busyResp.StatusCode)
	}

	// Slow connection should receive 408 after HookReadTimeout (250ms).
	_ = rawConn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err := bufio.NewReader(rawConn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "408") {
		t.Fatalf("expected 408 timeout response on slow hook, got line=%q err=%v", statusLine, err)
	}

	// Slot is released immediately after 408 -> next request gets 404 (unknown-hook), NOT 503.
	time.Sleep(30 * time.Millisecond)
	afterResp, err := http.Post(baseHTTP+"/h/"+id.serverID+"/AAAAAAAAAAAAAAAAAAAAAA", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("after post: %v", err)
	}
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after slow slot released, got %d", afterResp.StatusCode)
	}
}
