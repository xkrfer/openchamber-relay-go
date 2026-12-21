package hooks

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

const testHook = "AAAAAAAAAAAAAAAAAAAAAA"

type testHookHost struct {
	signPriv *ecdsa.PrivateKey
	signJwk  auth.PublicKeyJwk
	serverID string
	pk       string

	encPriv *ecdh.PrivateKey
	encKey  HostEncryptionJwk

	handler http.Handler
	now     func() time.Time
	mu      sync.Mutex
	lastTS  int64
}

func newTestHookHost(t *testing.T, handler http.Handler, now func() time.Time) *testHookHost {
	t.Helper()
	signPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen sign key: %v", err)
	}
	var sx, sy [32]byte
	signPriv.X.FillBytes(sx[:])
	signPriv.Y.FillBytes(sy[:])
	signJwk := auth.PublicKeyJwk{Kty: "EC", Crv: "P-256", X: auth.Base64URLEncode(sx[:]), Y: auth.Base64URLEncode(sy[:])}
	serverID := auth.DeriveServerID(signJwk)
	pk := auth.Base64URLEncode([]byte(auth.CanonicalJWK(signJwk)))

	encPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen enc key: %v", err)
	}
	pubRaw := encPriv.PublicKey().Bytes() // 0x04 || X(32) || Y(32)
	encKey := HostEncryptionJwk{
		Kty: "EC",
		Crv: "P-256",
		X:   auth.Base64URLEncode(pubRaw[1:33]),
		Y:   auth.Base64URLEncode(pubRaw[33:65]),
	}

	return &testHookHost{
		signPriv: signPriv,
		signJwk:  signJwk,
		serverID: serverID,
		pk:       pk,
		encPriv:  encPriv,
		encKey:   encKey,
		handler:  handler,
		now:      now,
	}
}

func (h *testHookHost) nextTS(override int64) int64 {
	if override != 0 {
		return override
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	ts := h.now().UnixMilli()
	if ts <= h.lastTS {
		ts = h.lastTS + 1
	}
	h.lastTS = ts
	return ts
}

func (h *testHookHost) call(t *testing.T, path string, value any, tamper func(http.Header), tsOverride int64) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(value)
	ts := h.nextTS(tsOverride)
	bodyHash := auth.SHA256Base64URL(body)
	payload := auth.BuildHookPayload(ts, h.serverID, http.MethodPost, path, bodyHash)
	sig, err := auth.SignMessage(h.signPriv, payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://relay.example.test"+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Openchamber-Ts", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Openchamber-Sig", sig)
	req.Header.Set("X-Openchamber-Pk", h.pk)
	if tamper != nil {
		tamper(req.Header)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *testHookHost) sync(t *testing.T, hooksList []map[string]any, key *HostEncryptionJwk, tsOverride int64) (int, map[string]map[string]int) {
	t.Helper()
	k := h.encKey
	if key != nil {
		k = *key
	}
	rec := h.call(t, "/h/sync", map[string]any{"encKey": k, "hooks": hooksList}, nil, tsOverride)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var parsed map[string]map[string]int
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	return rec.Code, parsed
}

func (h *testHookHost) collect(t *testing.T, want map[string]int) []CollectedEvent {
	t.Helper()
	rec := h.call(t, "/h/collect", map[string]any{"want": want}, nil, 0)
	if rec.Code != http.StatusOK {
		t.Fatalf("collect status=%d body=%s", rec.Code, rec.Body.String())
	}
	var parsed struct {
		Events []CollectedEvent `json:"events"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	return parsed.Events
}

func (h *testHookHost) ack(t *testing.T, ids []string) int {
	t.Helper()
	rec := h.call(t, "/h/ack", map[string]any{"ids": ids}, nil, 0)
	if rec.Code != http.StatusOK {
		t.Fatalf("ack status=%d body=%s", rec.Code, rec.Body.String())
	}
	var parsed struct {
		Acked int `json:"acked"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	return parsed.Acked
}

type openedEvent struct {
	V          int               `json:"v"`
	ReceivedAt int64             `json:"receivedAt"`
	Headers    map[string]string `json:"headers"`
	Body       string
}

func (h *testHookHost) open(ev CollectedEvent, aadOverride string) (openedEvent, error) {
	raw, err := auth.Base64URLDecode(ev.Blob)
	if err != nil {
		return openedEvent{}, err
	}
	if len(raw) < 1+65+12+16 || raw[0] != 1 {
		return openedEvent{}, io.ErrUnexpectedEOF
	}
	ephemeralRaw := raw[1:66]
	ephemeralPub, err := ecdh.P256().NewPublicKey(ephemeralRaw)
	if err != nil {
		return openedEvent{}, err
	}
	shared, err := h.encPriv.ECDH(ephemeralPub)
	if err != nil {
		return openedEvent{}, err
	}
	aesKey, err := hkdf.Key(sha256.New, shared, ephemeralRaw, hkdfInfo, 32)
	if err != nil {
		return openedEvent{}, err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return openedEvent{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return openedEvent{}, err
	}
	aad := aadOverride
	if aad == "" {
		aad = h.serverID + "." + ev.HookID + "." + ev.ID
	}
	plain, err := gcm.Open(nil, raw[66:78], raw[78:], []byte(aad))
	if err != nil {
		return openedEvent{}, err
	}
	headLen := int(binary.BigEndian.Uint32(plain[:4]))
	var out openedEvent
	if err := json.Unmarshal(plain[4:4+headLen], &out); err != nil {
		return openedEvent{}, err
	}
	out.Body = string(plain[4+headLen:])
	return out, nil
}

func deliver(handler http.Handler, serverID, hookID string, body []byte, hdrs map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://relay.example.test/h/"+serverID+"/"+hookID, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWebhookMailboxLifecycleAndSecurity(t *testing.T) {
	dir := t.TempDir()
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(clock.Load()) }

	var nudgesMu sync.Mutex
	var nudges []string
	store, err := OpenFileStore(FileStoreOptions{
		Dir: dir,
		Nudge: func(serverID string) {
			nudgesMu.Lock()
			nudges = append(nudges, serverID)
			nudgesMu.Unlock()
		},
		SweepInterval: time.Hour,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	handler := NewHandler(store, store.Admit)
	handler.Now = nowFn

	host := newTestHookHost(t, handler, nowFn)
	code, body := host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0)
	if code != 200 || len(body["pending"]) != 0 || len(body["dropped"]) != 0 {
		t.Fatalf("sync failed: code=%d body=%v", code, body)
	}

	payload := `{"action":"opened","marker":"body-text-42"}`
	rec := deliver(handler, host.serverID, testHook, []byte(payload), map[string]string{
		"X-Github-Event":      "pull_request",
		"X-Hub-Signature-256": "sha256=abc",
		"Cf-Connecting-Ip":    "203.0.113.9",
		"X-Forwarded-For":     "203.0.113.9",
		"Forwarded":           "for=203.0.113.9",
		"Via":                 "1.1 proxy",
		"Connection":          "keep-alive, X-Hop-Secret",
		"X-Hop-Secret":        "proxy-internal",
		"Trailer":             "x-checksum",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify nothing stored on disk contains body or event headers in cleartext.
	files, _ := store.MailboxFiles(host.serverID)
	for _, fname := range files {
		raw, _ := os.ReadFile(filepath.Join(dir, host.serverID, fname))
		s := string(raw)
		if strings.Contains(s, "body-text-42") || strings.Contains(s, "pull_request") || strings.Contains(s, "sha256=abc") {
			t.Fatalf("cleartext leaked in %s", fname)
		}
	}

	events := host.collect(t, map[string]int{testHook: 5})
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	opened, err := host.open(events[0], "")
	if err != nil {
		t.Fatalf("decrypt event: %v", err)
	}
	if opened.V != 1 || opened.Body != payload || opened.Headers["x-github-event"] != "pull_request" || opened.Headers["x-hub-signature-256"] != "sha256=abc" {
		t.Fatalf("unexpected opened event: %+v", opened)
	}
	for _, dropped := range []string{"cf-connecting-ip", "x-forwarded-for", "forwarded", "via", "host", "content-length", "connection", "x-hop-secret", "trailer"} {
		if _, exists := opened.Headers[dropped]; exists {
			t.Fatalf("header %q should have been dropped", dropped)
		}
	}
	if _, err := host.open(events[0], host.serverID+"."+testHook+".other"); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	if acked := host.ack(t, []string{events[0].ID}); acked != 1 {
		t.Fatalf("expected acked=1, got %d", acked)
	}
	if len(host.collect(t, map[string]int{testHook: 5})) != 0 {
		t.Fatal("expected empty mailbox after ack")
	}

	// Replay / stale sync protection
	t1 := clock.Load() + 100
	if c, _ := host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, t1); c != 200 {
		t.Fatalf("sync t1 expected 200, got %d", c)
	}
	if c, _ := host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, t1); c != 409 {
		t.Fatalf("replay t1 expected 409, got %d", c)
	}
	if c, _ := host.sync(t, []map[string]any{{"id": testHook, "accepting": false}}, nil, t1+10); c != 200 {
		t.Fatalf("pause expected 200, got %d", c)
	}
	if r := deliver(handler, host.serverID, testHook, []byte("{}"), nil); r.Code != 503 {
		t.Fatalf("paused hook expected 503, got %d", r.Code)
	}

	// Unregister everything: replay guard stays until SignatureWindowMS elapses, then mailbox is deleted
	if c, _ := host.sync(t, []map[string]any{}, nil, t1+20); c != 200 {
		t.Fatalf("unregister expected 200, got %d", c)
	}
	if c, _ := host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, t1+15); c != 409 {
		t.Fatalf("older sync after unregister expected 409, got %d", c)
	}
	files, _ = store.MailboxFiles(host.serverID)
	if len(files) == 0 {
		t.Fatal("replay guard record must stay while window is open")
	}
	clock.Store(t1 + 20 + auth.SignatureWindowMS + 60_000)
	store.Sweep()
	files, _ = store.MailboxFiles(host.serverID)
	if len(files) != 0 {
		t.Fatalf("expected mailbox deleted after replay guard, found %v", files)
	}
}

func TestWebhookLimitsAndDiskFullResilience(t *testing.T) {
	dir := t.TempDir()
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(clock.Load()) }

	var diskFull atomic.Bool
	store, err := OpenFileStore(FileStoreOptions{
		Dir:           dir,
		SweepInterval: time.Hour,
		Now:           nowFn,
		WriteFile: func(path string, data []byte) error {
			if diskFull.Load() {
				return syscall.ENOSPC
			}
			return os.WriteFile(path, data, 0o600)
		},
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	handler := NewHandler(store, store.Admit)
	handler.Now = nowFn
	host := newTestHookHost(t, handler, nowFn)
	host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0)

	for i := 0; i < 3; i++ {
		if r := deliver(handler, host.serverID, testHook, []byte(`{"i":1}`), nil); r.Code != 202 {
			t.Fatalf("deliver %d expected 202, got %d", i, r.Code)
		}
	}

	eventFiles := func() []string {
		files, _ := store.MailboxFiles(host.serverID)
		var out []string
		for _, f := range files {
			if strings.HasSuffix(f, ".event") {
				out = append(out, f)
			}
		}
		sort.Strings(out)
		return out
	}
	if len(eventFiles()) != 3 {
		t.Fatalf("expected 3 event files, got %v", eventFiles())
	}

	diskFull.Store(true)
	// New event fails cleanly with 503 and leaves no orphan.
	if r := deliver(handler, host.serverID, testHook, []byte(`{}`), nil); r.Code != 503 {
		t.Fatalf("expected 503 on ENOSPC, got %d", r.Code)
	}
	if len(eventFiles()) != 3 {
		t.Fatalf("expected still 3 event files, got %v", eventFiles())
	}

	// Ack still deletes event file even though meta.json write fails.
	ev := host.collect(t, map[string]int{testHook: 1})
	if len(ev) != 1 || host.ack(t, []string{ev[0].ID}) != 1 {
		t.Fatal("ack failed on full disk")
	}
	if len(eventFiles()) != 2 {
		t.Fatalf("expected 2 event files after ack, got %v", eventFiles())
	}
	if len(host.collect(t, map[string]int{testHook: 5})) != 2 {
		t.Fatal("acked event must not be returned again")
	}

	// Expiry deletes remaining events and old orphan even on full disk.
	orphan := filepath.Join(dir, host.serverID, "000000000999.event")
	_ = os.WriteFile(orphan, []byte("stale"), 0o600)
	oldTime := nowFn().Add(-2 * time.Hour)
	_ = os.Chtimes(orphan, oldTime, oldTime)

	clock.Store(clock.Load() + HookRetentionMS + 1)
	store.Sweep()
	if len(eventFiles()) != 0 {
		t.Fatalf("expected all event files removed, got %v", eventFiles())
	}

	// Disk recovers: sweep flushes unsaved meta.json and next sync sees dropped=2.
	diskFull.Store(false)
	store.Sweep()
	_, synced := host.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0)
	if synced["dropped"][testHook] != 2 {
		t.Fatalf("expected dropped=2, got %v", synced)
	}
}

func TestWebhookRelayWideLimitsAndAdmission(t *testing.T) {
	dir := t.TempDir()
	nowFn := time.Now
	store, err := OpenFileStore(FileStoreOptions{
		Dir:           dir,
		SweepInterval: time.Hour,
		Now:           nowFn,
		Limits: StoreLimits{
			MaxMailboxes:      2,
			MaxEvents:         3,
			MaxBytes:          10 * 1024 * 1024,
			MaxPendingPerHost: 1,
			MaxInflightBytes:  2 * 1024 * 1024,
		},
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	handler := NewHandler(store, store.Admit)
	a := newTestHookHost(t, handler, nowFn)
	b := newTestHookHost(t, handler, nowFn)
	c := newTestHookHost(t, handler, nowFn)

	if code, _ := a.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0); code != 200 {
		t.Fatalf("a sync: %d", code)
	}
	if code, _ := b.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0); code != 200 {
		t.Fatalf("b sync: %d", code)
	}
	if code, _ := c.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0); code != 503 {
		t.Fatalf("c sync expected 503 relay-full, got %d", code)
	}

	// Admission control: hold one slot for host a -> second delivery returns 503 busy with Retry-After: 5.
	release := store.Admit(a.serverID, MaxHookBody)
	if release == nil {
		t.Fatal("first admit should succeed")
	}
	busy := deliver(handler, a.serverID, testHook, []byte(`{}`), nil)
	if busy.Code != 503 || busy.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected 503 busy with Retry-After: 5, got %d %v", busy.Code, busy.Header())
	}
	// Host calls are never blocked by delivery admission.
	if code, _ := a.sync(t, []map[string]any{{"id": testHook, "accepting": true}}, nil, 0); code != 200 {
		t.Fatalf("host sync while busy expected 200, got %d", code)
	}
	release()
	if r := deliver(handler, a.serverID, testHook, []byte(`{}`), nil); r.Code != 202 {
		t.Fatalf("deliver after release expected 202, got %d", r.Code)
	}
}
