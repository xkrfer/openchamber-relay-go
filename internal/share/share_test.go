package share

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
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

type shareKeys struct {
	auth      string
	authBytes []byte
	encKey    []byte
}

func deriveShareKeys(t *testing.T, linkKey []byte, pin string) shareKeys {
	t.Helper()
	authBytes, err := hkdf.Key(sha256.New, linkKey, []byte(pin), "openchamber-share-v1 auth", 32)
	if err != nil {
		t.Fatalf("hkdf auth: %v", err)
	}
	encKey, err := hkdf.Key(sha256.New, linkKey, []byte(pin), "openchamber-share-v1 enc", 32)
	if err != nil {
		t.Fatalf("hkdf enc: %v", err)
	}
	return shareKeys{
		auth:      auth.Base64URLEncode(authBytes),
		authBytes: authBytes,
		encKey:    encKey,
	}
}

func sealShareBlob(t *testing.T, key []byte, value any, aad string) []byte {
	t.Helper()
	plain, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	iv := make([]byte, 12)
	_, _ = rand.Read(iv)
	sealed := gcm.Seal(nil, iv, plain, []byte(aad))
	out := make([]byte, 1+12+len(sealed))
	out[0] = 1
	copy(out[1:13], iv)
	copy(out[13:], sealed)
	return out
}

func unsealShareBlob(t *testing.T, key, blob []byte, aad string) map[string]any {
	t.Helper()
	if len(blob) < 13+16 || blob[0] != 1 {
		t.Fatalf("invalid blob length/version")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	plain, err := gcm.Open(nil, blob[1:13], blob[13:], []byte(aad))
	if err != nil {
		t.Fatalf("gcm open: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

type testHost struct {
	priv     *ecdsa.PrivateKey
	jwk      auth.PublicKeyJwk
	serverID string
	pk       string
	handler  http.Handler
	now      func() time.Time
}

func newTestHost(t *testing.T, handler http.Handler, now func() time.Time) *testHost {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	var xb, yb [32]byte
	priv.X.FillBytes(xb[:])
	priv.Y.FillBytes(yb[:])
	jwk := auth.PublicKeyJwk{Kty: "EC", Crv: "P-256", X: auth.Base64URLEncode(xb[:]), Y: auth.Base64URLEncode(yb[:])}
	serverID := auth.DeriveServerID(jwk)
	pk := auth.Base64URLEncode([]byte(auth.CanonicalJWK(jwk)))
	return &testHost{priv: priv, jwk: jwk, serverID: serverID, pk: pk, handler: handler, now: now}
}

func (h *testHost) call(t *testing.T, method, path string, body []byte, meta string, tamper func(http.Header)) *httptest.ResponseRecorder {
	t.Helper()
	ts := h.now().UnixMilli()
	bodyHash := auth.SHA256Base64URL(body)
	payload := auth.BuildSharePayload(ts, h.serverID, method, path, bodyHash, meta)
	sig, err := auth.SignMessage(h.priv, payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	req := httptest.NewRequest(method, "https://relay.example.test"+path, bytes.NewReader(body))
	req.Header.Set("X-Openchamber-Ts", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Openchamber-Sig", sig)
	req.Header.Set("X-Openchamber-Pk", h.pk)
	if meta != "" {
		req.Header.Set("X-Openchamber-Share", meta)
	}
	if tamper != nil {
		tamper(req.Header)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func metaHeaderValue(v any) string {
	b, _ := json.Marshal(v)
	return auth.Base64URLEncode(b)
}

func (h *testHost) createShare(t *testing.T, expiresAt int64) (*httptest.ResponseRecorder, shareKeys) {
	t.Helper()
	linkKey := make([]byte, 32)
	_, _ = rand.Read(linkKey)
	keys := deriveShareKeys(t, linkKey, "482913")
	doc := map[string]any{"v": 1, "title": "Migration schema", "html": "<p>Pick one</p>"}
	blob := sealShareBlob(t, keys.encKey, doc, "openchamber-share-v1 document")
	authHash := auth.SHA256Base64URL(keys.authBytes)
	if expiresAt == 0 {
		expiresAt = h.now().UnixMilli() + 2*86_400_000
	}
	meta := metaHeaderValue(map[string]any{
		"kind":        "questionnaire",
		"wantsAnswer": true,
		"expiresAt":   expiresAt,
		"authHash":    authHash,
	})
	rec := h.call(t, http.MethodPost, "/p", blob, meta, nil)
	return rec, keys
}

func browserRequest(handler http.Handler, method, path string, body any, contentType string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "https://share.example.test"+path, r)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestShareRoundTripLockoutExpiryAndIsolation(t *testing.T) {
	dir := t.TempDir()
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	nowFn := func() time.Time { return time.UnixMilli(clock.Load()) }

	var nudgesMu sync.Mutex
	var nudges []string
	store, err := OpenFileStore(FileStoreOptions{
		Dir: dir,
		Nudge: func(_ string, shareID string) {
			nudgesMu.Lock()
			nudges = append(nudges, shareID)
			nudgesMu.Unlock()
		},
		SweepInterval: time.Hour,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	handler := NewHandler(store, "https://share.example.test")
	handler.Now = nowFn
	owner := newTestHost(t, handler, nowFn)
	stranger := newTestHost(t, handler, nowFn)

	// 1. Round trip: create -> status -> wrong PIN -> open -> answer -> states -> close
	rec, keys := owner.createShare(t, 0)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID        string `json:"id"`
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.URL != "https://share.example.test/p/"+created.ID {
		t.Fatalf("unexpected url: %s", created.URL)
	}

	// Viewer + CSP
	viewer := browserRequest(handler, http.MethodGet, "/p/"+created.ID, nil, "")
	if viewer.Code != http.StatusOK {
		t.Fatalf("viewer status=%d", viewer.Code)
	}
	csp := viewer.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self'") || !strings.Contains(csp, "frame-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("unexpected csp: %s", csp)
	}
	if viewer.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options")
	}
	if !strings.Contains(viewer.Body.String(), `sandbox="allow-scripts allow-forms"`) {
		t.Fatalf("viewer missing sandbox iframe")
	}

	// Status
	statusRec := browserRequest(handler, http.MethodGet, "/p/"+created.ID+"/status", nil, "")
	var st map[string]any
	_ = json.Unmarshal(statusRec.Body.Bytes(), &st)
	if st["status"] != "open" || st["attemptsLeft"] != float64(MaxPinFailures) {
		t.Fatalf("unexpected status: %v", st)
	}

	// Wrong PIN
	wrongKeys := deriveShareKeys(t, make([]byte, 32), "000000")
	refused := browserRequest(handler, http.MethodPost, "/p/"+created.ID+"/open", map[string]string{"auth": wrongKeys.auth}, "application/json")
	if refused.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", refused.Code)
	}

	// Right PIN
	opened := browserRequest(handler, http.MethodPost, "/p/"+created.ID+"/open", map[string]string{"auth": keys.auth}, "application/json")
	if opened.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", opened.Code, opened.Body.String())
	}
	doc := unsealShareBlob(t, keys.encKey, opened.Body.Bytes(), "openchamber-share-v1 document")
	if doc["title"] != "Migration schema" {
		t.Fatalf("unexpected decrypted doc: %v", doc)
	}

	// Answer
	ans := auth.Base64URLEncode(sealShareBlob(t, keys.encKey, map[string]any{"v": 1, "data": map[string]string{"pick": "B"}, "summary": "Picked B"}, "openchamber-share-v1 answer"))
	if r := browserRequest(handler, http.MethodPost, "/p/"+created.ID+"/answer", map[string]string{"auth": keys.auth, "answer": ans}, "application/json"); r.Code != http.StatusOK {
		t.Fatalf("answer expected 200, got %d %s", r.Code, r.Body.String())
	}
	if r := browserRequest(handler, http.MethodPost, "/p/"+created.ID+"/answer", map[string]string{"auth": keys.auth, "answer": ans}, "application/json"); r.Code != http.StatusConflict {
		t.Fatalf("second answer expected 409, got %d", r.Code)
	}

	nudgesMu.Lock()
	nudgeCount := len(nudges)
	nudgesMu.Unlock()
	if nudgeCount != 2 {
		t.Fatalf("expected 2 nudges, got %d", nudgeCount)
	}

	// Stranger cannot read or close
	strangerStates := stranger.call(t, http.MethodPost, "/p/states", []byte(`{"ids":["`+created.ID+`"]}`), "", nil)
	if !strings.Contains(strangerStates.Body.String(), `"unavailable"`) {
		t.Fatalf("stranger states: %s", strangerStates.Body.String())
	}
	if r := stranger.call(t, http.MethodPost, "/p/"+created.ID+"/close", []byte(`{}`), "", nil); r.Code != http.StatusForbidden {
		t.Fatalf("stranger close expected 403, got %d", r.Code)
	}

	// Owner close hands over answer and removes blob
	closed := owner.call(t, http.MethodPost, "/p/"+created.ID+"/close", []byte(`{}`), "", nil)
	if closed.Code != http.StatusOK {
		t.Fatalf("close expected 200, got %d", closed.Code)
	}
	var closedBody map[string]any
	_ = json.Unmarshal(closed.Body.Bytes(), &closedBody)
	if closedBody["closed"] != true || closedBody["answer"] != ans {
		t.Fatalf("unexpected close body: %v", closedBody)
	}
	if _, err := os.Stat(filepath.Join(dir, created.ID+".blob")); !os.IsNotExist(err) {
		t.Fatalf("expected blob deleted after close")
	}

	// 2. Five wrong PINs lock the link
	rec2, keys2 := owner.createShare(t, 0)
	var created2 struct{ ID string }
	_ = json.Unmarshal(rec2.Body.Bytes(), &created2)
	for i := 1; i < MaxPinFailures; i++ {
		if r := browserRequest(handler, http.MethodPost, "/p/"+created2.ID+"/open", map[string]string{"auth": wrongKeys.auth}, "application/json"); r.Code != http.StatusForbidden {
			t.Fatalf("attempt %d expected 403, got %d", i, r.Code)
		}
	}
	if r := browserRequest(handler, http.MethodPost, "/p/"+created2.ID+"/open", map[string]string{"auth": wrongKeys.auth}, "application/json"); r.Code != http.StatusLocked {
		t.Fatalf("5th wrong PIN expected 423, got %d", r.Code)
	}
	if r := browserRequest(handler, http.MethodPost, "/p/"+created2.ID+"/open", map[string]string{"auth": keys2.auth}, "application/json"); r.Code != http.StatusLocked {
		t.Fatalf("locked share must reject right PIN with 423, got %d", r.Code)
	}

	// 3. Concurrent answers: exactly one wins
	rec3, keys3 := owner.createShare(t, 0)
	var created3 struct{ ID string }
	_ = json.Unmarshal(rec3.Body.Bytes(), &created3)
	codes := make([]int, 3)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			a := auth.Base64URLEncode(sealShareBlob(t, keys3.encKey, map[string]any{"v": 1, "i": idx}, "openchamber-share-v1 answer"))
			r := browserRequest(handler, http.MethodPost, "/p/"+created3.ID+"/answer", map[string]string{"auth": keys3.auth, "answer": a}, "application/json")
			codes[idx] = r.Code
		}(i)
	}
	wg.Wait()
	sort.Ints(codes)
	if codes[0] != 200 || codes[1] != 409 || codes[2] != 409 {
		t.Fatalf("expected [200 409 409], got %v", codes)
	}

	// 4. Content-Type & size validation
	if r := browserRequest(handler, http.MethodPost, "/p/"+created3.ID+"/open", map[string]string{"auth": keys3.auth}, "text/plain"); r.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", r.Code)
	}
	if r := browserRequest(handler, http.MethodPost, "/p/"+created3.ID+"/answer", map[string]string{"auth": keys3.auth, "answer": strings.Repeat("A", 200*1024)}, "application/json"); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", r.Code)
	}

	// 5. Expiry drops blob, keeps uncollected answer, then purges everything
	rec4, keys4 := owner.createShare(t, 0)
	var created4 struct {
		ID        string `json:"id"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	_ = json.Unmarshal(rec4.Body.Bytes(), &created4)
	ans4 := auth.Base64URLEncode(sealShareBlob(t, keys4.encKey, map[string]any{"v": 1}, "openchamber-share-v1 answer"))
	if r := browserRequest(handler, http.MethodPost, "/p/"+created4.ID+"/answer", map[string]string{"auth": keys4.auth, "answer": ans4}, "application/json"); r.Code != http.StatusOK {
		t.Fatalf("answer4 expected 200, got %d", r.Code)
	}
	record4, _ := store.Record(created4.ID)
	clock.Store(record4.ExpiresAt + 1)
	store.Sweep()
	if _, err := os.Stat(filepath.Join(dir, created4.ID+".blob")); !os.IsNotExist(err) {
		t.Fatal("blob should be deleted on expiry")
	}
	states4 := owner.call(t, http.MethodPost, "/p/states", []byte(`{"ids":["`+created4.ID+`"]}`), "", nil)
	if !strings.Contains(states4.Body.String(), ans4) {
		t.Fatalf("uncollected answer must survive expiry: %s", states4.Body.String())
	}
	clock.Store(record4.PurgeAt + 1)
	store.Sweep()
	if r := browserRequest(handler, http.MethodGet, "/p/"+created4.ID+"/status", nil, ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after purge, got %d", r.Code)
	}
}

func TestShareStoreFailingDiskCleanup(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenFileStore(FileStoreOptions{Dir: dir, SweepInterval: time.Hour})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	id := strings.Repeat("C", 22)
	// Non-empty directory at target path forces rename failure.
	if err := os.Mkdir(filepath.Join(dir, id+".blob"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".blob", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PutBlob(id, []byte{1, 2, 3}); err == nil {
		t.Fatal("expected PutBlob error")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestShareStoreQuotaAndDiskFull(t *testing.T) {
	dir := t.TempDir()
	nowFn := func() time.Time { return time.Now() }
	var failENOSPC atomic.Bool

	store, err := OpenFileStore(FileStoreOptions{
		Dir:           dir,
		SweepInterval: time.Hour,
		Now:           nowFn,
		Limits: StoreLimits{
			MaxBytes:  512,
			MaxShares: 2,
		},
		WriteFile: func(path string, data []byte) error {
			if failENOSPC.Load() {
				return syscall.ENOSPC
			}
			return defaultWriteFileSynced(path, data)
		},
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer store.Close()

	handler := NewHandler(store, "https://share.example.test")
	handler.Now = nowFn
	owner := newTestHost(t, handler, nowFn)

	// Share 1 succeeds
	rec1, _ := owner.createShare(t, 0)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("share 1 expected 201, got %d: %s", rec1.Code, rec1.Body.String())
	}
	var c1 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec1.Body.Bytes(), &c1)

	// Share 2 succeeds (2 shares, within 512 bytes)
	rec2, _ := owner.createShare(t, 0)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("share 2 expected 201, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// Share 3 exceeds MaxShares=2 -> 503 with Retry-After
	rec3, _ := owner.createShare(t, 0)
	if rec3.Code != http.StatusServiceUnavailable || rec3.Header().Get("Retry-After") == "" {
		t.Fatalf("share 3 expected 503 with Retry-After, got %d headers=%v", rec3.Code, rec3.Header())
	}

	// Closing share 1 deletes its blob and frees capacity
	closeRec := owner.call(t, http.MethodPost, "/p/"+c1.ID+"/close", []byte(`{}`), "", nil)
	if closeRec.Code != http.StatusOK {
		t.Fatalf("close share 1 failed: %d %s", closeRec.Code, closeRec.Body.String())
	}
	if u := store.Usage(); u.Shares != 1 {
		t.Fatalf("expected 1 active share after close, got %+v", u)
	}

	// Disk full (ENOSPC) -> 503 without leaking usage counters
	failENOSPC.Store(true)
	recENOSPC, _ := owner.createShare(t, 0)
	if recENOSPC.Code != http.StatusServiceUnavailable {
		t.Fatalf("ENOSPC expected 503, got %d", recENOSPC.Code)
	}
	if u := store.Usage(); u.Shares != 1 {
		t.Fatalf("usage leaked after ENOSPC: %+v", u)
	}

	// Recovery once disk space returns
	failENOSPC.Store(false)
	rec4, _ := owner.createShare(t, 0)
	if rec4.Code != http.StatusCreated {
		t.Fatalf("share 4 after recovery expected 201, got %d: %s", rec4.Code, rec4.Body.String())
	}
}
