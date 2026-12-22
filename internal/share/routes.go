package share

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

const (
	headerTS   = "X-Openchamber-Ts"
	headerSig  = "X-Openchamber-Sig"
	headerPK   = "X-Openchamber-Pk"
	headerMeta = "X-Openchamber-Share"

	maxAuthBody     = 1024
	maxAnswerBody   = MaxAnswerChars + 1024
	maxHostJSONBody = 16 * 1024
)

var errBodyTooLarge = errors.New("body too large")

// Handler serves all /p and /p/* HTTP routes.
type Handler struct {
	Backend     Backend
	ShareOrigin string
	Now         func() time.Time
}

// NewHandler creates an HTTP handler for encrypted shares.
func NewHandler(backend Backend, shareOrigin string) *Handler {
	return &Handler{
		Backend:     backend,
		ShareOrigin: strings.TrimRight(shareOrigin, "/"),
		Now:         time.Now,
	}
}

// IsSharePath reports whether pathname belongs to the share subsystem.
func IsSharePath(pathname string) bool {
	return pathname == "/p" || strings.HasPrefix(pathname, "/p/")
}

func (h *Handler) nowMs() int64 {
	if h.Now != nil {
		return h.Now().UnixMilli()
	}
	return time.Now().UnixMilli()
}

// ServeHTTP routes /p/* requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if path == "/p" {
		if r.Method == http.MethodPost {
			h.handleCreate(w, r)
			return
		}
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if path == "/p/states" {
		if r.Method == http.MethodPost {
			h.handleStates(w, r)
			return
		}
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	rest := strings.TrimPrefix(path, "/p/")
	parts := strings.Split(rest, "/")
	if len(parts) == 1 && parts[0] != "" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			h.handleViewer(w, r)
			return
		}
	} else if len(parts) == 2 && parts[0] != "" {
		id, action := parts[0], parts[1]
		switch {
		case action == "status" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			h.handleStatus(w, r, id)
			return
		case action == "open" && r.Method == http.MethodPost:
			h.handleOpen(w, r, id)
			return
		case action == "answer" && r.Method == http.MethodPost:
			h.handleAnswer(w, r, id)
			return
		case action == "close" && r.Method == http.MethodPost:
			h.handleClose(w, r, id)
			return
		}
	}

	writeText(w, http.StatusNotFound, "Not found")
}

// ReadLimited reads at most max bytes from r.Body without buffering an oversized body.
func ReadLimited(r *http.Request, max int64) ([]byte, error) {
	if r.ContentLength > max {
		return nil, errBodyTooLarge
	}
	if cl := strings.TrimSpace(r.Header.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > max {
			return nil, errBodyTooLarge
		}
	}
	if r.Body == nil {
		return []byte{}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func writeText(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	b, _ := json.Marshal(body)
	_, _ = w.Write(b)
}

func isJSONRequest(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = ct[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

func firstHeaderValue(val string) string {
	if idx := strings.IndexByte(val, ','); idx >= 0 {
		val = val[:idx]
	}
	return strings.TrimSpace(val)
}

func requestOrigin(r *http.Request) string {
	proto := firstHeaderValue(r.Header.Get("X-Forwarded-Proto"))
	scheme := "http"
	if proto == "https" || proto == "http" {
		scheme = proto
	} else if r.TLS != nil {
		scheme = "https"
	}
	host := firstHeaderValue(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = "relay.local"
	}
	return scheme + "://" + host
}

func (h *Handler) verifyHost(w http.ResponseWriter, r *http.Request, body []byte) (string, bool) {
	ts, tsOK := auth.ParseTimestamp(r.Header.Get(headerTS))
	sig := r.Header.Get(headerSig)
	pk := r.Header.Get(headerPK)
	if sig == "" || pk == "" || !tsOK {
		writeText(w, http.StatusUnauthorized, "Missing auth headers")
		return "", false
	}
	if !auth.IsFreshTimestamp(ts, h.nowMs()) {
		writeText(w, http.StatusUnauthorized, "Signature expired")
		return "", false
	}
	jwk, ok := auth.ParsePublicKeyParam(pk)
	if !ok {
		writeText(w, http.StatusForbidden, "Invalid public key")
		return "", false
	}
	serverID := auth.DeriveServerID(jwk)
	bodyHash := auth.SHA256Base64URL(body)
	payload := auth.BuildSharePayload(ts, serverID, r.Method, r.URL.Path, bodyHash, r.Header.Get(headerMeta))
	if !auth.VerifySignature(jwk, payload, sig) {
		writeText(w, http.StatusForbidden, "Invalid signature")
		return "", false
	}
	return serverID, true
}

func newShareID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return auth.Base64URLEncode(raw[:])
}

type shareMetaPayload struct {
	Kind        Kind     `json:"kind"`
	WantsAnswer *bool    `json:"wantsAnswer"`
	ExpiresAt   *float64 `json:"expiresAt"`
	AuthHash    string   `json:"authHash"`
}

func parseShareMeta(headerVal string) (Kind, bool, int64, string, bool) {
	if headerVal == "" {
		return "", false, 0, "", false
	}
	raw, err := auth.Base64URLDecode(headerVal)
	if err != nil {
		return "", false, 0, "", false
	}
	var m shareMetaPayload
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", false, 0, "", false
	}
	if !IsValidKind(m.Kind) || m.WantsAnswer == nil || m.ExpiresAt == nil {
		return "", false, 0, "", false
	}
	exp := *m.ExpiresAt
	if math.IsNaN(exp) || math.IsInf(exp, 0) || math.Trunc(exp) != exp {
		return "", false, 0, "", false
	}
	if !AuthPattern.MatchString(m.AuthHash) {
		return "", false, 0, "", false
	}
	return m.Kind, *m.WantsAnswer, int64(exp), m.AuthHash, true
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	body, err := ReadLimited(r, MaxShareBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			w.Header().Set("Connection", "close")
			writeText(w, http.StatusRequestEntityTooLarge, "Share too large")
			return
		}
		writeText(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if len(body) == 0 {
		writeText(w, http.StatusBadRequest, "Empty share")
		return
	}

	serverID, ok := h.verifyHost(w, r, body)
	if !ok {
		return
	}

	kind, wantsAnswer, expiresAt, authHash, valid := parseShareMeta(r.Header.Get(headerMeta))
	if !valid {
		writeText(w, http.StatusBadRequest, "Invalid share metadata")
		return
	}
	now := h.nowMs()
	if expiresAt < now+MinShareLifetimeMS || expiresAt > now+MaxShareLifetimeMS {
		writeText(w, http.StatusBadRequest, "Invalid expiry")
		return
	}

	id := newShareID()
	if err := h.Backend.PutBlob(id, body); err != nil {
		if errors.Is(err, ErrShareCapacity) {
			w.Header().Set("Retry-After", "60")
			writeText(w, http.StatusServiceUnavailable, "Share storage capacity exceeded")
			return
		}
		writeText(w, http.StatusServiceUnavailable, "Could not create share")
		return
	}
	created, err := h.Backend.Op(id, OpCreate, OpRequest{
		Create: &CreateInput{
			ID:          id,
			ServerID:    serverID,
			Kind:        kind,
			WantsAnswer: wantsAnswer,
			ExpiresAt:   expiresAt,
			AuthHash:    authHash,
		},
	})
	if err != nil || created.Status != http.StatusCreated {
		_ = h.Backend.DeleteBlob(id)
		writeText(w, http.StatusServiceUnavailable, "Could not create share")
		return
	}

	origin := h.ShareOrigin
	if origin == "" {
		origin = strings.TrimRight(requestOrigin(r), "/")
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":        id,
		"url":       origin + "/p/" + id,
		"expiresAt": expiresAt,
	})
}

func (h *Handler) handleStates(w http.ResponseWriter, r *http.Request) {
	body, err := ReadLimited(r, maxHostJSONBody)
	if err != nil {
		w.Header().Set("Connection", "close")
		writeText(w, http.StatusRequestEntityTooLarge, "Body too large")
		return
	}
	serverID, ok := h.verifyHost(w, r, body)
	if !ok {
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.IDs) == 0 || len(req.IDs) > MaxStateBatch {
		writeText(w, http.StatusBadRequest, "Invalid ids")
		return
	}
	for _, id := range req.IDs {
		if !ShareIDPattern.MatchString(id) {
			writeText(w, http.StatusBadRequest, "Invalid ids")
			return
		}
	}

	states := make([]any, len(req.IDs))
	var wg sync.WaitGroup
	for i, id := range req.IDs {
		wg.Add(1)
		go func(idx int, shareID string) {
			defer wg.Done()
			resp, err := h.Backend.Op(shareID, OpHostState, OpRequest{ServerID: serverID})
			if err != nil {
				states[idx] = map[string]string{"id": shareID, "status": "unavailable"}
				return
			}
			if resp.Status == http.StatusNotFound {
				states[idx] = map[string]string{"id": shareID, "status": "missing"}
				return
			}
			if resp.Status < 200 || resp.Status >= 300 {
				states[idx] = map[string]string{"id": shareID, "status": "unavailable"}
				return
			}
			states[idx] = resp.Body
		}(i, id)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"states": states})
}

func (h *Handler) handleClose(w http.ResponseWriter, r *http.Request, id string) {
	if !ShareIDPattern.MatchString(id) {
		writeText(w, http.StatusBadRequest, "Invalid id")
		return
	}
	body, err := ReadLimited(r, maxHostJSONBody)
	if err != nil {
		w.Header().Set("Connection", "close")
		writeText(w, http.StatusRequestEntityTooLarge, "Body too large")
		return
	}
	serverID, ok := h.verifyHost(w, r, body)
	if !ok {
		return
	}
	reply, err := h.Backend.Op(id, OpHostClose, OpRequest{ServerID: serverID})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	writeJSON(w, reply.Status, reply.Body)
}

func (h *Handler) handleViewer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	for k, v := range ViewerSecurityHeaders {
		w.Header().Set(k, v)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(ViewerHTML)
	}
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request, id string) {
	if !ShareIDPattern.MatchString(id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"status": "missing"})
		return
	}
	reply, err := h.Backend.Op(id, OpStatus, OpRequest{})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(reply.Status)
		return
	}
	writeJSON(w, reply.Status, reply.Body)
}

func (h *Handler) handleOpen(w http.ResponseWriter, r *http.Request, id string) {
	if !ShareIDPattern.MatchString(id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"status": "missing"})
		return
	}
	if !isJSONRequest(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "invalid"})
		return
	}
	body, err := ReadLimited(r, maxAuthBody)
	if err != nil {
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "invalid"})
		return
	}
	var payload struct {
		Auth string `json:"auth"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || !AuthPattern.MatchString(payload.Auth) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
		return
	}
	opened, err := h.Backend.Op(id, OpOpen, OpRequest{Auth: payload.Auth})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if opened.Status < 200 || opened.Status >= 300 {
		writeJSON(w, opened.Status, opened.Body)
		return
	}
	blob, err := h.Backend.GetBlob(id)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if blob == nil {
		writeJSON(w, http.StatusGone, map[string]string{"status": "expired"})
		return
	}
	defer blob.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, blob)
}

func (h *Handler) handleAnswer(w http.ResponseWriter, r *http.Request, id string) {
	if !ShareIDPattern.MatchString(id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"status": "missing"})
		return
	}
	if !isJSONRequest(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "invalid"})
		return
	}
	body, err := ReadLimited(r, maxAnswerBody)
	if err != nil {
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "invalid"})
		return
	}
	var payload struct {
		Auth   string `json:"auth"`
		Answer string `json:"answer"`
	}
	if err := json.Unmarshal(body, &payload); err != nil ||
		!AuthPattern.MatchString(payload.Auth) ||
		len(payload.Answer) == 0 ||
		len(payload.Answer) > MaxAnswerChars ||
		!AnswerPattern.MatchString(payload.Answer) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
		return
	}
	reply, err := h.Backend.Op(id, OpAnswer, OpRequest{Auth: payload.Auth, Answer: payload.Answer})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	writeJSON(w, reply.Status, reply.Body)
}
