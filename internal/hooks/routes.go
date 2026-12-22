package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

const (
	headerTS  = "X-Openchamber-Ts"
	headerSig = "X-Openchamber-Sig"
	headerPK  = "X-Openchamber-Pk"

	// DefaultReadTimeout bounds how long a slow client may hold an inbound
	// webhook admission slot or host JSON request open while streaming its body.
	DefaultReadTimeout = 10 * time.Second
)

var errBodyTooLarge = errors.New("body too large")

// DroppedHeaders matches connection, proxy, and edge headers stripped before encrypting.
var DroppedHeaders = regexp.MustCompile(`^(?:cf-|mf-|x-forwarded-|x-real-ip$|true-client-ip$|forwarded$|via$|host$|connection$|keep-alive$|proxy-|te$|trailer$|transfer-encoding$|upgrade$|content-length$|accept-encoding$|cookie$|cdn-loop$|x-hook-headers$)`)

// EventHeaders filters inbound HTTP headers, removing proxy/hop-by-hop headers and any
// header nominated by the Connection header (RFC 9110 §7.6.1).
func EventHeaders(h http.Header) map[string]string {
	nominated := make(map[string]struct{})
	for _, val := range h.Values("Connection") {
		for _, token := range strings.Split(val, ",") {
			if t := strings.ToLower(strings.TrimSpace(token)); t != "" {
				nominated[t] = struct{}{}
			}
		}
	}
	kept := make(map[string]string)
	for name, values := range h {
		lower := strings.ToLower(name)
		if DroppedHeaders.MatchString(lower) {
			continue
		}
		if _, isNom := nominated[lower]; isNom {
			continue
		}
		kept[lower] = strings.Join(values, ", ")
	}
	return kept
}

// Handler serves all /h and /h/* HTTP routes.
type Handler struct {
	Backend     Backend
	Admit       AdmitFunc
	Now         func() time.Time
	ReadTimeout time.Duration
}

// NewHandler creates an HTTP handler for the webhook mailbox.
func NewHandler(backend Backend, admit AdmitFunc) *Handler {
	return &Handler{
		Backend:     backend,
		Admit:       admit,
		Now:         time.Now,
		ReadTimeout: DefaultReadTimeout,
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (h *Handler) applyReadDeadline(w http.ResponseWriter) {
	if h.ReadTimeout <= 0 {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(h.ReadTimeout))
}

// IsHookPath reports whether pathname belongs to the webhook mailbox.
func IsHookPath(pathname string) bool {
	return pathname == "/h" || strings.HasPrefix(pathname, "/h/")
}

func (h *Handler) nowMs() int64 {
	if h.Now != nil {
		return h.Now().UnixMilli()
	}
	return time.Now().UnixMilli()
}

// ServeHTTP routes /h/* requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeText(w, http.StatusNotFound, "Not found")
		return
	}
	switch r.URL.Path {
	case "/h/sync":
		h.handleHostCall(w, r, OpSync)
		return
	case "/h/collect":
		h.handleHostCall(w, r, OpCollect)
		return
	case "/h/ack":
		h.handleHostCall(w, r, OpAck)
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/h/")
	parts := strings.Split(rest, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		h.handleInbound(w, r, parts[0], parts[1])
		return
	}

	writeText(w, http.StatusNotFound, "Not found")
}

func readLimited(r *http.Request, max int64) ([]byte, error) {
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

func (h *Handler) verifyHost(w http.ResponseWriter, r *http.Request, body []byte) (string, int64, bool) {
	ts, tsOK := auth.ParseTimestamp(r.Header.Get(headerTS))
	sig := r.Header.Get(headerSig)
	pk := r.Header.Get(headerPK)
	if sig == "" || pk == "" || !tsOK {
		writeText(w, http.StatusUnauthorized, "Missing auth headers")
		return "", 0, false
	}
	if !auth.IsFreshTimestamp(ts, h.nowMs()) {
		writeText(w, http.StatusUnauthorized, "Signature expired")
		return "", 0, false
	}
	jwk, ok := auth.ParsePublicKeyParam(pk)
	if !ok {
		writeText(w, http.StatusForbidden, "Invalid public key")
		return "", 0, false
	}
	serverID := auth.DeriveServerID(jwk)
	bodyHash := auth.SHA256Base64URL(body)
	payload := auth.BuildHookPayload(ts, serverID, r.Method, r.URL.Path, bodyHash)
	if !auth.VerifySignature(jwk, payload, sig) {
		writeText(w, http.StatusForbidden, "Invalid signature")
		return "", 0, false
	}
	return serverID, ts, true
}

func (h *Handler) handleHostCall(w http.ResponseWriter, r *http.Request, op HostOp) {
	h.applyReadDeadline(w)
	body, err := readLimited(r, MaxHostJSONBody)
	if err != nil {
		w.Header().Set("Connection", "close")
		if isTimeoutErr(err) {
			writeText(w, http.StatusRequestTimeout, "Request timeout")
			return
		}
		if errors.Is(err, errBodyTooLarge) {
			writeText(w, http.StatusRequestEntityTooLarge, "Body too large")
			return
		}
		writeText(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	serverID, ts, ok := h.verifyHost(w, r, body)
	if !ok {
		return
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil || parsed == nil {
		writeText(w, http.StatusBadRequest, "Invalid body")
		return
	}
	if op == OpAck {
		if ids, ok := parsed["ids"].([]any); ok && len(ids) > MaxAckIDs {
			writeText(w, http.StatusBadRequest, "Too many ids")
			return
		}
	}
	reply, err := h.Backend.Host(serverID, op, parsed, ts)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	writeJSON(w, reply.Status, reply.Body)
}

func (h *Handler) handleInbound(w http.ResponseWriter, r *http.Request, serverID, hookID string) {
	if !ServerIDPattern.MatchString(serverID) || !HookIDPattern.MatchString(hookID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown-hook"})
		return
	}
	headers := EventHeaders(r.Header)
	var hdrBuf bytes.Buffer
	enc := json.NewEncoder(&hdrBuf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(headers)
	if hdrBuf.Len()-1 > MaxHookHeadersChars {
		writeJSON(w, http.StatusRequestHeaderFieldsTooLarge, map[string]string{"error": "headers-too-large"})
		return
	}

	// Reserve room before reading the body: declared Content-Length, else MaxHookBody.
	var declared int64 = -1
	if cl := strings.TrimSpace(r.Header.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil {
			declared = n
		}
	} else if r.ContentLength >= 0 {
		declared = r.ContentLength
	}
	if declared > MaxHookBody {
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "too-large", "limit": MaxHookBody})
		return
	}

	reserve := int64(MaxHookBody)
	if declared >= 0 {
		reserve = declared
	}
	if h.Admit != nil {
		release := h.Admit(serverID, reserve)
		if release == nil {
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
			return
		}
		defer release()
	}

	h.applyReadDeadline(w)
	body, err := readLimited(r, reserve)
	if err != nil {
		if isTimeoutErr(err) {
			w.Header().Set("Connection", "close")
			writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": "timeout"})
			return
		}
		if errors.Is(err, errBodyTooLarge) {
			w.Header().Set("Connection", "close")
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "too-large", "limit": MaxHookBody})
			return
		}
		writeText(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	reply, err := h.Backend.Inbound(serverID, hookID, headers, body)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	writeJSON(w, reply.Status, reply.Body)
}
