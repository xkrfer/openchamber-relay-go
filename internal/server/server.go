// Package server wires together the HTTP routes, WebSocket upgrades, RelayRooms,
// encrypted shares, webhook mailbox, and optional SQLite usage accounting.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
	"github.com/xkrfer/openchamber-relay-go/internal/hooks"
	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
	"github.com/xkrfer/openchamber-relay-go/internal/relay"
	"github.com/xkrfer/openchamber-relay-go/internal/share"
	"github.com/xkrfer/openchamber-relay-go/internal/usage"
	"github.com/xkrfer/openchamber-relay-go/internal/wsquery"
)

// Config configures a Relay Server instance.
type Config struct {
	UsageDBPath     string
	ShareDir        string
	ShareOrigin     string
	ShareLimits     share.StoreLimits
	HookDir         string
	HooksDisabled   bool
	HookLimits      hooks.StoreLimits
	HookReadTimeout time.Duration
	FlushInterval   time.Duration

	// WebSocket & resource hardening options (all default to safe bounds when zero).
	MaxWSFrameBytes int64
	MaxConnsGlobal  int
	MaxConnsPerIP   int
	MaxRooms        int
	AllowedOrigins  []string
	TrustProxy      bool
	RoomOptions     relay.RoomOptions
}

// Server is the OpenChamber private relay HTTP + WebSocket handler and lifecycle owner.
type Server struct {
	mu    sync.Mutex
	rooms map[string]*relay.Room

	connMu         sync.Mutex
	totalConns     int
	connsByIP      map[string]int
	maxWSFrame     int64
	maxConnsGlobal int
	maxConnsPerIP  int
	maxRooms       int
	allowedOrigins []string
	trustProxy     bool
	roomOpts       relay.RoomOptions
	replayGuard    *wsquery.ReplayGuard

	usageStore    *usage.Store
	shareStore    *share.FileStore
	shareHandler  *share.Handler
	hookStore     *hooks.FileStore
	hookHandler   *hooks.Handler
	hooksDisabled bool

	upgrader websocket.Upgrader

	stopCh   chan struct{}
	stopOnce sync.Once
	doneCh   chan struct{}
}

func normalizeOrigins(raw []string) []string {
	var out []string
	for _, entry := range raw {
		trimmed := strings.TrimSpace(strings.TrimRight(entry, "/"))
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// New initializes all enabled stores and starts background usage flushing / room eviction.
func New(cfg Config) (*Server, error) {
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = protocol.CounterFlushInterval
	}
	if cfg.MaxWSFrameBytes <= 0 {
		cfg.MaxWSFrameBytes = protocol.DefaultMaxWSFrameBytes
	}
	if cfg.MaxConnsGlobal <= 0 {
		cfg.MaxConnsGlobal = protocol.DefaultMaxConnsGlobal
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = protocol.DefaultMaxConnsPerIP
	}
	if cfg.MaxRooms <= 0 {
		cfg.MaxRooms = protocol.DefaultMaxRooms
	}

	s := &Server{
		rooms:          make(map[string]*relay.Room),
		connsByIP:      make(map[string]int),
		maxWSFrame:     cfg.MaxWSFrameBytes,
		maxConnsGlobal: cfg.MaxConnsGlobal,
		maxConnsPerIP:  cfg.MaxConnsPerIP,
		maxRooms:       cfg.MaxRooms,
		allowedOrigins: normalizeOrigins(cfg.AllowedOrigins),
		trustProxy:     cfg.TrustProxy,
		roomOpts:       cfg.RoomOptions,
		replayGuard:    wsquery.NewReplayGuard(),
		hooksDisabled:  cfg.HooksDisabled,
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
	s.upgrader = websocket.Upgrader{
		CheckOrigin: s.checkOrigin,
	}

	if cfg.UsageDBPath != "" {
		us, err := usage.OpenStore(cfg.UsageDBPath)
		if err != nil {
			return nil, err
		}
		s.usageStore = us
	}

	if cfg.ShareDir != "" {
		ss, err := share.OpenFileStore(share.FileStoreOptions{
			Dir:    cfg.ShareDir,
			Limits: cfg.ShareLimits,
			Nudge: func(serverID, shareID string) {
				if room := s.existingRoom(serverID); room != nil {
					room.NotifyShareState(shareID)
				}
			},
		})
		if err != nil {
			log.Printf("[relay] encrypted shares disabled: cannot use %s (%v)", cfg.ShareDir, err)
		} else {
			s.shareStore = ss
			s.shareHandler = share.NewHandler(ss, cfg.ShareOrigin)
		}
	}

	if !cfg.HooksDisabled && cfg.HookDir != "" {
		hs, err := hooks.OpenFileStore(hooks.FileStoreOptions{
			Dir:    cfg.HookDir,
			Limits: cfg.HookLimits,
			Nudge: func(serverID string) {
				if room := s.existingRoom(serverID); room != nil {
					room.NotifyHookEvent()
				}
			},
		})
		if err != nil {
			log.Printf("[relay] webhook mailbox disabled: cannot use %s (%v)", cfg.HookDir, err)
		} else {
			s.hookStore = hs
			s.hookHandler = hooks.NewHandler(hs, hs.Admit)
			if cfg.HookReadTimeout > 0 {
				s.hookHandler.ReadTimeout = cfg.HookReadTimeout
			}
		}
	}

	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(cfg.FlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.flushAndEvictRooms()
				s.replayGuard.Prune(time.Now().UnixMilli())
			}
		}
	}()

	return s, nil
}

func (s *Server) checkOrigin(r *http.Request) bool {
	if len(s.allowedOrigins) == 0 {
		return true
	}
	origin := strings.TrimSpace(strings.TrimRight(r.Header.Get("Origin"), "/"))
	if origin == "" {
		return true
	}
	for _, allowed := range s.allowedOrigins {
		if allowed == "*" || strings.EqualFold(origin, allowed) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := xff
			if idx := strings.IndexByte(xff, ','); idx >= 0 {
				first = xff[:idx]
			}
			if ip := strings.TrimSpace(first); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) admitWSConn(ip string) (func(), bool) {
	s.connMu.Lock()
	if s.totalConns >= s.maxConnsGlobal || s.connsByIP[ip] >= s.maxConnsPerIP {
		s.connMu.Unlock()
		return nil, false
	}
	s.totalConns++
	s.connsByIP[ip]++
	s.connMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.connMu.Lock()
			s.totalConns--
			left := s.connsByIP[ip] - 1
			if left > 0 {
				s.connsByIP[ip] = left
			} else {
				delete(s.connsByIP, ip)
			}
			s.connMu.Unlock()
		})
	}, true
}

// UsageEnabled reports whether SQLite usage accounting is active.
func (s *Server) UsageEnabled() bool { return s.usageStore != nil }

// SharesEnabled reports whether encrypted shares are active.
func (s *Server) SharesEnabled() bool { return s.shareStore != nil }

// HooksEnabled reports whether the webhook mailbox is active.
func (s *Server) HooksEnabled() bool { return s.hookStore != nil }

func (s *Server) existingRoom(serverID string) *relay.Room {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rooms[serverID]
}

func (s *Server) getOrCreateRoom(serverID string) (*relay.Room, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	room := s.rooms[serverID]
	if room == nil {
		if len(s.rooms) >= s.maxRooms {
			return nil, false
		}
		room = relay.NewRoom(serverID, s.roomOpts)
		s.rooms[serverID] = room
	}
	return room, true
}

func (s *Server) flushAndEvictRooms() {
	s.mu.Lock()
	entries := make([]*relay.Room, 0, len(s.rooms))
	for _, r := range s.rooms {
		entries = append(entries, r)
	}
	s.mu.Unlock()

	for _, room := range entries {
		var writeFn func(usage.Delta) error
		if s.usageStore != nil {
			serverID := room.ServerID
			writeFn = func(d usage.Delta) error {
				return s.usageStore.Flush(serverID, d)
			}
		}
		if err := room.FlushUsage(writeFn); err != nil {
			log.Printf("[relay] usage flush failed serverId=%s: %v", room.ServerID, err)
			continue
		}
		if room.IsEmpty() {
			s.mu.Lock()
			// Re-check emptiness under server lock before removing.
			if current, ok := s.rooms[room.ServerID]; ok && current == room && room.IsEmpty() {
				room.Dispose()
				delete(s.rooms, room.ServerID)
			}
			s.mu.Unlock()
		}
	}
}

// Close flushes usage, disposes rooms, and closes all backing stores.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	<-s.doneCh

	if s.shareStore != nil {
		s.shareStore.Close()
	}
	if s.hookStore != nil {
		s.hookStore.Close()
	}

	s.mu.Lock()
	rooms := make([]*relay.Room, 0, len(s.rooms))
	for id, r := range s.rooms {
		rooms = append(rooms, r)
		delete(s.rooms, id)
	}
	s.mu.Unlock()

	for _, room := range rooms {
		if s.usageStore != nil {
			_ = room.FlushUsage(func(d usage.Delta) error {
				return s.usageStore.Flush(room.ServerID, d)
			})
		}
		room.Dispose()
	}

	if s.usageStore != nil {
		_ = s.usageStore.Close()
	}
}

// ServeHTTP handles both standard HTTP requests and WebSocket upgrades on /ws.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		if r.URL.Path != "/ws" {
			writeText(w, http.StatusNotFound, "Not found")
			return
		}
		s.handleWSUpgrade(w, r)
		return
	}

	path := r.URL.Path

	if r.Method == http.MethodGet && path == "/health" {
		writeJSON(w, http.StatusOK, protocol.HealthBody)
		return
	}
	if r.Method == http.MethodGet && path == "/ws" {
		writeText(w, http.StatusUpgradeRequired, "Expected WebSocket upgrade")
		return
	}
	if share.IsSharePath(path) {
		if s.shareHandler == nil {
			writeText(w, http.StatusServiceUnavailable, "Encrypted shares are not available on this relay")
			return
		}
		s.shareHandler.ServeHTTP(w, r)
		return
	}
	if hooks.IsHookPath(path) {
		if s.hookHandler == nil {
			if s.hooksDisabled {
				writeText(w, http.StatusNotFound, "The webhook mailbox is turned off on this relay")
			} else {
				writeText(w, http.StatusNotFound, "The webhook mailbox is not available on this relay")
			}
			return
		}
		s.hookHandler.ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(path, "/usage/") {
		serverID := strings.TrimPrefix(path, "/usage/")
		if serverID != "" && !strings.Contains(serverID, "/") {
			s.handleUsage(w, r, serverID)
			return
		}
	}

	writeText(w, http.StatusNotFound, "Not found")
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request, serverID string) {
	if s.usageStore == nil {
		writeText(w, http.StatusServiceUnavailable, "Usage accounting is not enabled on this relay")
		return
	}
	if !wsquery.IDPattern.MatchString(serverID) {
		writeText(w, http.StatusBadRequest, "Invalid serverId")
		return
	}
	params := r.URL.Query()
	tsParam := params.Get("ts")
	sig := params.Get("sig")
	pkParam := params.Get("pk")
	if tsParam == "" || sig == "" || pkParam == "" {
		writeText(w, http.StatusUnauthorized, "Missing auth parameters")
		return
	}
	ts, ok := auth.ParseTimestamp(tsParam)
	if !ok || !auth.IsFreshTimestamp(ts, time.Now().UnixMilli()) {
		writeText(w, http.StatusUnauthorized, "Signature expired")
		return
	}
	jwk, ok := auth.ParsePublicKeyParam(pkParam)
	if !ok {
		writeText(w, http.StatusForbidden, "Invalid public key")
		return
	}
	if auth.DeriveServerID(jwk) != serverID {
		writeText(w, http.StatusForbidden, "serverId mismatch")
		return
	}
	if !auth.VerifySignature(jwk, auth.BuildUsagePayload(ts, serverID), sig) {
		writeText(w, http.StatusForbidden, "Invalid signature")
		return
	}
	rows, err := s.usageStore.ReadUsage(serverID)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"serverId": serverID,
		"usage":    rows,
	})
}

func newConnectionID() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return "conn_" + hex.EncodeToString(raw[:])
}

func (s *Server) handleWSUpgrade(w http.ResponseWriter, r *http.Request) {
	verdict := wsquery.Validate(r.URL.Query())
	if !verdict.OK {
		writeText(w, verdict.Status, verdict.Message)
		return
	}
	q := verdict.Query

	if !s.checkOrigin(r) {
		writeText(w, http.StatusForbidden, "Origin not allowed")
		return
	}

	releaseConn, admitted := s.admitWSConn(s.clientIP(r))
	if !admitted {
		w.Header().Set("Retry-After", "5")
		writeText(w, http.StatusTooManyRequests, "Too many connections")
		return
	}
	defer releaseConn()

	if q.Role == wsquery.RoleHostControl || q.Role == wsquery.RoleHostData {
		if !s.replayGuard.CheckAndMark(q, time.Now().UnixMilli()) {
			writeText(w, http.StatusConflict, "Handshake already used")
			return
		}
	}

	room, roomOK := s.getOrCreateRoom(q.ServerID)
	if !roomOK {
		w.Header().Set("Retry-After", "5")
		writeText(w, http.StatusServiceUnavailable, "Relay at capacity")
		return
	}

	rawConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[relay] upgrade failed: %v", err)
		return
	}
	ws := relay.NewWSConn(rawConn, s.maxWSFrame)

	var onMessage func(relay.FrameType, []byte)
	var onClose func()
	var onError func(error)

	switch q.Role {
	case wsquery.RoleHostControl:
		onMessage, onClose = room.ConnectHostControl(ws)
		onError = func(error) {
			log.Printf("[relay] socket error role=host-control serverId=%s", q.ServerID)
		}
	case wsquery.RoleHostData:
		onMessage, onClose = room.ConnectHostData(q.ConnectionID, ws)
		onError = func(error) {
			log.Printf("[relay] socket error role=host-data connectionId=%s", q.ConnectionID)
		}
	default: // client
		connID := q.ConnectionID
		if connID == "" {
			connID = newConnectionID()
		}
		if reason := room.ClientRejectionReason(); reason != "" {
			room.RejectClient(connID, ws, reason)
			return
		}
		onMessage, onClose = room.ConnectClient(connID, ws)
		onError = func(error) {
			log.Printf("[relay] socket error role=client connectionId=%s", connID)
		}
	}

	ws.ReadLoop(onMessage, onError, onClose)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(body)
	_, _ = w.Write(b)
}
