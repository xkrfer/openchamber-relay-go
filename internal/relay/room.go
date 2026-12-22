package relay

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
	"github.com/xkrfer/openchamber-relay-go/internal/usage"
)

type bufferedFrame struct {
	frameType FrameType
	data      []byte
}

type pendingBuffer struct {
	frames []bufferedFrame
	bytes  int
}

type peer struct {
	conn   Conn
	sendMu sync.Mutex
}

func (p *peer) send(frameType FrameType, data []byte) error {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return p.conn.Send(frameType, data)
}

func (p *peer) close(code int, reason string) {
	_ = p.conn.Close(code, reason)
}

// RoomOptions configures optional timing overrides (mainly for tests).
type RoomOptions struct {
	Now          func() time.Time
	StuckTimeout time.Duration
	ControlGrace time.Duration
}

// Room is the meeting point for one serverId between a host (control + per-connection
// data sockets) and its clients.
type Room struct {
	ServerID string

	mu                 sync.Mutex
	control            *peer
	dataSockets        map[string]*peer
	clients            map[string]*peer
	pending            map[string]*pendingBuffer
	stuckTimers        map[string]*time.Timer
	controlGraceTimer  *time.Timer
	clientConnectTimes []time.Time
	usageDelta         usage.Delta

	now          func() time.Time
	stuckTimeout time.Duration
	controlGrace time.Duration
}

// NewRoom creates a RelayRoom for serverID.
func NewRoom(serverID string, opts ...RoomOptions) *Room {
	var cfg RoomOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StuckTimeout <= 0 {
		cfg.StuckTimeout = protocol.StuckControlTimeout
	}
	if cfg.ControlGrace <= 0 {
		cfg.ControlGrace = protocol.ControlLossGrace
	}
	return &Room{
		ServerID:     serverID,
		dataSockets:  make(map[string]*peer),
		clients:      make(map[string]*peer),
		pending:      make(map[string]*pendingBuffer),
		stuckTimers:  make(map[string]*time.Timer),
		now:          cfg.Now,
		stuckTimeout: cfg.StuckTimeout,
		controlGrace: cfg.ControlGrace,
	}
}

// IsEmpty reports whether the room has no active sockets.
func (r *Room) IsEmpty() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.control == nil && len(r.dataSockets) == 0 && len(r.clients) == 0
}

// Dispose cancels all timers so evicted rooms never leak goroutines or timers.
func (r *Room) Dispose() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.stuckTimers {
		t.Stop()
		delete(r.stuckTimers, id)
	}
	if r.controlGraceTimer != nil {
		r.controlGraceTimer.Stop()
		r.controlGraceTimer = nil
	}
}

// FlushUsage invokes write with the accumulated usage delta. If write returns an error,
// the delta is retained for retry on the next flush cycle.
func (r *Room) FlushUsage(write func(usage.Delta) error) error {
	r.mu.Lock()
	delta := r.usageDelta
	r.mu.Unlock()

	if delta.IsEmpty() {
		return nil
	}
	if write != nil {
		if err := write(delta); err != nil {
			return err
		}
	}

	r.mu.Lock()
	r.usageDelta.BytesUp -= delta.BytesUp
	r.usageDelta.BytesDown -= delta.BytesDown
	r.usageDelta.ClientConnects -= delta.ClientConnects
	r.usageDelta.Messages -= delta.Messages
	// If no new connections pushed peak higher during the write, reset peak to 0.
	if r.usageDelta.PeakConcurrentClients == delta.PeakConcurrentClients {
		r.usageDelta.PeakConcurrentClients = 0
	}
	r.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// Connect & message handling
// ---------------------------------------------------------------------------

type controlMessage struct {
	Type          string   `json:"type"`
	ConnectionID  string   `json:"connectionId,omitempty"`
	ConnectionIDs []string `json:"connectionIds,omitempty"`
	ShareID       string   `json:"shareId,omitempty"`
}

// ConnectHostControl registers a new host-control socket, replacing any existing one,
// and sends the initial `sync` message listing currently waiting clients.
// Returns the handle's close callback and message handler to be wired into ReadLoop.
func (r *Room) ConnectHostControl(ws Conn) (onMessage func(FrameType, []byte), onClose func()) {
	p := &peer{conn: ws}
	// Hold p.sendMu while registering so `sync` is guaranteed to be the first frame sent.
	p.sendMu.Lock()

	r.mu.Lock()
	old := r.control
	r.control = p
	if r.controlGraceTimer != nil {
		r.controlGraceTimer.Stop()
		r.controlGraceTimer = nil
	}
	connIDs := make([]string, 0, len(r.clients))
	for id := range r.clients {
		connIDs = append(connIDs, id)
	}
	r.mu.Unlock()

	if old != nil {
		old.close(protocol.CloseControlReplaced, "Control replaced")
	}

	log.Printf("[relay] host-control connected serverId=%s", r.ServerID)

	syncPayload, _ := json.Marshal(struct {
		Type          string   `json:"type"`
		ConnectionIDs []string `json:"connectionIds"`
	}{
		Type:          "sync",
		ConnectionIDs: connIDs,
	})
	_ = p.conn.Send(TextMessage, syncPayload)
	p.sendMu.Unlock()

	onMessage = func(_ FrameType, _ []byte) {
		r.mu.Lock()
		r.usageDelta.RecordMessage()
		r.mu.Unlock()
		// No host->relay control messages are defined in v1; ignore without parsing.
	}
	onClose = func() {
		r.onControlClose(p)
	}
	return onMessage, onClose
}

// ConnectHostData registers a host-data socket for connectionID, flushing any buffered
// client frames in strict FIFO order before subsequent live frames.
func (r *Room) ConnectHostData(connectionID string, ws Conn) (onMessage func(FrameType, []byte), onClose func()) {
	p := &peer{conn: ws}
	// Hold p.sendMu while registering so buffered frames flush strictly before live frames.
	p.sendMu.Lock()

	r.mu.Lock()
	stale := r.dataSockets[connectionID]
	r.dataSockets[connectionID] = p
	r.clearStuckTimerLocked(connectionID)
	buf := r.pending[connectionID]
	delete(r.pending, connectionID)
	r.mu.Unlock()

	if stale != nil {
		stale.close(1008, "Replaced by new connection")
	}

	log.Printf("[relay] host-data connected serverId=%s connectionId=%s", r.ServerID, connectionID)

	if buf != nil {
		for _, frame := range buf.frames {
			if err := p.conn.Send(frame.frameType, frame.data); err != nil {
				log.Printf("[relay] flush failed connectionId=%s", connectionID)
				break
			}
		}
	}
	p.sendMu.Unlock()

	onMessage = func(ft FrameType, data []byte) {
		r.mu.Lock()
		r.usageDelta.RecordMessage()
		r.usageDelta.RecordFrameDown(int64(len(data)))
		client := r.clients[connectionID]
		r.mu.Unlock()

		if client != nil {
			if err := client.send(ft, data); err != nil {
				log.Printf("[relay] forward host->client failed connectionId=%s", connectionID)
			}
		}
	}
	onClose = func() {
		r.onHostDataClose(connectionID, p)
	}
	return onMessage, onClose
}

// ClientRejectionReason returns a non-empty reason if client abuse guards trigger.
func (r *Room) ClientRejectionReason() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	cutoff := now.Add(-time.Minute)
	kept := r.clientConnectTimes[:0]
	for _, t := range r.clientConnectTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	r.clientConnectTimes = kept

	if len(r.clients) >= protocol.MaxConcurrentClients {
		return "Too many concurrent clients"
	}
	if len(r.clientConnectTimes) >= protocol.MaxClientConnectsPerMin {
		return "Too many connects"
	}
	return ""
}

// RejectClient closes a newly upgraded client WebSocket with 4029.
func (r *Room) RejectClient(connectionID string, ws Conn, reason string) {
	log.Printf("[relay] client rejected serverId=%s connectionId=%s code=%d", r.ServerID, connectionID, protocol.CloseLimitExceeded)
	_ = ws.Close(protocol.CloseLimitExceeded, reason)
}

// ConnectClient registers a client socket, notifies host-control, and arms stuck-control
// detection if no host-data socket is attached yet.
func (r *Room) ConnectClient(connectionID string, ws Conn) (onMessage func(FrameType, []byte), onClose func()) {
	p := &peer{conn: ws}

	r.mu.Lock()
	r.clientConnectTimes = append(r.clientConnectTimes, r.now())
	duplicate := r.clients[connectionID]
	r.clients[connectionID] = p
	r.usageDelta.RecordConnect(int64(len(r.clients)))
	ctrl := r.control
	hasData := r.dataSockets[connectionID] != nil
	if !hasData {
		r.setStuckTimerLocked(connectionID)
	}
	r.mu.Unlock()

	if duplicate != nil {
		duplicate.close(protocol.CloseDuplicateClient, "Duplicate client")
	}

	log.Printf("[relay] client connected serverId=%s connectionId=%s", r.ServerID, connectionID)
	r.sendControl(ctrl, controlMessage{Type: "connected", ConnectionID: connectionID})

	onMessage = func(ft FrameType, data []byte) {
		r.mu.Lock()
		r.usageDelta.RecordMessage()
		r.usageDelta.RecordFrameUp(int64(len(data)))
		target := r.dataSockets[connectionID]
		if target == nil {
			overflow := r.bufferFrameLocked(connectionID, bufferedFrame{frameType: ft, data: append([]byte(nil), data...)})
			r.mu.Unlock()
			if overflow {
				log.Printf("[relay] buffer overflow connectionId=%s code=%d", connectionID, protocol.CloseHostUnavailable)
				p.close(protocol.CloseHostUnavailable, "host unavailable")
			}
			return
		}
		r.mu.Unlock()

		if err := target.send(ft, data); err != nil {
			log.Printf("[relay] forward client->host failed connectionId=%s", connectionID)
		}
	}
	onClose = func() {
		r.onClientClose(connectionID, p)
	}
	return onMessage, onClose
}

func (r *Room) bufferFrameLocked(connectionID string, frame bufferedFrame) (overflow bool) {
	buf := r.pending[connectionID]
	if buf == nil {
		buf = &pendingBuffer{}
		r.pending[connectionID] = buf
	}
	if len(buf.frames)+1 > protocol.PendingMaxFrames || buf.bytes+len(frame.data) > protocol.PendingMaxBytes {
		delete(r.pending, connectionID)
		return true
	}
	buf.frames = append(buf.frames, frame)
	buf.bytes += len(frame.data)
	return false
}

// ---------------------------------------------------------------------------
// Close handling
// ---------------------------------------------------------------------------

func (r *Room) onClientClose(connectionID string, p *peer) {
	r.mu.Lock()
	if r.clients[connectionID] != p {
		r.mu.Unlock()
		return
	}
	delete(r.clients, connectionID)
	delete(r.pending, connectionID)
	r.clearStuckTimerLocked(connectionID)
	hostData := r.dataSockets[connectionID]
	delete(r.dataSockets, connectionID)
	ctrl := r.control
	r.mu.Unlock()

	log.Printf("[relay] client connectionId=%s closed serverId=%s", connectionID, r.ServerID)
	if hostData != nil {
		hostData.close(1001, "Client disconnected")
	}
	r.sendControl(ctrl, controlMessage{Type: "disconnected", ConnectionID: connectionID})
}

func (r *Room) onHostDataClose(connectionID string, p *peer) {
	r.mu.Lock()
	if r.dataSockets[connectionID] != p {
		r.mu.Unlock()
		return
	}
	delete(r.dataSockets, connectionID)
	client := r.clients[connectionID]
	r.mu.Unlock()

	log.Printf("[relay] host-data connectionId=%s closed serverId=%s", connectionID, r.ServerID)
	if client != nil {
		client.close(protocol.CloseServiceRestart, "Host went away, reconnect")
	}
}

func (r *Room) onControlClose(p *peer) {
	r.mu.Lock()
	if r.control != p {
		r.mu.Unlock()
		return
	}
	r.control = nil
	if len(r.clients) > 0 && r.controlGraceTimer == nil {
		r.controlGraceTimer = time.AfterFunc(r.controlGrace, r.onControlGraceExpired)
	}
	r.mu.Unlock()

	log.Printf("[relay] host-control closed serverId=%s", r.ServerID)
}

func (r *Room) onControlGraceExpired() {
	r.mu.Lock()
	r.controlGraceTimer = nil
	if r.control != nil {
		r.mu.Unlock()
		return
	}
	clients := make([]*peer, 0, len(r.clients))
	for _, c := range r.clients {
		clients = append(clients, c)
	}
	r.mu.Unlock()

	// Let each client's close handler remove it and close its paired host-data socket.
	for _, c := range clients {
		c.close(protocol.CloseServiceRestart, "Host went away, reconnect")
	}
}

// ---------------------------------------------------------------------------
// Timers & control nudges
// ---------------------------------------------------------------------------

func (r *Room) setStuckTimerLocked(connectionID string) {
	r.clearStuckTimerLocked(connectionID)
	r.stuckTimers[connectionID] = time.AfterFunc(r.stuckTimeout, func() {
		r.mu.Lock()
		delete(r.stuckTimers, connectionID)
		client := r.clients[connectionID]
		if client == nil || r.dataSockets[connectionID] != nil {
			r.mu.Unlock()
			return
		}
		ctrl := r.control
		r.mu.Unlock()

		if ctrl != nil {
			log.Printf("[relay] stuck control reset connectionId=%s code=%d", connectionID, protocol.CloseStuckControl)
			// Close without unregistering: onControlClose runs and starts the control-loss grace window.
			ctrl.close(protocol.CloseStuckControl, "Control unresponsive")
			return
		}

		// No host-control is present in this room; do not allow an unauthenticated client to park forever.
		log.Printf("[relay] closing unattached client without host connectionId=%s code=%d", connectionID, protocol.CloseHostUnavailable)
		client.close(protocol.CloseHostUnavailable, "Host unavailable")
	})
}

func (r *Room) clearStuckTimerLocked(connectionID string) {
	if t, ok := r.stuckTimers[connectionID]; ok {
		t.Stop()
		delete(r.stuckTimers, connectionID)
	}
}

// NotifyShareState nudges the live host-control socket that a share was opened or answered.
func (r *Room) NotifyShareState(shareID string) {
	r.mu.Lock()
	ctrl := r.control
	r.mu.Unlock()
	r.sendControl(ctrl, controlMessage{Type: "share-state", ShareID: shareID})
}

// NotifyHookEvent nudges the live host-control socket that a webhook event is waiting.
func (r *Room) NotifyHookEvent() {
	r.mu.Lock()
	ctrl := r.control
	r.mu.Unlock()
	r.sendControl(ctrl, controlMessage{Type: "hook-event"})
}

func (r *Room) sendControl(ctrl *peer, msg controlMessage) {
	if ctrl == nil {
		return
	}
	b, _ := json.Marshal(msg)
	if err := ctrl.send(TextMessage, b); err != nil {
		log.Printf("[relay] control send failed")
	}
}
