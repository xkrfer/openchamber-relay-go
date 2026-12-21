package hooks

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

// ErrMailboxCapacity indicates that relay-wide storage limits (or disk full) cannot
// accept a new mailbox or event right now.
var ErrMailboxCapacity = errors.New("the webhook mailbox on this relay is full")

// HookState tracks whether a registered hook is currently accepting events.
type HookState struct {
	Accepting bool `json:"accepting"`
}

// RateWindow tracks per-minute accepted events for a hook.
type RateWindow struct {
	Minute int64 `json:"minute"`
	Count  int   `json:"count"`
}

// IndexEntry indexes one waiting encrypted event in a host's mailbox.
type IndexEntry struct {
	Key        string `json:"key"`
	ID         string `json:"id"`
	HookID     string `json:"hookId"`
	ReceivedAt int64  `json:"receivedAt"`
	Size       int    `json:"size"`
}

// MailboxMeta is the persisted metadata record (`meta.json`) for one host.
type MailboxMeta struct {
	V          int                   `json:"v"`
	ServerID   *string               `json:"serverId"`
	EncKey     *HostEncryptionJwk    `json:"encKey"`
	Hooks      map[string]HookState  `json:"hooks"`
	Seq        int64                 `json:"seq"`
	Index      []IndexEntry          `json:"index"`
	Dropped    map[string]int        `json:"dropped"`
	Rate       map[string]RateWindow `json:"rate"`
	LastSyncTs int64                 `json:"lastSyncTs,omitempty"`
	LastSyncAt int64                 `json:"lastSyncAt,omitempty"`
}

// PutEvent pairs an event key with its ciphertext blob.
type PutEvent struct {
	Key  string
	Blob []byte
}

// MailboxChange describes one atomic commit to a MailboxStore.
type MailboxChange struct {
	// Meta is the record to keep, or nil to delete the whole mailbox.
	Meta   *MailboxMeta
	Put    *PutEvent
	Remove []string
}

// MailboxStore is the storage backend used by HookMailbox.
type MailboxStore interface {
	ReadMeta() (*MailboxMeta, error)
	ReadEvents(keys []string) (map[string][]byte, error)
	Commit(change MailboxChange) error
}

// Reply is the HTTP status and JSON body returned by a mailbox operation.
type Reply struct {
	Status int
	Body   any
}

// HostOp identifies one of the signed host operations under /h.
type HostOp string

const (
	OpSync    HostOp = "sync"
	OpCollect HostOp = "collect"
	OpAck     HostOp = "ack"
)

// CollectedEvent is one event returned by POST /h/collect.
type CollectedEvent struct {
	ID         string `json:"id"`
	HookID     string `json:"hookId"`
	ReceivedAt int64  `json:"receivedAt"`
	Blob       string `json:"blob"`
}

func emptyMeta() *MailboxMeta {
	return &MailboxMeta{
		V:       1,
		Hooks:   make(map[string]HookState),
		Index:   []IndexEntry{},
		Dropped: make(map[string]int),
		Rate:    make(map[string]RateWindow),
	}
}

func normalizeMeta(m *MailboxMeta) *MailboxMeta {
	if m == nil {
		return emptyMeta()
	}
	if m.Hooks == nil {
		m.Hooks = make(map[string]HookState)
	}
	if m.Index == nil {
		m.Index = []IndexEntry{}
	}
	if m.Dropped == nil {
		m.Dropped = make(map[string]int)
	}
	if m.Rate == nil {
		m.Rate = make(map[string]RateWindow)
	}
	return m
}

func cloneMeta(m *MailboxMeta) *MailboxMeta {
	if m == nil {
		return nil
	}
	cp := &MailboxMeta{
		V:          m.V,
		Seq:        m.Seq,
		LastSyncTs: m.LastSyncTs,
		LastSyncAt: m.LastSyncAt,
		Hooks:      make(map[string]HookState, len(m.Hooks)),
		Index:      make([]IndexEntry, len(m.Index)),
		Dropped:    make(map[string]int, len(m.Dropped)),
		Rate:       make(map[string]RateWindow, len(m.Rate)),
	}
	if m.ServerID != nil {
		s := *m.ServerID
		cp.ServerID = &s
	}
	if m.EncKey != nil {
		k := *m.EncKey
		cp.EncKey = &k
	}
	for k, v := range m.Hooks {
		cp.Hooks[k] = v
	}
	copy(cp.Index, m.Index)
	for k, v := range m.Dropped {
		cp.Dropped[k] = v
	}
	for k, v := range m.Rate {
		cp.Rate[k] = v
	}
	return cp
}

func newEventID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return auth.Base64URLEncode(raw[:])
}

func sameKey(a, b HostEncryptionJwk) bool {
	return a.X == b.X && a.Y == b.Y
}

func waitingOf(meta *MailboxMeta, hookID string) int {
	n := 0
	for _, e := range meta.Index {
		if e.HookID == hookID {
			n++
		}
	}
	return n
}

func waitingBytes(meta *MailboxMeta) int {
	sum := 0
	for _, e := range meta.Index {
		sum += e.Size
	}
	return sum
}

func replayGuardUntil(meta *MailboxMeta) int64 {
	m := meta.LastSyncTs
	if meta.LastSyncAt > m {
		m = meta.LastSyncAt
	}
	return m + auth.SignatureWindowMS
}

// Mailbox implements the webhook mailbox protocol for one host.
type Mailbox struct {
	store  MailboxStore
	nudge  func()
	idleMS int64
	now    func() time.Time
}

// NewMailbox constructs a Mailbox over store.
func NewMailbox(store MailboxStore, nudge func(), idle time.Duration, now func() time.Time) *Mailbox {
	if idle <= 0 {
		idle = DefaultHookIdle
	}
	if now == nil {
		now = time.Now
	}
	return &Mailbox{
		store:  store,
		nudge:  nudge,
		idleMS: int64(idle / time.Millisecond),
		now:    now,
	}
}

func (m *Mailbox) readMeta() (*MailboxMeta, error) {
	stored, err := m.store.ReadMeta()
	if err != nil {
		return nil, err
	}
	return normalizeMeta(stored), nil
}

// Inbound validates, encrypts, and stores one webhook event from an outside service.
func (m *Mailbox) Inbound(serverID, hookID string, headers map[string]string, body []byte) (Reply, error) {
	now := m.now().UnixMilli()
	before, err := m.readMeta()
	if err != nil {
		return Reply{}, err
	}
	if before.ServerID == nil || *before.ServerID != serverID || before.EncKey == nil {
		return Reply{Status: http.StatusNotFound, Body: map[string]string{"error": "unknown-hook"}}, nil
	}
	hookState, exists := before.Hooks[hookID]
	if !exists {
		return Reply{Status: http.StatusNotFound, Body: map[string]string{"error": "unknown-hook"}}, nil
	}
	if !hookState.Accepting {
		return Reply{Status: http.StatusServiceUnavailable, Body: map[string]string{"error": "paused"}}, nil
	}

	id := newEventID()
	plaintext, err := EventPlaintext(now, headers, body)
	if err != nil {
		return Reply{}, err
	}
	blob, err := EncryptToHost(*before.EncKey, plaintext, fmt.Sprintf("%s.%s.%s", serverID, hookID, id))
	if err != nil {
		return Reply{}, err
	}

	meta, err := m.readMeta()
	if err != nil {
		return Reply{}, err
	}
	if meta.EncKey == nil {
		return Reply{Status: http.StatusNotFound, Body: map[string]string{"error": "unknown-hook"}}, nil
	}
	hookState, exists = meta.Hooks[hookID]
	if !exists {
		return Reply{Status: http.StatusNotFound, Body: map[string]string{"error": "unknown-hook"}}, nil
	}
	if !hookState.Accepting {
		return Reply{Status: http.StatusServiceUnavailable, Body: map[string]string{"error": "paused"}}, nil
	}
	if !sameKey(*meta.EncKey, *before.EncKey) {
		return Reply{Status: http.StatusServiceUnavailable, Body: map[string]string{"error": "retry"}}, nil
	}

	minute := now / 60_000
	rate := meta.Rate[hookID]
	if rate.Minute != minute {
		rate = RateWindow{Minute: minute, Count: 0}
	}
	if rate.Count >= HookRatePerMinute {
		return Reply{Status: http.StatusTooManyRequests, Body: map[string]string{"error": "rate-limited"}}, nil
	}
	if waitingOf(meta, hookID) >= MaxWaitingPerHook ||
		len(meta.Index) >= MaxWaitingEvents ||
		waitingBytes(meta)+len(blob) > MaxWaitingBytes {
		return Reply{Status: http.StatusTooManyRequests, Body: map[string]string{"error": "mailbox-full"}}, nil
	}

	rate.Count++
	meta.Rate[hookID] = rate
	meta.Seq++
	key := fmt.Sprintf("event:%012d", meta.Seq)
	meta.Index = append(meta.Index, IndexEntry{
		Key:        key,
		ID:         id,
		HookID:     hookID,
		ReceivedAt: now,
		Size:       len(blob),
	})

	if err := m.store.Commit(MailboxChange{
		Meta: meta,
		Put:  &PutEvent{Key: key, Blob: blob},
	}); err != nil {
		if errors.Is(err, ErrMailboxCapacity) {
			return Reply{Status: http.StatusServiceUnavailable, Body: map[string]string{"error": "relay-full"}}, nil
		}
		return Reply{}, err
	}

	if m.nudge != nil {
		m.nudge()
	}
	return Reply{Status: http.StatusAccepted, Body: map[string]bool{"ok": true}}, nil
}

// Host dispatches a signed sync, collect, or ack call from the owning host.
func (m *Mailbox) Host(serverID string, op HostOp, body map[string]any, ts int64) (Reply, error) {
	switch op {
	case OpSync:
		return m.sync(serverID, body, ts)
	case OpCollect:
		return m.collect(serverID, body)
	default:
		return m.ack(serverID, body)
	}
}

func (m *Mailbox) sync(serverID string, body map[string]any, ts int64) (Reply, error) {
	rawHooks, ok := body["hooks"].([]any)
	if !ok || len(rawHooks) > MaxHooks {
		return Reply{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}, nil
	}
	encKey, ok := ParseHostEncryptionJwk(body["encKey"])
	if !ok {
		return Reply{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}, nil
	}
	nextHooks := make(map[string]HookState, len(rawHooks))
	for _, item := range rawHooks {
		h, ok := item.(map[string]any)
		if !ok {
			return Reply{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}, nil
		}
		id, ok1 := h["id"].(string)
		accepting, ok2 := h["accepting"].(bool)
		if !ok1 || !ok2 {
			return Reply{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}, nil
		}
		nextHooks[id] = HookState{Accepting: accepting}
	}

	meta, err := m.readMeta()
	if err != nil {
		return Reply{}, err
	}
	if ts <= meta.LastSyncTs {
		return Reply{Status: http.StatusConflict, Body: map[string]string{"error": "stale-sync"}}, nil
	}

	keyChanged := meta.EncKey != nil && !sameKey(*meta.EncKey, encKey)
	var removeKeys []string
	kept := make([]IndexEntry, 0, len(meta.Index))
	for _, entry := range meta.Index {
		if _, exists := nextHooks[entry.HookID]; keyChanged || !exists {
			removeKeys = append(removeKeys, entry.Key)
		} else {
			kept = append(kept, entry)
		}
	}

	srv := serverID
	ek := encKey
	meta.ServerID = &srv
	meta.EncKey = &ek
	meta.Hooks = nextHooks
	meta.LastSyncTs = ts
	meta.LastSyncAt = m.now().UnixMilli()
	meta.Index = kept
	for hookID := range meta.Rate {
		if _, exists := nextHooks[hookID]; !exists {
			delete(meta.Rate, hookID)
		}
	}

	pending := make(map[string]int)
	for _, entry := range meta.Index {
		pending[entry.HookID]++
	}
	dropped := meta.Dropped
	if dropped == nil {
		dropped = make(map[string]int)
	}
	meta.Dropped = make(map[string]int)

	if err := m.store.Commit(MailboxChange{
		Meta:   meta,
		Remove: removeKeys,
	}); err != nil {
		if errors.Is(err, ErrMailboxCapacity) {
			return Reply{Status: http.StatusServiceUnavailable, Body: map[string]string{"error": "relay-full"}}, nil
		}
		return Reply{}, err
	}

	return Reply{
		Status: http.StatusOK,
		Body: struct {
			Pending map[string]int `json:"pending"`
			Dropped map[string]int `json:"dropped"`
		}{
			Pending: pending,
			Dropped: dropped,
		},
	}, nil
}

func (m *Mailbox) collect(serverID string, body map[string]any) (Reply, error) {
	want, _ := body["want"].(map[string]any)
	meta, err := m.readMeta()
	if err != nil {
		return Reply{}, err
	}
	if meta.ServerID == nil || *meta.ServerID != serverID {
		return Reply{Status: http.StatusOK, Body: map[string]any{"events": []CollectedEvent{}}}, nil
	}

	var picked []IndexEntry
	taken := make(map[string]int)
	totalBytes := 0
	now := m.now().UnixMilli()

	for _, entry := range meta.Index {
		if now-entry.ReceivedAt >= HookRetentionMS {
			continue
		}
		if want == nil {
			continue
		}
		limitVal, ok := want[entry.HookID].(float64)
		if !ok || float64(taken[entry.HookID]) >= limitVal {
			continue
		}
		if len(picked) >= MaxCollectEvents || (len(picked) > 0 && totalBytes+entry.Size > MaxCollectBytes) {
			break
		}
		picked = append(picked, entry)
		taken[entry.HookID]++
		totalBytes += entry.Size
	}

	events := make([]CollectedEvent, 0, len(picked))
	if len(picked) > 0 {
		keys := make([]string, len(picked))
		for i, e := range picked {
			keys[i] = e.Key
		}
		stored, err := m.store.ReadEvents(keys)
		if err != nil {
			return Reply{}, err
		}
		for _, e := range picked {
			if blob, ok := stored[e.Key]; ok {
				events = append(events, CollectedEvent{
					ID:         e.ID,
					HookID:     e.HookID,
					ReceivedAt: e.ReceivedAt,
					Blob:       auth.Base64URLEncode(blob),
				})
			}
		}
	}
	return Reply{Status: http.StatusOK, Body: map[string]any{"events": events}}, nil
}

func (m *Mailbox) ack(serverID string, body map[string]any) (Reply, error) {
	idSet := make(map[string]struct{})
	if rawIDs, ok := body["ids"].([]any); ok {
		for _, v := range rawIDs {
			if s, ok := v.(string); ok {
				idSet[s] = struct{}{}
			}
		}
	}

	meta, err := m.readMeta()
	if err != nil {
		return Reply{}, err
	}
	if meta.ServerID == nil || *meta.ServerID != serverID {
		return Reply{Status: http.StatusOK, Body: map[string]int{"acked": 0}}, nil
	}

	var removeKeys []string
	kept := make([]IndexEntry, 0, len(meta.Index))
	for _, entry := range meta.Index {
		if _, found := idSet[entry.ID]; found {
			removeKeys = append(removeKeys, entry.Key)
		} else {
			kept = append(kept, entry)
		}
	}
	if len(removeKeys) > 0 {
		meta.Index = kept
		if err := m.store.Commit(MailboxChange{Meta: meta, Remove: removeKeys}); err != nil {
			return Reply{}, err
		}
	}
	return Reply{Status: http.StatusOK, Body: map[string]int{"acked": len(removeKeys)}}, nil
}

// Wake expires events past 48h, drops idle registrations past idleMS, and removes
// empty unregistered mailboxes once their replay-guard window has passed.
func (m *Mailbox) Wake() error {
	stored, err := m.store.ReadMeta()
	if err != nil || stored == nil {
		return err
	}
	stored = normalizeMeta(stored)
	now := m.now().UnixMilli()

	lastSyncAt := stored.LastSyncAt
	if lastSyncAt == 0 {
		lastSyncAt = now
	}
	idle := now-lastSyncAt >= m.idleMS
	if idle || (len(stored.Hooks) == 0 && len(stored.Index) == 0 && now >= replayGuardUntil(stored)) {
		allKeys := make([]string, len(stored.Index))
		for i, e := range stored.Index {
			allKeys[i] = e.Key
		}
		return m.store.Commit(MailboxChange{Meta: nil, Remove: allKeys})
	}

	var expiredKeys []string
	kept := make([]IndexEntry, 0, len(stored.Index))
	for _, entry := range stored.Index {
		if now-entry.ReceivedAt >= HookRetentionMS {
			stored.Dropped[entry.HookID]++
			expiredKeys = append(expiredKeys, entry.Key)
		} else {
			kept = append(kept, entry)
		}
	}
	if len(expiredKeys) > 0 {
		stored.Index = kept
		return m.store.Commit(MailboxChange{Meta: stored, Remove: expiredKeys})
	}
	return nil
}
