package wsquery

import (
	"crypto/sha256"
	"sync"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

const (
	// DefaultReplayTTLMS exceeds the +/- 5-minute signature freshness window so a
	// captured signed handshake URL cannot expire from the replay cache while still fresh.
	DefaultReplayTTLMS = 2*auth.SignatureWindowMS + 60_000
	defaultMaxEntries  = 100_000
)

// ReplayGuard enforces one-time use for authenticated host WebSocket handshakes
// without changing the wire protocol.
type ReplayGuard struct {
	mu         sync.Mutex
	seen       map[[32]byte]int64
	ttlMS      int64
	maxEntries int
}

// NewReplayGuard creates a ReplayGuard with default TTL and capacity bounds.
func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{
		seen:       make(map[[32]byte]int64),
		ttlMS:      DefaultReplayTTLMS,
		maxEntries: defaultMaxEntries,
	}
}

func replayKey(q Query) [32]byte {
	h := sha256.New()
	h.Write([]byte(q.Role))
	h.Write([]byte{0})
	h.Write([]byte(q.ServerID))
	h.Write([]byte{0})
	h.Write([]byte(q.ConnectionID))
	h.Write([]byte{0})
	h.Write([]byte(q.TS))
	h.Write([]byte{0})
	h.Write([]byte(q.Sig))
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// CheckAndMark records a verified host handshake signature. Returns true on first
// use and false if the same signed handshake has already been consumed.
func (g *ReplayGuard) CheckAndMark(q Query, nowMs int64) bool {
	if q.Role != RoleHostControl && q.Role != RoleHostData {
		return true
	}
	key := replayKey(q)

	g.mu.Lock()
	defer g.mu.Unlock()

	if exp, ok := g.seen[key]; ok {
		if exp > nowMs {
			return false
		}
		delete(g.seen, key)
	}

	if len(g.seen) >= g.maxEntries {
		for k, exp := range g.seen {
			if exp <= nowMs {
				delete(g.seen, k)
			}
		}
		// If still at capacity after pruning expired entries, evict the soonest-expiring entry.
		if len(g.seen) >= g.maxEntries {
			var oldestKey [32]byte
			var oldestExp int64 = 1<<63 - 1
			for k, exp := range g.seen {
				if exp < oldestExp {
					oldestExp = exp
					oldestKey = k
				}
			}
			delete(g.seen, oldestKey)
		}
	}

	g.seen[key] = nowMs + g.ttlMS
	return true
}

// Prune removes expired entries from the replay cache.
func (g *ReplayGuard) Prune(nowMs int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range g.seen {
		if exp <= nowMs {
			delete(g.seen, k)
		}
	}
}
