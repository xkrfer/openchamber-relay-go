// Package protocol defines wire-contract constants shared across the relay server.
// These match the OpenChamber private-relay protocol specification.
package protocol

import "time"

// WebSocket close codes.
const (
	CloseControlReplaced = 4001
	CloseDuplicateClient = 4002
	CloseStuckControl    = 4003
	CloseHostUnavailable = 4008
	CloseLimitExceeded   = 4029
	CloseServiceRestart  = 1012
)

// Client->host frames buffered while the matching host-data socket is absent.
const (
	PendingMaxFrames = 200
	PendingMaxBytes  = 2 * 1024 * 1024 // 2 MiB
)

// Timers.
const (
	StuckControlTimeout  = 15 * time.Second // no host-data for a client -> reset control
	ControlLossGrace     = 30 * time.Second // control gone -> close clients after grace
	CounterFlushInterval = 60 * time.Second // usage flush cadence
)

// Abuse guards (the only limits enforced in v1).
const (
	MaxConcurrentClients    = 16
	MaxClientConnectsPerMin = 60
)

// WebSocket frame & server-wide resource limits.
const (
	DefaultMaxWSFrameBytes = 4 * 1024 * 1024 // 4 MiB
	DefaultMaxConnsGlobal  = 4096
	DefaultMaxConnsPerIP   = 64
	DefaultMaxRooms        = 10_000
)

// HealthResponse is returned by GET /health.
type HealthResponse struct {
	OK bool `json:"ok"`
}

var HealthBody = HealthResponse{
	OK: true,
}
