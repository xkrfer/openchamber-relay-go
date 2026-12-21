// Package hooks implements the OpenChamber webhook mailbox (/h/*):
// ephemeral ECDH-P256 + HKDF-SHA-256 + AES-256-GCM event encryption,
// per-host mailbox state, relay-wide storage & memory admission limits,
// and an atomic, disk-full-resilient file store.
//
// PRIVACY INVARIANT: an inbound webhook body exists in clear text only in memory
// while the HTTP request is handled, until it is encrypted to the host's public key.
// It is never logged and never written unencrypted.
package hooks

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxHookBody is the maximum inbound webhook payload size (1 MiB).
	MaxHookBody = 1024 * 1024
	// MaxHookHeadersChars is the max serialized JSON size of preserved headers.
	MaxHookHeadersChars = 16 * 1024
	// HookRetention is how long undelivered events are retained (48 hours).
	HookRetention   = 48 * time.Hour
	HookRetentionMS = int64(HookRetention / time.Millisecond)

	// HookRatePerMinute caps accepted events per hook per minute.
	HookRatePerMinute = 60

	// Per-hook and per-host waiting caps.
	MaxWaitingPerHook = 100
	MaxWaitingEvents  = 1000
	MaxWaitingBytes   = 64 * 1024 * 1024

	// MaxHooks is the max number of hooks one host may register.
	MaxHooks = 200

	// DefaultHookIdle is how long an inactive registration is kept (30 days).
	DefaultHookIdle = 30 * 24 * time.Hour

	// Collect and ack bounds.
	MaxCollectEvents = 100
	MaxCollectBytes  = 8 * 1024 * 1024
	MaxAckIDs        = 200
	MaxHostJSONBody  = 64 * 1024

	// Store sweep and orphan cleanup timings.
	DefaultSweepInterval = 15 * time.Minute
	OrphanAge            = 60 * time.Minute
)

var (
	HookIDPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	ServerIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	EncCoordPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// HookIdleDuration parses RELAY_HOOK_IDLE_DAYS (positive float days) or returns DefaultHookIdle.
func HookIdleDuration(days string) time.Duration {
	trimmed := strings.TrimSpace(days)
	if trimmed == "" {
		return DefaultHookIdle
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return DefaultHookIdle
	}
	return time.Duration(v * float64(24*time.Hour))
}

// IsHooksDisabled reports whether RELAY_HOOKS turns the webhook mailbox off.
func IsHooksDisabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "off", "false", "0", "no", "disabled":
		return true
	default:
		return false
	}
}
