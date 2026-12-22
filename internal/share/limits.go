// Package share implements encrypted shares (/p/*): a pure state machine,
// embedded static browser viewer, signed host & PIN-gated browser HTTP routes,
// and an atomic file-backed store.
//
// PRIVACY INVARIANT: the relay only ever stores ciphertext and SHA-256(auth).
package share

import (
	"errors"
	"regexp"
	"time"
)

// ErrShareCapacity is returned when relay-wide share disk or count quotas are exceeded
// or the underlying filesystem runs out of space.
var ErrShareCapacity = errors.New("share storage capacity exceeded")

// StoreLimits bounds relay-wide share disk usage and share count.
type StoreLimits struct {
	MaxBytes  int64
	MaxShares int
}

// DefaultStoreLimits returns default relay-wide share quotas (1 GiB / 1000 shares).
func DefaultStoreLimits() StoreLimits {
	return StoreLimits{
		MaxBytes:  1024 * 1024 * 1024,
		MaxShares: 1000,
	}
}

// Kind identifies the shared document kind.
type Kind string

const (
	KindQuestionnaire Kind = "questionnaire"
	KindWalkthrough   Kind = "walkthrough"
	KindPage          Kind = "page"
)

// IsValidKind reports whether k is one of the supported share kinds.
func IsValidKind(k Kind) bool {
	switch k {
	case KindQuestionnaire, KindWalkthrough, KindPage:
		return true
	default:
		return false
	}
}

const (
	// MaxShareBytes is the maximum ciphertext size of one shared document (32 MiB).
	MaxShareBytes = 32 * 1024 * 1024
	// MaxAnswerChars is the maximum encrypted answer length (base64url text).
	MaxAnswerChars = 96 * 1024

	MinShareLifetime   = 5 * time.Minute
	MaxShareLifetime   = 7 * 24 * time.Hour
	TombstoneDuration  = 7 * 24 * time.Hour
	MinShareLifetimeMS = int64(MinShareLifetime / time.Millisecond)
	MaxShareLifetimeMS = int64(MaxShareLifetime / time.Millisecond)
	TombstoneMS        = int64(TombstoneDuration / time.Millisecond)

	MaxPinFailures   = 5
	MaxRecordedOpens = 20
	MaxStateBatch    = 50

	DefaultSweepInterval = 15 * time.Minute
	OrphanAge            = 60 * time.Minute
)

var (
	ShareIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	AuthPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	AnswerPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)
