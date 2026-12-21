package share

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

// Status describes the lifecycle state of a share.
type Status string

const (
	StatusOpen      Status = "open"
	StatusLocked    Status = "locked"
	StatusAnswered  Status = "answered"
	StatusExpired   Status = "expired"
	StatusCancelled Status = "cancelled"
)

// Record is the persisted state of one share (wire-compatible with the Node/CF JSON format).
type Record struct {
	V           int     `json:"v"`
	ID          string  `json:"id"`
	ServerID    string  `json:"serverId"`
	Kind        Kind    `json:"kind"`
	WantsAnswer bool    `json:"wantsAnswer"`
	CreatedAt   int64   `json:"createdAt"`
	ExpiresAt   int64   `json:"expiresAt"`
	PurgeAt     int64   `json:"purgeAt"`
	AuthHash    string  `json:"authHash"`
	PinFailures int     `json:"pinFailures"`
	Locked      bool    `json:"locked"`
	Opens       []int64 `json:"opens"`
	Answer      *string `json:"answer"`
	AnsweredAt  *int64  `json:"answeredAt"`
	ClosedAt    *int64  `json:"closedAt"`
	Cancelled   bool    `json:"cancelled"`
}

// CreateInput holds parameters for creating a new share record.
type CreateInput struct {
	ID          string
	ServerID    string
	Kind        Kind
	WantsAnswer bool
	ExpiresAt   int64
	AuthHash    string
}

// Op identifies a serialized state-machine operation on a share.
type Op string

const (
	OpCreate    Op = "/create"
	OpStatus    Op = "/status"
	OpOpen      Op = "/open"
	OpAnswer    Op = "/answer"
	OpHostState Op = "/host/state"
	OpHostClose Op = "/host/close"
)

// OpRequest carries the typed payload for ApplyOp.
type OpRequest struct {
	Create   *CreateInput
	Auth     string
	Answer   string
	ServerID string
}

// OpReply is the HTTP status and JSON body returned by an operation.
type OpReply struct {
	Status int
	Body   any
}

// OpOutcome pairs the HTTP reply with persistence/cleanup side effects.
type OpOutcome struct {
	Status     int
	Body       any
	Write      *Record
	WakeAt     int64
	Nudge      bool
	DeleteBlob bool
}

// PublicView is what anyone holding the link may learn before entering the PIN.
type PublicView struct {
	Status       Status `json:"status"`
	Kind         Kind   `json:"kind"`
	WantsAnswer  bool   `json:"wantsAnswer"`
	ExpiresAt    int64  `json:"expiresAt"`
	AnsweredAt   *int64 `json:"answeredAt"`
	AttemptsLeft int    `json:"attemptsLeft"`
}

// HostView is what the owning host sees.
type HostView struct {
	ID          string  `json:"id"`
	Status      Status  `json:"status"`
	ExpiresAt   int64   `json:"expiresAt"`
	Opens       []int64 `json:"opens"`
	PinFailures int     `json:"pinFailures"`
	Answer      *string `json:"answer"`
	AnsweredAt  *int64  `json:"answeredAt"`
	Closed      bool    `json:"closed"`
}

// HashAuth computes base64url(SHA-256(base64urlDecode(auth))) for a 32-byte auth proof.
func HashAuth(authStr string) (string, bool) {
	if !AnswerPattern.MatchString(authStr) {
		return "", false
	}
	bytes, err := auth.Base64URLDecode(authStr)
	if err != nil || len(bytes) != 32 {
		return "", false
	}
	sum := sha256.Sum256(bytes)
	return auth.Base64URLEncode(sum[:]), true
}

func sameString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ShareStatus computes the effective status of record at now (epoch ms).
func ShareStatus(r *Record, now int64) Status {
	if r.Cancelled {
		return StatusCancelled
	}
	if r.AnsweredAt != nil {
		return StatusAnswered
	}
	if now >= r.ExpiresAt {
		return StatusExpired
	}
	if r.Locked {
		return StatusLocked
	}
	return StatusOpen
}

// BuildPublicView constructs the public status view for record at now.
func BuildPublicView(r *Record, now int64) PublicView {
	left := MaxPinFailures - r.PinFailures
	if left < 0 {
		left = 0
	}
	return PublicView{
		Status:       ShareStatus(r, now),
		Kind:         r.Kind,
		WantsAnswer:  r.WantsAnswer,
		ExpiresAt:    r.ExpiresAt,
		AnsweredAt:   r.AnsweredAt,
		AttemptsLeft: left,
	}
}

// BuildHostView constructs the owner view for record at now.
func BuildHostView(r *Record, now int64) HostView {
	opens := r.Opens
	if opens == nil {
		opens = []int64{}
	}
	return HostView{
		ID:          r.ID,
		Status:      ShareStatus(r, now),
		ExpiresAt:   r.ExpiresAt,
		Opens:       opens,
		PinFailures: r.PinFailures,
		Answer:      r.Answer,
		AnsweredAt:  r.AnsweredAt,
		Closed:      r.ClosedAt != nil,
	}
}

func cloneRecord(r *Record) *Record {
	cp := *r
	if r.Opens != nil {
		cp.Opens = append([]int64(nil), r.Opens...)
	} else {
		cp.Opens = []int64{}
	}
	if r.Answer != nil {
		v := *r.Answer
		cp.Answer = &v
	}
	if r.AnsweredAt != nil {
		v := *r.AnsweredAt
		cp.AnsweredAt = &v
	}
	if r.ClosedAt != nil {
		v := *r.ClosedAt
		cp.ClosedAt = &v
	}
	return &cp
}

type wrongPinBody struct {
	PublicView
	Error string `json:"error"`
}

type okPublicBody struct {
	OK bool `json:"ok"`
	PublicView
}

func checkAuth(record *Record, authHash string, authHashValid bool, now int64) *OpOutcome {
	status := ShareStatus(record, now)
	if status != StatusOpen {
		code := http.StatusConflict
		if status == StatusExpired {
			code = http.StatusGone
		} else if status == StatusLocked {
			code = http.StatusLocked
		}
		return &OpOutcome{Status: code, Body: BuildPublicView(record, now)}
	}
	if authHashValid && sameString(authHash, record.AuthHash) {
		return nil
	}
	next := cloneRecord(record)
	next.PinFailures++
	if next.PinFailures >= MaxPinFailures {
		next.Locked = true
	}
	code := http.StatusForbidden
	if next.Locked {
		code = http.StatusLocked
	}
	return &OpOutcome{
		Status: code,
		Body: wrongPinBody{
			PublicView: BuildPublicView(next, now),
			Error:      "wrong-pin",
		},
		Write: next,
	}
}

// ApplyOp applies one pure state-machine transition on record at timestamp now (epoch ms).
func ApplyOp(record *Record, op Op, req OpRequest, authHash string, authHashValid bool, now int64) OpOutcome {
	if op == OpCreate {
		if req.Create == nil {
			return OpOutcome{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}
		}
		if record != nil {
			return OpOutcome{Status: http.StatusConflict, Body: map[string]string{"error": "exists"}}
		}
		in := req.Create
		rec := &Record{
			V:           1,
			ID:          in.ID,
			ServerID:    in.ServerID,
			Kind:        in.Kind,
			WantsAnswer: in.WantsAnswer,
			CreatedAt:   now,
			ExpiresAt:   in.ExpiresAt,
			PurgeAt:     in.ExpiresAt + TombstoneMS,
			AuthHash:    in.AuthHash,
			PinFailures: 0,
			Locked:      false,
			Opens:       []int64{},
		}
		return OpOutcome{
			Status: http.StatusCreated,
			Body:   map[string]bool{"ok": true},
			Write:  rec,
			WakeAt: rec.ExpiresAt,
		}
	}

	if record == nil {
		return OpOutcome{Status: http.StatusNotFound, Body: map[string]string{"status": "missing"}}
	}

	switch op {
	case OpStatus:
		return OpOutcome{Status: http.StatusOK, Body: BuildPublicView(record, now)}

	case OpOpen:
		if refused := checkAuth(record, authHash, authHashValid, now); refused != nil {
			return *refused
		}
		next := cloneRecord(record)
		next.PinFailures = 0
		next.Opens = append(next.Opens, now)
		if len(next.Opens) > MaxRecordedOpens {
			next.Opens = next.Opens[len(next.Opens)-MaxRecordedOpens:]
		}
		return OpOutcome{
			Status: http.StatusOK,
			Body:   okPublicBody{OK: true, PublicView: BuildPublicView(next, now)},
			Write:  next,
			Nudge:  true,
		}

	case OpAnswer:
		if !record.WantsAnswer {
			return OpOutcome{Status: http.StatusBadRequest, Body: map[string]string{"error": "no-answer"}}
		}
		if refused := checkAuth(record, authHash, authHashValid, now); refused != nil {
			return *refused
		}
		if req.Answer == "" {
			return OpOutcome{Status: http.StatusBadRequest, Body: map[string]string{"error": "invalid"}}
		}
		next := cloneRecord(record)
		ans := req.Answer
		answeredAt := now
		next.Answer = &ans
		next.AnsweredAt = &answeredAt
		return OpOutcome{
			Status: http.StatusOK,
			Body:   okPublicBody{OK: true, PublicView: BuildPublicView(next, now)},
			Write:  next,
			Nudge:  true,
		}

	case OpHostState:
		if req.ServerID != record.ServerID {
			return OpOutcome{Status: http.StatusForbidden, Body: map[string]string{"error": "not-owner"}}
		}
		return OpOutcome{Status: http.StatusOK, Body: BuildHostView(record, now)}

	case OpHostClose:
		if req.ServerID != record.ServerID {
			return OpOutcome{Status: http.StatusForbidden, Body: map[string]string{"error": "not-owner"}}
		}
		collected := record.Answer
		if record.ClosedAt != nil {
			view := BuildHostView(record, now)
			view.Answer = collected
			return OpOutcome{Status: http.StatusOK, Body: view}
		}
		next := cloneRecord(record)
		next.Answer = nil
		closedAt := now
		next.ClosedAt = &closedAt
		if record.AnsweredAt == nil {
			next.Cancelled = true
		}
		base := record.ExpiresAt
		if now > base {
			base = now
		}
		next.PurgeAt = base + TombstoneMS
		view := BuildHostView(next, now)
		view.Answer = collected
		return OpOutcome{
			Status:     http.StatusOK,
			Body:       view,
			Write:      next,
			WakeAt:     next.PurgeAt,
			DeleteBlob: true,
		}

	default:
		return OpOutcome{Status: http.StatusNotFound, Body: map[string]string{"error": "not-found"}}
	}
}

// WakeAction describes what a periodic sweep must do for a share record.
type WakeAction string

const (
	WakePurge  WakeAction = "purge"
	WakeExpire WakeAction = "expire"
	WakeWait   WakeAction = "wait"
)

// WakeStep is returned by ComputeWakeStep.
type WakeStep struct {
	Action WakeAction
	WakeAt int64
}

// ComputeWakeStep decides whether a share should be purged, expired, or left alone.
func ComputeWakeStep(r *Record, now int64) WakeStep {
	if now >= r.PurgeAt {
		return WakeStep{Action: WakePurge}
	}
	if now >= r.ExpiresAt {
		return WakeStep{Action: WakeExpire, WakeAt: r.PurgeAt}
	}
	return WakeStep{Action: WakeWait, WakeAt: r.ExpiresAt}
}
