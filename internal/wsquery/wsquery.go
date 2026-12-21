// Package wsquery validates and authenticates /ws upgrade query parameters.
package wsquery

import (
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/auth"
)

// IDPattern matches valid serverId and connectionId values.
var IDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Role identifies the WebSocket participant role.
type Role string

const (
	RoleHostControl Role = "host-control"
	RoleHostData    Role = "host-data"
	RoleClient      Role = "client"
)

// Query holds validated /ws upgrade query parameters.
type Query struct {
	V            string
	Role         Role
	ServerID     string
	ConnectionID string
	TS           string
	Sig          string
	PK           string
}

// Verdict is the result of validating and authenticating a /ws upgrade request.
type Verdict struct {
	OK      bool
	Query   Query
	Status  int
	Message string
}

// Parse parses raw URL query parameters into a Query or a 400 Verdict.
func Parse(params url.Values) Verdict {
	v := params.Get("v")
	role := Role(params.Get("role"))
	serverID := params.Get("serverId")
	connectionID := params.Get("connectionId")
	ts := params.Get("ts")
	sig := params.Get("sig")
	pk := params.Get("pk")

	if v != "1" {
		return Verdict{Status: http.StatusBadRequest, Message: "Invalid query parameters"}
	}
	switch role {
	case RoleHostControl, RoleHostData, RoleClient:
	default:
		return Verdict{Status: http.StatusBadRequest, Message: "Invalid query parameters"}
	}
	if !IDPattern.MatchString(serverID) {
		return Verdict{Status: http.StatusBadRequest, Message: "Invalid query parameters"}
	}
	if connectionID != "" && !IDPattern.MatchString(connectionID) {
		return Verdict{Status: http.StatusBadRequest, Message: "Invalid query parameters"}
	}
	if role == RoleHostData && connectionID == "" {
		return Verdict{Status: http.StatusBadRequest, Message: "Invalid query parameters"}
	}

	return Verdict{
		OK: true,
		Query: Query{
			V:            v,
			Role:         role,
			ServerID:     serverID,
			ConnectionID: connectionID,
			TS:           ts,
			Sig:          sig,
			PK:           pk,
		},
	}
}

// Authenticate verifies the signed handshake for host-* roles.
func Authenticate(q Query, nowMs int64) Verdict {
	if q.Role == RoleHostControl || q.Role == RoleHostData {
		if q.TS == "" || q.Sig == "" || q.PK == "" {
			return Verdict{Status: http.StatusUnauthorized, Message: "Missing auth parameters"}
		}
		ts, ok := auth.ParseTimestamp(q.TS)
		if !ok || !auth.IsFreshTimestamp(ts, nowMs) {
			return Verdict{Status: http.StatusUnauthorized, Message: "Signature expired"}
		}
		jwk, ok := auth.ParsePublicKeyParam(q.PK)
		if !ok {
			return Verdict{Status: http.StatusForbidden, Message: "Invalid public key"}
		}
		if auth.DeriveServerID(jwk) != q.ServerID {
			return Verdict{Status: http.StatusForbidden, Message: "serverId mismatch"}
		}
		payload := auth.BuildSignaturePayload(ts, q.ServerID, string(q.Role), q.ConnectionID)
		if !auth.VerifySignature(jwk, payload, q.Sig) {
			return Verdict{Status: http.StatusForbidden, Message: "Invalid signature"}
		}
	}
	return Verdict{OK: true, Query: q}
}

// Validate parses and authenticates /ws upgrade query parameters at current wall time.
func Validate(params url.Values) Verdict {
	return ValidateAt(params, time.Now().UnixMilli())
}

// ValidateAt parses and authenticates /ws upgrade query parameters at nowMs.
func ValidateAt(params url.Values, nowMs int64) Verdict {
	parsed := Parse(params)
	if !parsed.OK {
		return parsed
	}
	return Authenticate(parsed.Query, nowMs)
}
