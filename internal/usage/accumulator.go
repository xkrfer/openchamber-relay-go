// Package usage implements per-server daily usage accumulation and optional SQLite persistence.
//
// PRIVACY: only serverId, coarse daily counters, and UTC dates are stored — no IPs,
// no per-request rows, no payload data.
package usage

import "time"

// Delta holds counters accumulated since the last successful flush.
type Delta struct {
	BytesUp               int64
	BytesDown             int64
	ClientConnects        int64
	PeakConcurrentClients int64
	Messages              int64
}

// Row represents a persisted relay_daily_usage record.
type Row struct {
	UsageDate             string `json:"usage_date"`
	BytesUp               int64  `json:"bytes_up"`
	BytesDown             int64  `json:"bytes_down"`
	ClientConnects        int64  `json:"client_connects"`
	PeakConcurrentClients int64  `json:"peak_concurrent_clients"`
	Messages              int64  `json:"-"`
}

// ZeroDelta returns a zeroed Delta.
func ZeroDelta() Delta {
	return Delta{}
}

// IsEmpty reports whether all counters in d are zero.
func (d Delta) IsEmpty() bool {
	return d.BytesUp == 0 &&
		d.BytesDown == 0 &&
		d.ClientConnects == 0 &&
		d.PeakConcurrentClients == 0 &&
		d.Messages == 0
}

// RecordFrameUp adds a client -> host frame size.
func (d *Delta) RecordFrameUp(size int64) {
	d.BytesUp += size
}

// RecordFrameDown adds a host -> client frame size.
func (d *Delta) RecordFrameDown(size int64) {
	d.BytesDown += size
}

// RecordMessage increments the incoming WebSocket message counter.
func (d *Delta) RecordMessage() {
	d.Messages++
}

// RecordConnect records an accepted client connection and updates peak concurrency.
func (d *Delta) RecordConnect(concurrentAfter int64) {
	d.ClientConnects++
	if concurrentAfter > d.PeakConcurrentClients {
		d.PeakConcurrentClients = concurrentAfter
	}
}

// ApplyUpsert simulates the additive SQL UPSERT (MAX for peak concurrency).
func ApplyUpsert(existing Row, delta Delta) Row {
	peak := existing.PeakConcurrentClients
	if delta.PeakConcurrentClients > peak {
		peak = delta.PeakConcurrentClients
	}
	return Row{
		UsageDate:             existing.UsageDate,
		BytesUp:               existing.BytesUp + delta.BytesUp,
		BytesDown:             existing.BytesDown + delta.BytesDown,
		ClientConnects:        existing.ClientConnects + delta.ClientConnects,
		PeakConcurrentClients: peak,
		Messages:              existing.Messages + delta.Messages,
	}
}

// FlushOutcome represents the retained pending delta after a flush attempt.
type FlushOutcome struct {
	Pending Delta
	Dropped bool
}

// NextPendingAfterFlush decides the retained delta after a flush attempt.
func NextPendingAfterFlush(delta Delta, success bool, capBytes int64) FlushOutcome {
	if success {
		return FlushOutcome{Pending: ZeroDelta(), Dropped: false}
	}
	if delta.BytesUp+delta.BytesDown > capBytes {
		return FlushOutcome{Pending: ZeroDelta(), Dropped: true}
	}
	return FlushOutcome{Pending: delta, Dropped: false}
}

// UTCUsageDate formats an epoch millisecond timestamp as UTC YYYY-MM-DD.
func UTCUsageDate(nowMs int64) string {
	return time.UnixMilli(nowMs).UTC().Format("2006-01-02")
}
