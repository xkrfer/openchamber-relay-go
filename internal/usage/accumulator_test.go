package usage

import (
	"testing"
	"time"
)

const testCap = 512 * 1024 * 1024

func TestDeltaAccumulation(t *testing.T) {
	d := ZeroDelta()
	if !d.IsEmpty() {
		t.Fatal("expected zero delta to be empty")
	}
	d.RecordFrameUp(100)
	d.RecordFrameUp(50)
	d.RecordFrameDown(200)
	d.RecordConnect(3)
	d.RecordConnect(2)

	if d.BytesUp != 150 || d.BytesDown != 200 || d.ClientConnects != 2 || d.PeakConcurrentClients != 3 || d.IsEmpty() {
		t.Fatalf("unexpected delta: %+v", d)
	}
}

func TestRetentionAfterFlush(t *testing.T) {
	d := ZeroDelta()
	d.RecordFrameUp(1000)
	res := NextPendingAfterFlush(d, true, testCap)
	if res.Dropped || !res.Pending.IsEmpty() {
		t.Fatalf("expected reset on success: %+v", res)
	}

	d = ZeroDelta()
	d.RecordFrameUp(1000)
	d.RecordFrameDown(2000)
	d.RecordConnect(4)
	res = NextPendingAfterFlush(d, false, testCap)
	if res.Dropped || res.Pending.BytesUp != 1000 || res.Pending.BytesDown != 2000 || res.Pending.ClientConnects != 1 || res.Pending.PeakConcurrentClients != 4 {
		t.Fatalf("expected keep on failure under cap: %+v", res)
	}

	d = ZeroDelta()
	d.RecordFrameUp(testCap)
	d.RecordFrameDown(1)
	res = NextPendingAfterFlush(d, false, testCap)
	if !res.Dropped || !res.Pending.IsEmpty() {
		t.Fatalf("expected explicit drop over cap: %+v", res)
	}
}

func TestAdditiveUpsertMath(t *testing.T) {
	start := Row{}
	first := ZeroDelta()
	first.RecordFrameUp(500)
	first.RecordFrameDown(700)
	first.RecordConnect(5)
	first.RecordMessage()
	first.RecordMessage()
	afterFirst := ApplyUpsert(start, first)

	second := ZeroDelta()
	second.RecordFrameUp(300)
	second.RecordFrameDown(100)
	second.RecordConnect(2)
	second.RecordMessage()
	afterSecond := ApplyUpsert(afterFirst, second)

	if afterSecond.BytesUp != 800 || afterSecond.BytesDown != 800 || afterSecond.ClientConnects != 2 || afterSecond.PeakConcurrentClients != 5 || afterSecond.Messages != 3 {
		t.Fatalf("unexpected afterSecond: %+v", afterSecond)
	}

	third := ZeroDelta()
	third.RecordConnect(9)
	afterThird := ApplyUpsert(afterSecond, third)
	if afterThird.PeakConcurrentClients != 9 || afterThird.ClientConnects != 3 {
		t.Fatalf("unexpected afterThird: %+v", afterThird)
	}
}

func TestUTCUsageDate(t *testing.T) {
	if got := UTCUsageDate(time.Date(2026, 7, 8, 23, 59, 0, 0, time.UTC).UnixMilli()); got != "2026-07-08" {
		t.Fatalf("got %q, want 2026-07-08", got)
	}
	if got := UTCUsageDate(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()); got != "2026-01-01" {
		t.Fatalf("got %q, want 2026-01-01", got)
	}
}
