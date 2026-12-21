package usage

import (
	"testing"
)

func TestSQLiteStoreFlushAndRead(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	d1 := ZeroDelta()
	d1.RecordFrameUp(500)
	d1.RecordFrameDown(700)
	d1.RecordConnect(5)
	d1.RecordMessage()
	if err := store.Flush("srv1", d1); err != nil {
		t.Fatalf("Flush 1: %v", err)
	}

	d2 := ZeroDelta()
	d2.RecordFrameUp(300)
	d2.RecordFrameDown(100)
	d2.RecordConnect(2)
	d2.RecordMessage()
	if err := store.Flush("srv1", d2); err != nil {
		t.Fatalf("Flush 2: %v", err)
	}

	rows, err := store.ReadUsage("srv1")
	if err != nil {
		t.Fatalf("ReadUsage: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	r := rows[0]
	if r.BytesUp != 800 || r.BytesDown != 800 || r.ClientConnects != 2 || r.PeakConcurrentClients != 5 {
		t.Fatalf("unexpected row: %+v", r)
	}

	empty, err := store.ReadUsage("unknown")
	if err != nil {
		t.Fatalf("ReadUsage unknown: %v", err)
	}
	if len(empty) != 0 || empty == nil {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
}
