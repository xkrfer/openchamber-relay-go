package relay

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
	"github.com/xkrfer/openchamber-relay-go/internal/usage"
)

type recordedFrame struct {
	ft   FrameType
	data []byte
}

type mockConn struct {
	mu      sync.Mutex
	sent    []recordedFrame
	closed  []int
	onClose func()
}

func (m *mockConn) Send(ft FrameType, data []byte) error {
	m.mu.Lock()
	m.sent = append(m.sent, recordedFrame{ft: ft, data: append([]byte(nil), data...)})
	m.mu.Unlock()
	return nil
}

func (m *mockConn) Close(code int, _ string) error {
	m.mu.Lock()
	m.closed = append(m.closed, code)
	cb := m.onClose
	m.onClose = nil
	m.mu.Unlock()
	if cb != nil {
		go cb()
	}
	return nil
}

func (m *mockConn) triggerClose() {
	m.mu.Lock()
	cb := m.onClose
	m.onClose = nil
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *mockConn) closedCodes() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]int(nil), m.closed...)
}

func (m *mockConn) sentFrames() []recordedFrame {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]recordedFrame(nil), m.sent...)
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func TestControlLossGraceClosesPairedDataSocketsAndReleasesRoom(t *testing.T) {
	room := NewRoom("grace-test", RoomOptions{
		ControlGrace: 40 * time.Millisecond,
		StuckTimeout: 5 * time.Second,
	})
	defer room.Dispose()

	control := &mockConn{}
	client := &mockConn{}
	data := &mockConn{}

	_, ctrlClose := room.ConnectHostControl(control)
	control.onClose = ctrlClose
	_, clientClose := room.ConnectClient("conn", client)
	client.onClose = clientClose
	_, dataClose := room.ConnectHostData("conn", data)
	data.onClose = dataClose

	_ = control.Close(1000, "")
	waitUntil(t, time.Second, func() bool { return room.IsEmpty() }, "room should become empty after grace")

	if got := client.closedCodes(); len(got) != 1 || got[0] != protocol.CloseServiceRestart {
		t.Fatalf("client close codes: %v", got)
	}
	if got := data.closedCodes(); len(got) != 1 || got[0] != 1001 {
		t.Fatalf("data close codes: %v", got)
	}
}

func TestHostDataLossRunsClientCleanupAndNotifiesControl(t *testing.T) {
	room := NewRoom("data-loss-test")
	defer room.Dispose()

	control := &mockConn{}
	client := &mockConn{}
	data := &mockConn{}

	_, ctrlClose := room.ConnectHostControl(control)
	control.onClose = ctrlClose
	_, clientClose := room.ConnectClient("conn", client)
	client.onClose = clientClose
	_, dataClose := room.ConnectHostData("conn", data)
	data.onClose = dataClose

	data.triggerClose()
	waitUntil(t, time.Second, func() bool {
		frames := control.sentFrames()
		return len(frames) >= 3
	}, "control should receive disconnected notification")

	if got := client.closedCodes(); len(got) != 1 || got[0] != protocol.CloseServiceRestart {
		t.Fatalf("expected client closed with 1012, got %v", got)
	}
	frames := control.sentFrames()
	var last map[string]any
	if err := json.Unmarshal(frames[len(frames)-1].data, &last); err != nil {
		t.Fatalf("unmarshal control frame: %v", err)
	}
	if last["type"] != "disconnected" || last["connectionId"] != "conn" {
		t.Fatalf("unexpected control message: %v", last)
	}

	control.triggerClose()
	if !room.IsEmpty() {
		t.Fatal("expected room empty after control close")
	}
}

func TestFailedUsageWritesRetainCountersWithoutDoubleCounting(t *testing.T) {
	room := NewRoom("usage-test")
	defer room.Dispose()
	store, err := usage.OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	room.ConnectClient("first", &mockConn{})
	if err := room.FlushUsage(func(usage.Delta) error { return errors.New("database is locked") }); err == nil {
		t.Fatal("expected error")
	}
	room.ConnectClient("second", &mockConn{})
	if err := room.FlushUsage(func(d usage.Delta) error { return store.Flush(room.ServerID, d) }); err != nil {
		t.Fatalf("FlushUsage: %v", err)
	}
	if err := room.FlushUsage(func(usage.Delta) error {
		t.Fatal("already persisted usage must not be written again")
		return nil
	}); err != nil {
		t.Fatalf("second FlushUsage: %v", err)
	}
	rows, err := store.ReadUsage(room.ServerID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ReadUsage: %v, rows=%d", err, len(rows))
	}
	if rows[0].ClientConnects != 2 || rows[0].PeakConcurrentClients != 2 {
		t.Fatalf("unexpected usage row: %+v", rows[0])
	}
}

func TestBufferingFlushAndOverflow(t *testing.T) {
	room := NewRoom("buf-test")
	defer room.Dispose()

	client := &mockConn{}
	clientMsg, clientClose := room.ConnectClient("c1", client)
	client.onClose = clientClose

	clientMsg(TextMessage, []byte("one"))
	clientMsg(BinaryMessage, []byte{1, 2, 3})
	clientMsg(TextMessage, []byte("three"))

	hostData := &mockConn{}
	_, dataClose := room.ConnectHostData("c1", hostData)
	hostData.onClose = dataClose

	frames := hostData.sentFrames()
	if len(frames) != 3 {
		t.Fatalf("expected 3 flushed frames, got %d", len(frames))
	}
	if frames[0].ft != TextMessage || string(frames[0].data) != "one" ||
		frames[1].ft != BinaryMessage || len(frames[1].data) != 3 || frames[1].data[1] != 2 ||
		frames[2].ft != TextMessage || string(frames[2].data) != "three" {
		t.Fatalf("unexpected flushed frames: %+v", frames)
	}

	// Overflow test on c2
	client2 := &mockConn{}
	c2Msg, c2Close := room.ConnectClient("c2", client2)
	client2.onClose = c2Close
	big := make([]byte, protocol.PendingMaxBytes+1)
	c2Msg(BinaryMessage, big)
	if got := client2.closedCodes(); len(got) != 1 || got[0] != protocol.CloseHostUnavailable {
		t.Fatalf("expected 4008 on overflow, got %v", got)
	}
}

func TestStuckControlReset(t *testing.T) {
	room := NewRoom("stuck-test", RoomOptions{
		StuckTimeout: 30 * time.Millisecond,
		ControlGrace: 40 * time.Millisecond,
	})
	defer room.Dispose()

	control := &mockConn{}
	_, ctrlClose := room.ConnectHostControl(control)
	control.onClose = ctrlClose

	client := &mockConn{}
	_, clientClose := room.ConnectClient("c1", client)
	client.onClose = clientClose

	waitUntil(t, time.Second, func() bool {
		codes := control.closedCodes()
		return len(codes) == 1 && codes[0] == protocol.CloseStuckControl
	}, "control should close with 4003")

	waitUntil(t, time.Second, func() bool { return room.IsEmpty() }, "client should close after grace")
}

func TestUnattachedClientWithoutHostClosesAfterTimeout(t *testing.T) {
	room := NewRoom("orphan-client-test", RoomOptions{
		StuckTimeout: 30 * time.Millisecond,
	})
	defer room.Dispose()

	client := &mockConn{}
	_, clientClose := room.ConnectClient("c1", client)
	client.onClose = clientClose

	waitUntil(t, time.Second, func() bool {
		codes := client.closedCodes()
		return len(codes) == 1 && codes[0] == protocol.CloseHostUnavailable
	}, "client without host should close with 4008")

	waitUntil(t, time.Second, func() bool { return room.IsEmpty() }, "room should become empty")
}
