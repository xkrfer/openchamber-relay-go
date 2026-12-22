// Package relay implements the RelayRoom broker that pairs an OpenChamber host
// (control + per-connection data sockets) with its clients.
//
// PRIVACY INVARIANT: this package never parses, logs, or stores forwarded frame contents.
// Logs contain serverId / connectionId / status codes only.
package relay

import (
	"errors"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
)

// FrameType distinguishes WebSocket text and binary data frames.
type FrameType int

const (
	TextMessage   FrameType = websocket.TextMessage
	BinaryMessage FrameType = websocket.BinaryMessage
)

// Conn abstracts a WebSocket connection so RelayRoom can be tested deterministically
// without real TCP sockets.
type Conn interface {
	Send(frameType FrameType, data []byte) error
	Close(code int, reason string) error
}

const (
	writeTimeout = 10 * time.Second
	closeTimeout = 2 * time.Second
)

// WSConn wraps a *websocket.Conn with thread-safe Send and Close methods.
type WSConn struct {
	conn   *websocket.Conn
	mu     sync.Mutex
	closed bool
}

// NewWSConn wraps a gorilla WebSocket connection, clearing any HTTP server
// deadlines inherited before hijack and enforcing a maximum incoming frame size.
func NewWSConn(conn *websocket.Conn, readLimit ...int64) *WSConn {
	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})
	limit := int64(protocol.DefaultMaxWSFrameBytes)
	if len(readLimit) > 0 && readLimit[0] > 0 {
		limit = readLimit[0]
	}
	conn.SetReadLimit(limit)
	return &WSConn{conn: conn}
}

// Send writes a text or binary WebSocket frame.
func (w *WSConn) Send(frameType FrameType, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("socket closed")
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return w.conn.WriteMessage(int(frameType), data)
}

// Close sends a WebSocket close frame with the given status code and reason,
// then closes the underlying connection.
func (w *WSConn) Close(code int, reason string) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	_ = w.conn.SetWriteDeadline(time.Now().Add(closeTimeout))
	_ = w.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
	err := w.conn.Close()
	w.mu.Unlock()
	return err
}

// ReadLoop reads frames until the connection closes or errors, invoking onMessage
// for each text/binary frame, onError on unexpected errors, and onClose once when done.
func (w *WSConn) ReadLoop(
	onMessage func(frameType FrameType, data []byte),
	onError func(err error),
	onClose func(),
) {
	defer onClose()
	for {
		mt, data, err := w.conn.ReadMessage()
		if err != nil {
			w.mu.Lock()
			locallyClosed := w.closed
			w.mu.Unlock()
			if !locallyClosed && !websocket.IsCloseError(err,
				websocket.CloseNormalClosure,
				websocket.CloseGoingAway,
				websocket.CloseNoStatusReceived,
				websocket.CloseAbnormalClosure,
			) {
				if onError != nil {
					onError(err)
				}
			}
			return
		}
		if mt == websocket.TextMessage || mt == websocket.BinaryMessage {
			onMessage(FrameType(mt), data)
		}
	}
}
