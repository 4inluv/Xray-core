package session

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// A session holding queued frames whose writer has not flushed for
// longer than writeStallThreshold reports as busy, so pool placement
// keeps new streams off the stalled transport.
func TestTCPPressureDetectsWriteStall(t *testing.T) {
	s := &Session{queue: newFairQueue(8), flow: &flowState{}}
	f, err := protocol.NewPSH(1, []byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	if err := s.queue.enqueue(context.Background(), done, nil, f); err != nil {
		t.Fatal(err)
	}
	// Queued but never flushed: no stall verdict yet.
	if _, busy := s.tcpPressure(); busy {
		t.Fatal("unflushed session must not be marked stalled")
	}
	// Queued and last flush long ago: stalled.
	s.lastFlushOK.Store(time.Now().Add(-2 * writeStallThreshold).UnixNano())
	if _, busy := s.tcpPressure(); !busy {
		t.Fatal("stalled session not detected")
	}
	// Queued but flushed just now: healthy.
	s.lastFlushOK.Store(time.Now().UnixNano())
	if _, busy := s.tcpPressure(); busy {
		t.Fatal("recently flushed session marked stalled")
	}
	// Drained queue with an old flush stamp: idle, not stalled.
	s.queue.pop()
	s.lastFlushOK.Store(time.Now().Add(-2 * writeStallThreshold).UnixNano())
	if _, busy := s.tcpPressure(); busy {
		t.Fatal("idle session marked stalled")
	}
}
