package session

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestFairQueueRoundRobinKeepsStreamOrder(t *testing.T) {
	q := newFairQueue(8)
	ctx := context.Background()
	done := make(chan struct{})
	for _, id := range []uint32{1, 1, 3, 3} {
		f, err := protocol.NewPSH(id, []byte{byte(id)})
		if err != nil {
			t.Fatal(err)
		}
		if err := q.enqueue(ctx, done, nil, f); err != nil {
			t.Fatal(err)
		}
	}
	fin, _ := protocol.NewFIN(1)
	if err := q.enqueue(ctx, done, nil, fin); err != nil {
		t.Fatal(err)
	}
	q.update(0, 1024)
	f, _ := q.pop()
	if f.Command != protocol.CmdWindowUpdate || f.StreamID != 0 {
		t.Fatal("window update not prioritized")
	}
	for i, id := range []uint32{1, 3, 1, 3, 1} {
		f, _ := q.pop()
		if f == nil || f.StreamID != id {
			t.Fatalf("quantum %d: expected stream %d, got %v", i, id, f)
		}
		if i == 4 && f.Command != protocol.CmdFIN {
			t.Fatal("FIN reordered")
		}
	}
	if f, _ := q.pop(); f != nil {
		t.Fatal("queue not empty")
	}
}

// Even when a bulk stream continuously fills its two-frame queue, a
// newly ready interactive stream gets a quantum before the second bulk frame.
func TestFairQueueBulkAndInteractiveUnderSaturation(t *testing.T) {
	q := newFairQueue(8)
	done := make(chan struct{})
	ctx := t.Context()
	bulk := func() *protocol.Frame {
		f, err := protocol.NewPSH(1, make([]byte, 32768))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for i := 0; i < 2; i++ {
		if err := q.enqueue(ctx, done, nil, bulk()); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 100; i++ {
		interactive, err := protocol.NewPSH(3, []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		if err := q.enqueue(ctx, done, nil, interactive); err != nil {
			t.Fatal(err)
		}
		f, _ := q.pop()
		if f == nil || f.StreamID != 1 {
			t.Fatal("expected first bulk quantum")
		}
		if err := q.enqueue(ctx, done, nil, bulk()); err != nil {
			t.Fatal(err)
		}
		f, _ = q.pop()
		if f == nil || f.StreamID != 3 {
			t.Fatal("interactive stream starved")
		}
		if q.bytes() != 65536 {
			t.Fatalf("bulk queue grew: %d", q.bytes())
		}
	}
	q.release()
	if q.bytes() != 0 {
		t.Fatal("queued payload retained after release")
	}
}

// A datagram queued behind bulk frames is served before the next bulk
// quantum: it must not wait for a full round of stream frames while a
// stalled connection drains.
func TestFairQueueUDPBypassesBulkBacklog(t *testing.T) {
	q := newFairQueue(8)
	ctx := context.Background()
	done := make(chan struct{})
	for i := 0; i < 2; i++ {
		f, err := protocol.NewPSH(1, make([]byte, 32768))
		if err != nil {
			t.Fatal(err)
		}
		if err := q.enqueue(ctx, done, nil, f); err != nil {
			t.Fatal(err)
		}
	}
	u, err := protocol.NewUDP(7, []byte{0x01, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(ctx, done, nil, u); err != nil {
		t.Fatal(err)
	}
	f, _ := q.pop()
	if f == nil || f.Command != protocol.CmdUDP || f.StreamID != 7 {
		t.Fatalf("expected UDP frame first, got %v", f)
	}
	// Bulk frames follow in order afterwards.
	for i := 0; i < 2; i++ {
		f, _ := q.pop()
		if f == nil || f.Command != protocol.CmdPSH || f.StreamID != 1 {
			t.Fatalf("expected bulk frame %d, got %v", i, f)
		}
	}
}

// The bypass is bounded: under a continuous datagram flood a bulk
// frame is served at least once per maxUDPBypass datagrams.
func TestFairQueueUDPBypassIsBounded(t *testing.T) {
	q := newFairQueue(64)
	ctx := context.Background()
	done := make(chan struct{})
	bulk, err := protocol.NewPSH(1, make([]byte, 32768))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(ctx, done, nil, bulk); err != nil {
		t.Fatal(err)
	}
	// One datagram per association: a stream queue holds at most two
	// data frames, so a single-stream flood cannot even be enqueued.
	for i := 0; i < maxUDPBypass+4; i++ {
		u, err := protocol.NewUDP(uint32(7+i), []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if err := q.enqueue(ctx, done, nil, u); err != nil {
			t.Fatal(err)
		}
	}
	seenBulk := false
	for i := 0; i < maxUDPBypass+1; i++ {
		f, _ := q.pop()
		if f == nil {
			t.Fatal("queue drained early")
		}
		if f.Command == protocol.CmdPSH {
			seenBulk = true
		}
	}
	if !seenBulk {
		t.Fatal("bulk frame starved by datagram bypass")
	}
}

// Datagrams from one association keep their relative order even
// though they bypass other streams.
func TestFairQueueUDPOrderPreservedWithinAssociation(t *testing.T) {
	q := newFairQueue(8)
	ctx := context.Background()
	done := make(chan struct{})
	bulk, err := protocol.NewPSH(1, make([]byte, 1024))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(ctx, done, nil, bulk); err != nil {
		t.Fatal(err)
	}
	enqueue := func(i int) {
		u, err := protocol.NewUDP(7, []byte{byte(i + 1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := q.enqueue(ctx, done, nil, u); err != nil {
			t.Fatal(err)
		}
	}
	// A stream queue holds at most two data frames: interleave the
	// third datagram after the first one pops.
	enqueue(0)
	enqueue(1)
	for i := 0; i < 3; i++ {
		f, _ := q.pop()
		if f == nil || f.Command != protocol.CmdUDP || len(f.Payload) != 1 || f.Payload[0] != byte(i+1) {
			t.Fatalf("datagram %d out of order: %v", i, f)
		}
		if i == 0 {
			enqueue(2)
		}
	}
}
