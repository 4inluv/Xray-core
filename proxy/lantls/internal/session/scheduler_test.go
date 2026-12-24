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
