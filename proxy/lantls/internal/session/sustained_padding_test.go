package session

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func wasteWireSize(t *testing.T, frames []*protocol.Frame) int {
	t.Helper()
	size := 0
	for _, f := range frames {
		if f.Command != protocol.CmdWaste || f.StreamID != 0 {
			t.Fatal("padding is not a valid WASTE frame")
		}
		n, err := FrameWireSize(f.StreamID, len(f.Payload))
		if err != nil {
			t.Fatal(err)
		}
		size += n
	}
	return size
}

func TestSustainedPaddingGuardrail(t *testing.T) {
	p := newSustainedPadding(25)
	if len(p.chaff(64, 1<<20)) != 0 {
		t.Fatal("unfunded idle padding")
	}
	p.credit(1000)
	first := wasteWireSize(t, p.pad(1000, 1<<20))
	if first != 24 {
		t.Fatalf("expected 1024 byte bucket, waste %d", first)
	}
	if len(p.pad(1025, 1<<20)) != 0 {
		t.Fatal("over-budget padding not downgraded")
	}
	total := first
	for i := 0; i < 100; i++ {
		total += wasteWireSize(t, p.chaff(64, 1<<20))
	}
	if total > 250 || total <= first {
		t.Fatalf("guardrail total=%d", total)
	}
	for i := 0; i < 100; i++ {
		d := jitteredIdle(8*time.Second, 20*time.Second)
		if d < 8*time.Second || d > 20*time.Second {
			t.Fatal("idle jitter outside range")
		}
	}
}

func TestSustainedWriterProducesDataPaddingAndIdleChaff(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	v := &V2Settings{StreamWindow: 1 << 20, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "sustained"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.sustained = newSustainedPadding(25)
	opts.idleMin, opts.idleMax = 30*time.Millisecond, 60*time.Millisecond
	opts.chaffSize = 64
	s, err := newConfiguredSession(left, nil, 1<<20, 8, time.Minute, 16, opts)
	if err != nil {
		t.Fatal(err)
	}
	s.launch()
	defer s.Close()
	f, _ := protocol.NewPSH(1, make([]byte, 1000))
	if err := s.sendFrame(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	_ = right.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, err := protocol.ReadFrame(right, 1<<20)
	if err != nil || data.Command != protocol.CmdPSH || len(data.Payload) != 1000 {
		t.Fatalf("data frame: %v", err)
	}
	padding, err := protocol.ReadFrame(right, 1<<20)
	if err != nil || padding.Command != protocol.CmdWaste {
		t.Fatalf("padding frame: %v", err)
	}
	realBytes, _ := FrameWireSize(data.StreamID, len(data.Payload))
	if realBytes+wasteWireSize(t, []*protocol.Frame{padding}) != 1024 {
		t.Fatal("tail was not bucket aligned")
	}
	chaff, err := protocol.ReadFrame(right, 1<<20)
	if err != nil || chaff.Command != protocol.CmdWaste {
		t.Fatalf("idle chaff: %v", err)
	}
	if wasteWireSize(t, []*protocol.Frame{chaff}) != 64 {
		t.Fatal("unexpected chaff size")
	}
}

func TestChaffIntervalDownshift(t *testing.T) {
	lo, hi := 8*time.Second, 20*time.Second
	for _, tc := range []struct {
		idleFor  time.Duration
		min, max time.Duration
	}{
		{0, lo, hi},
		{paddingIdleDownshiftAfter - time.Second, lo, hi},
		{paddingIdleDownshiftAfter, 4 * lo, 4 * hi},
		{paddingIdleDownshiftStep2 - time.Second, 4 * lo, 4 * hi},
		{paddingIdleDownshiftStep2, 16 * lo, paddingIdleIntervalMax},
		{time.Hour, 16 * lo, paddingIdleIntervalMax},
	} {
		for i := 0; i < 32; i++ {
			if got := chaffInterval(tc.idleFor, lo, hi); got < tc.min || got > tc.max {
				t.Fatalf("idleFor=%v: interval %v outside [%v, %v]", tc.idleFor, got, tc.min, tc.max)
			}
		}
	}
}
