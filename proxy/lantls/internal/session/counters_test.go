package session

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// TestSessionCountersWiring verifies that a session with installed
// counters actually records its lifecycle: the metrics counters
// were previously dead code, so this guards against the wiring
// regressing back to all-zero summaries.
func TestSessionCountersWiring(t *testing.T) {
	left, right := net.Pipe()

	settings := &V2Settings{
		StreamWindow:  1 << 20,
		SessionWindow: 1 << 20,
		MaxFrameSize:  1 << 20,
		PaddingMode:   "prefix",
	}

	newOpts := func() sessionOptions {
		opts := defaultSessionOptions(1 << 20)
		opts.local, opts.peer = settings, settings
		opts.streamBuffer, opts.sessionBuffer = 1<<20, 1<<20
		return opts
	}

	sender, err := newConfiguredSession(
		left, nil, 1<<20, 16, time.Minute, 64, newOpts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	receiver, err := newConfiguredSession(
		right, nil, 1<<20, 16, time.Minute, 64, newOpts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	counters := &metrics.Counters{}
	receiver.SetCounters(counters)

	incoming := make(chan *Stream, 1)

	if err := receiver.SetIncomingStreamHandler(
		func(_ context.Context, st *Stream, _ protocol.Address) error {
			incoming <- st
			return nil
		},
	); err != nil {
		t.Fatal(err)
	}

	sender.launch()
	receiver.launch()

	t.Cleanup(func() {
		_ = sender.Close()
		_ = receiver.Close()
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	stream, err := sender.OpenStream(
		ctx,
		protocol.Address{Host: "example.org", Port: 443},
	)
	if err != nil {
		t.Fatal(err)
	}

	var remote *Stream

	select {
	case remote = <-incoming:
	case <-ctx.Done():
		t.Fatal("incoming stream not delivered")
	}

	payload := make([]byte, 4096)

	if _, err := stream.WriteContext(ctx, payload); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, len(payload))

	if _, err := io.ReadFull(remote, buf); err != nil {
		t.Fatal(err)
	}

	snap := counters.Snapshot()

	if snap.SessionsOpened != 1 || snap.ActiveSessions != 1 {
		t.Fatalf(
			"sessions opened/active = %d/%d, want 1/1",
			snap.SessionsOpened,
			snap.ActiveSessions,
		)
	}

	if snap.StreamsOpened != 1 || snap.ActiveStreams != 1 {
		t.Fatalf(
			"streams opened/active = %d/%d, want 1/1",
			snap.StreamsOpened,
			snap.ActiveStreams,
		)
	}

	if snap.FramesReceived == 0 {
		t.Fatal("frames_received = 0, want > 0")
	}

	if snap.BytesReceived != uint64(len(payload)) {
		t.Fatalf(
			"bytes_received = %d, want %d",
			snap.BytesReceived,
			len(payload),
		)
	}

	if snap.FramesSent == 0 {
		t.Fatal("frames_sent = 0, want > 0 (SYNACK at minimum)")
	}

	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	snap = counters.Snapshot()

	if snap.SessionsClosed != 1 || snap.ActiveSessions != 0 {
		t.Fatalf(
			"sessions closed/active = %d/%d, want 1/0",
			snap.SessionsClosed,
			snap.ActiveSessions,
		)
	}

	if snap.ActiveStreams != 0 {
		t.Fatalf(
			"active_streams = %d after close, want 0",
			snap.ActiveStreams,
		)
	}
}
