package session

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Local optimistic open tests (design §12). The pair helper is
// async_open_test.go's makeAsyncPair; these tests additionally
// enable the client's optimistic capability.

// TestOptimisticOpenDataFliesBeforeAck verifies the core
// behavior: OpenStream returns before any server frame, data
// written in that window reaches the accepting side's stream
// buffer before Connected, and arrives intact and in order
// once the connection lands.
func TestOptimisticOpenDataFliesBeforeAck(t *testing.T) {
	h := newGatedHandler()
	client, server := makeAsyncPair(t, true, h.handle, nil)
	client.optimisticOpen.Store(true)

	ctx, cancel := openCtx()
	defer cancel()

	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if st.Connected() {
		t.Fatal("optimistic stream reports connected before any server frame")
	}
	if phase := st.openPhase.Load(); phase != openPhaseLocalPending && phase != openPhaseAccepted {
		t.Fatalf("open phase = %d, want LocalPending or Accepted", phase)
	}

	payload := []byte("optimistic data, sent before any acknowledgement")
	if _, err := st.WriteContext(ctx, payload); err != nil {
		t.Fatalf("optimistic write: %v", err)
	}

	// The data must land in the accepting stream's receive
	// buffer while the handler is still gated (pre-Connected).
	deadline := time.Now().Add(2 * time.Second)
	for {
		server.mu.Lock()
		srvStream := server.streams[st.id]
		server.mu.Unlock()
		if srvStream != nil {
			srvStream.mu.Lock()
			n := srvStream.recv.Len()
			srvStream.mu.Unlock()
			if n == len(payload) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("optimistic data did not reach the accepting side before Connected")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.Connected() {
		t.Fatal("stream connected before the handler completed")
	}

	close(h.gate)
	if err := st.WaitConnected(ctx); err != nil {
		t.Fatalf("wait connected: %v", err)
	}

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echo = %q, want %q", buf, payload)
	}
}

// TestOptimisticCapabilityOffSendsNoEarlyData verifies the
// negative direction of the capability gate: without the
// optimistic confirmation the opener cannot put data on the
// wire before the first acknowledgement — structurally,
// because OpenStream does not return (so no caller can write)
// until the SYNACK arrives.
func TestOptimisticCapabilityOffSendsNoEarlyData(t *testing.T) {
	h := newGatedHandler()
	client, _ := makeAsyncPair(t, true, h.handle, nil)
	// client.optimisticOpen deliberately left false.

	ctx, cancel := openCtx()
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	// The stream came back at Accepted — the first
	// acknowledgement — and was never in LocalPending: no
	// caller-observable moment existed at which data could
	// have been written before the peer confirmed anything.
	if phase := st.openPhase.Load(); phase != openPhaseAccepted {
		t.Fatalf("open phase = %d, want Accepted (%d)", phase, openPhaseAccepted)
	}
	close(h.gate)
	if err := st.WaitConnected(ctx); err != nil {
		t.Fatalf("wait connected: %v", err)
	}
}

// TestOptimisticRejectionTrailingDataDoesNotKillSession is
// §12.3's precondition test: an optimistic stream refused at
// admission, with data already in flight, must cost only that
// stream — the session and its healthy streams carry on.
func TestOptimisticRejectionTrailingDataDoesNotKillSession(t *testing.T) {
	h := newGatedHandler()
	client, server := makeAsyncPair(t, true, h.handle, func(s *Session) {
		s.maxStreams = 1
	})
	client.optimisticOpen.Store(true)

	ctx, cancel := openCtx()
	defer cancel()

	// Stream 1 occupies the only admission slot.
	st1, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream 1: %v", err)
	}

	// Stream 2 is opened optimistically and written to at
	// once; the server refuses its SYN at admission.
	st2, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream 2: %v", err)
	}
	_, _ = st2.WriteContext(ctx, []byte("trailing data behind a doomed SYN"))

	// The refusal surfaces as a reset on stream 2.
	buf := make([]byte, 1)
	if _, err := st2.Read(buf); err == nil {
		t.Fatal("refused optimistic stream did not fail")
	}

	// Trailing frames for the refused ID are discarded
	// per-stream on the accepting side, never escalated.
	// (The PSH branch itself is exercised end to end by
	// st2's actual write above — its bytes really were
	// discarded by the server while the session carried on;
	// FIN/RST stand in here because a fabricated PSH would
	// inject receive credit the client never sent.)
	fin, err := protocol.NewFIN(st2.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.handleFIN(fin); err != nil {
		t.Fatalf("FIN for a refused stream escalated: %v", err)
	}
	rst, err := protocol.NewRST(st2.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.handleRST(rst); err != nil {
		t.Fatalf("RST for a refused stream escalated: %v", err)
	}
	// Contrast: a PSH for an ID that was never opened and
	// never refused is still a protocol violation.
	unknown, err := protocol.NewPSH(999, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := server.handlePSH(unknown); err == nil {
		t.Fatal("PSH for a never-seen stream was silently accepted")
	}
	select {
	case <-server.Done():
		t.Fatal("server session died from a refused stream's trailing data")
	default:
	}
	select {
	case <-client.Done():
		t.Fatal("client session died from a refused stream's trailing data")
	default:
	}

	// The healthy stream still completes and echoes.
	close(h.gate)
	if err := st1.WaitConnected(ctx); err != nil {
		t.Fatalf("healthy stream wait connected: %v", err)
	}
	payload := []byte("healthy stream still healthy")
	if _, err := st1.WriteContext(ctx, payload); err != nil {
		t.Fatalf("healthy stream write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st1, got); err != nil {
		t.Fatalf("healthy stream read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("healthy stream echo = %q, want %q", got, payload)
	}
}

// TestOptimisticUnconfirmedCapBlocks verifies §12.4's hard
// cap: with no acknowledgement of any kind, writes stop at
// 64KiB even though the peer's advertised credit is far
// larger.
func TestOptimisticUnconfirmedCapBlocks(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	// Drain the pipe so the writer never stalls on the
	// transport; nothing ever comes back.
	go func() { _, _ = io.Copy(io.Discard, right) }()

	v := &V2Settings{StreamWindow: 1 << 20, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = 1<<20, 4<<20
	sess, err := newConfiguredSession(left, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	sess.optimisticOpen.Store(true)
	sess.launch()
	t.Cleanup(func() { _ = sess.Close() })

	ctx, cancel := openCtx()
	defer cancel()
	st, err := sess.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if phase := st.openPhase.Load(); phase != openPhaseLocalPending {
		t.Fatalf("open phase = %d, want LocalPending", phase)
	}

	payload := make([]byte, maxOptimisticUnconfirmedBytes)
	if _, err := st.WriteContext(ctx, payload); err != nil {
		t.Fatalf("write up to the optimistic cap: %v", err)
	}

	blocked := make(chan error, 1)
	go func() {
		_, err := st.WriteContext(ctx, []byte("x"))
		blocked <- err
	}()
	select {
	case err := <-blocked:
		t.Fatalf("write past the optimistic cap did not block: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	_ = sess.Close()
	select {
	case err := <-blocked:
		if err == nil {
			t.Fatal("blocked write succeeded after session close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked write did not fail after session close")
	}
}

// TestPoolNeverReplaysOptimisticStream verifies §12.4's
// no-replay invariant end to end: an optimistic stream that
// fails after being returned (here: the target rejects after
// admission) is never silently re-opened by the pool — the
// accepting side sees exactly one stream and the data is
// delivered at most once.
func TestPoolNeverReplaysOptimisticStream(t *testing.T) {
	pair := makePair(t, 64<<10, 256<<10)
	pair.sender.optimisticOpen.Store(true)
	pair.sender.asyncOpen.Store(true)
	pair.receiver.asyncOpen.Store(true)

	// Replace the pair's handler with a counting one that
	// fails every stream after admission.
	handled := make(chan *Stream, 16)
	if err := pair.receiver.SetIncomingStreamHandler(func(_ context.Context, st *Stream, _ protocol.Address) error {
		handled <- st
		return errors.New("target refused")
	}); err != nil {
		t.Fatal(err)
	}

	dials := 0
	cfg := DefaultSessionPoolConfig()
	cfg.WaitInterval = time.Millisecond
	pool, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) {
		dials++
		return pair.sender, nil
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	ctx, cancel := openCtx()
	defer cancel()
	st, err := pool.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("pool open: %v", err)
	}
	dialsAfterOpen := dials
	if _, err := st.WriteContext(ctx, []byte("business data")); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The failure surfaces on the stream itself.
	buf := make([]byte, 1)
	if _, err := st.Read(buf); err == nil {
		t.Fatal("failed optimistic stream did not surface its failure")
	}

	// Exactly one stream may ever reach the handler.
	select {
	case <-handled:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never saw the optimistic stream")
	}

	// Give a hypothetical replay every chance to happen.
	time.Sleep(200 * time.Millisecond)

	if dials != dialsAfterOpen {
		t.Fatalf("pool redialed after an optimistic failure: dials %d -> %d", dialsAfterOpen, dials)
	}
	select {
	case extra := <-handled:
		t.Fatalf("pool replayed the stream: a second stream (id %d) reached the handler", extra.id)
	default:
	}
	pair.receiver.mu.Lock()
	total := pair.receiver.totalStreams
	pair.receiver.mu.Unlock()
	if total != 1 {
		t.Fatalf("accepting side saw %d streams, want exactly 1", total)
	}
}

// TestNegotiateOptimisticOpenMatrix pins the §12.2 capability
// gate: optimistic open requires version 5, V2 on both sides,
// async open configured, and optimistic open configured.
func TestNegotiateOptimisticOpenMatrix(t *testing.T) {
	v2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}
	full := ServerSettings{
		IdleTimeoutSeconds: 300,
		MaxStreams:         64,
		ReuseLimit:         2048,
		AsyncOpen:          true,
		OptimisticOpen:     true,
		V2:                 v2,
	}

	cases := []struct {
		name       string
		configured ServerSettings
		client     ClientSettings
		want       bool
		wantErr    bool
	}{
		{"v5 full", full, ClientSettings{ClientName: "c", MaxVersion: 5, V2: v2}, true, false},
		{"v4 client", full, ClientSettings{ClientName: "c", MaxVersion: 4, V2: v2}, false, false},
		{"v5 client without V2", full, ClientSettings{ClientName: "c", MaxVersion: 5}, false, false},
		// OptimisticOpen configured without AsyncOpen is a
		// misconfiguration: validation rejects it rather
		// than negotiating a half-set capability.
		{"async not configured", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, OptimisticOpen: true, V2: v2},
			ClientSettings{ClientName: "c", MaxVersion: 5, V2: v2}, false, true},
		{"optimistic not configured", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, AsyncOpen: true, V2: v2},
			ClientSettings{ClientName: "c", MaxVersion: 5, V2: v2}, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NegotiateServerSettings(tc.configured, tc.client)
			if tc.wantErr {
				if err == nil {
					t.Fatal("negotiate succeeded, want a validation error")
				}
				return
			}
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if got.OptimisticOpen != tc.want {
				t.Fatalf("OptimisticOpen = %v, want %v", got.OptimisticOpen, tc.want)
			}
			if got.OptimisticOpen && !got.AsyncOpen {
				t.Fatal("optimistic open confirmed without async open")
			}
		})
	}
}

// TestOptimisticOpenSettingsWireForm mirrors the async wire
// test: the field is omitted when false and round-trips when
// true.
func TestOptimisticOpenSettingsWireForm(t *testing.T) {
	v2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}

	off := ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, AsyncOpen: true, V2: v2}
	payload, err := MarshalServerSettings(off)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "optimistic_open") {
		t.Fatalf("optimistic_open leaked into settings with the capability off: %s", payload)
	}

	on := off
	on.OptimisticOpen = true
	payload, err = MarshalServerSettings(on)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseServerSettings(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.OptimisticOpen {
		t.Fatal("optimistic_open did not round-trip")
	}
}

// TestPendingBufferedGaugeLifecycle verifies the P1
// observability counters on the accepting side: the handlers
// gauge rises while a handler runs and returns to zero, and
// the pending-buffered gauge tracks early data and returns to
// zero on success, failure, and timeout alike.
func TestPendingBufferedGaugeLifecycle(t *testing.T) {
	run := func(t *testing.T, mode string) {
		counters := &metrics.Counters{}
		h := newGatedHandler()
		if mode == "failure" {
			h.err = errors.New("dial refused")
		}

		left, right := net.Pipe()
		v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
		opts := defaultSessionOptions(1 << 20)
		opts.local, opts.peer = v, v
		opts.streamBuffer, opts.sessionBuffer = 64<<10, 256<<10
		client, err := newConfiguredSession(left, nil, 1<<20, 64, time.Minute, 4096, opts)
		if err != nil {
			t.Fatal(err)
		}
		server, err := newConfiguredSession(right, nil, 1<<20, 64, time.Minute, 4096, opts)
		if err != nil {
			t.Fatal(err)
		}
		client.asyncOpen.Store(true)
		server.asyncOpen.Store(true)
		server.SetCounters(counters)
		if mode == "timeout" {
			server.asyncPendingTimeout = 150 * time.Millisecond
		}
		if err := server.SetIncomingStreamHandler(h.handle); err != nil {
			t.Fatal(err)
		}
		client.launch()
		server.launch()
		defer func() { _ = client.Close(); _ = server.Close() }()

		ctx, cancel := openCtx()
		defer cancel()
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}

		payload := []byte("gauge me")
		if _, err := st.WriteContext(ctx, payload); err != nil {
			t.Fatalf("early write: %v", err)
		}

		// Both gauges must show the in-flight establishment.
		deadline := time.Now().Add(2 * time.Second)
		for {
			snap := counters.Snapshot()
			if snap.AsyncHandlersActive == 1 && snap.AsyncPendingBufferedBytes == int64(len(payload)) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("gauges never showed the pending stream: %+v", snap)
			}
			time.Sleep(5 * time.Millisecond)
		}

		if mode != "timeout" {
			close(h.gate)
		}
		_ = st.WaitConnected(ctx)

		deadline = time.Now().Add(2 * time.Second)
		for {
			snap := counters.Snapshot()
			if snap.AsyncHandlersActive == 0 && snap.AsyncPendingBufferedBytes == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("gauges did not return to zero (%s): %+v", mode, snap)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	t.Run("success", func(t *testing.T) { run(t, "success") })
	t.Run("failure", func(t *testing.T) { run(t, "failure") })
	t.Run("timeout", func(t *testing.T) { run(t, "timeout") })
}
