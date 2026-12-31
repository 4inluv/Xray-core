package session

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 2 regression tests: one orchestrated test per
// counterexample from the second gate review of the async-open
// rework (984e006). Each test pins the interleaving the review
// reproduced, not just the happy path.

// rework2Options returns V2 session options with the small
// windows the async tests use.
func rework2Options() sessionOptions {
	v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = 64<<10, 256<<10
	return opts
}

func rework2Session(t *testing.T, end net.Conn) *Session {
	t.Helper()
	sess, err := newConfiguredSession(end, nil, 1<<20, 64, time.Minute, 4096, rework2Options())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return sess
}

// TestCorrectionPublishesCapabilitiesLast pins the publish
// order of applyServerSettings (round 2, P0-1): the
// authoritative windows, frame ceiling, padding state and
// session limits must all be corrected BEFORE the async /
// optimistic capability flags become visible, so no stream
// can observe the new capabilities against the old snapshot.
// onServerSettings runs mid-correction (after the window
// corrections, before the outcome is recorded): in the broken
// order the capability flag was already true at that point
// while the correction was still being applied — the
// interleaving under which a 2048-byte PSH was enqueued
// against an authoritative 1024-byte stream window.
func TestCorrectionPublishesCapabilitiesLast(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	sess := rework2Session(t, clientEnd)
	defer sess.Close()
	sess.settingsConfirm = make(chan struct{})

	var insideAsync, insideOptimistic bool
	var insideWindow int
	sess.onServerSettings = func(ServerSettings) {
		insideAsync = sess.asyncOpen.Load()
		insideOptimistic = sess.optimisticOpen.Load()
		insideWindow = sess.peerSettings().StreamWindow
	}

	applyCorrection(t, sess, ServerSettings{
		IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048,
		AsyncOpen: true, OptimisticOpen: true,
		V2: &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"},
	})

	if insideWindow != 1024 {
		t.Fatalf("peer window inside correction = %d, want the authoritative 1024", insideWindow)
	}
	if insideAsync || insideOptimistic {
		t.Fatalf("capabilities visible mid-correction (async=%v optimistic=%v), want both still unpublished", insideAsync, insideOptimistic)
	}
	if !sess.asyncOpen.Load() || !sess.optimisticOpen.Load() {
		t.Fatal("capabilities not published after the correction completed")
	}
	if got := sess.negoState.Load(); got != negoConfirmed {
		t.Fatalf("negotiation state = %d, want confirmed", got)
	}
}

// TestAcceptedRequiresAuthoritativeConfirmation pins round 2
// P0-4: on a session whose settings arrive as a correction,
// an Accepted is legal only after THIS session's negotiation
// has been confirmed — the cache-inherited asyncOpen flag
// alone does not authorize it.
func TestAcceptedRequiresAuthoritativeConfirmation(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	sess := rework2Session(t, clientEnd)
	defer sess.Close()
	sess.settingsConfirm = make(chan struct{})
	sess.asyncOpen.Store(true) // inherited from cache, unconfirmed

	stream := newStream(sess, 1)
	stream.openPhase.Store(openPhaseAwaitingSYNACK)
	sess.mu.Lock()
	sess.streams[1] = stream
	sess.pending[1] = make(chan synResult, 1)
	sess.mu.Unlock()

	frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusAccepted)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handleSYNACK(frame); err == nil {
		t.Fatal("Accepted was honored before this session's authoritative confirmation")
	}

	// Once the correction lands and confirms the negotiation,
	// the same frame is legal.
	sess.confirmSettings()
	sess.mu.Lock()
	sess.pending[1] = make(chan synResult, 1)
	sess.mu.Unlock()
	if err := sess.handleSYNACK(frame); err != nil {
		t.Fatalf("Accepted after confirmation: %v", err)
	}
	if phase := stream.openPhase.Load(); phase != openPhaseAccepted {
		t.Fatalf("open phase = %d, want Accepted", phase)
	}
}

// TestLateConfirmationsSwallowedAfterLocalTimeout pins round
// 2 P0-2: a stream terminated locally by the unconfirmed-phase
// deadline (phase Closed, removal in flight) must swallow
// legal confirmations that arrive in that window under
// retired-stream semantics — never resurrecting the stream
// and never failing the session — while true duplicates and
// illegal transitions stay protocol errors.
func TestLateConfirmationsSwallowedAfterLocalTimeout(t *testing.T) {
	mkStream := func(t *testing.T, phase uint32) (*Session, *Stream) {
		clientEnd, peerEnd := net.Pipe()
		t.Cleanup(func() { peerEnd.Close() })
		sess := rework2Session(t, clientEnd)
		t.Cleanup(func() { _ = sess.Close() })
		sess.asyncOpen.Store(true)
		stream := newStream(sess, 1)
		stream.openPhase.Store(phase)
		sess.mu.Lock()
		sess.streams[1] = stream
		sess.pending[1] = make(chan synResult, 1)
		sess.mu.Unlock()
		return sess, stream
	}

	t.Run("SYNACK OK after local timeout", func(t *testing.T) {
		sess, stream := mkStream(t, openPhaseClosed)
		frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusOK)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleSYNACK(frame); err != nil {
			t.Fatalf("late SYNACK OK escalated: %v", err)
		}
		if phase := stream.openPhase.Load(); phase != openPhaseClosed {
			t.Fatalf("late SYNACK resurrected the stream: phase = %d", phase)
		}
	})

	t.Run("SYNACK Accepted after local timeout", func(t *testing.T) {
		sess, _ := mkStream(t, openPhaseClosed)
		frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusAccepted)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleSYNACK(frame); err != nil {
			t.Fatalf("late Accepted escalated: %v", err)
		}
	})

	t.Run("CONNECTED after local timeout", func(t *testing.T) {
		sess, _ := mkStream(t, openPhaseClosed)
		frame, err := protocol.NewStreamConnected(1)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleStreamConnected(frame); err != nil {
			t.Fatalf("late CONNECTED escalated: %v", err)
		}
	})

	t.Run("duplicate CONNECTED still a protocol error", func(t *testing.T) {
		sess, _ := mkStream(t, openPhaseConnected)
		frame, err := protocol.NewStreamConnected(1)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleStreamConnected(frame); err == nil {
			t.Fatal("duplicate CONNECTED was silently accepted")
		}
	})

	t.Run("SYNACK OK in Accepted phase still a protocol error", func(t *testing.T) {
		sess, _ := mkStream(t, openPhaseAccepted)
		frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusOK)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleSYNACK(frame); err == nil {
			t.Fatal("SYNACK OK after Accepted was silently accepted")
		}
	})

	t.Run("session and healthy streams survive the race", func(t *testing.T) {
		h := newGatedHandler()
		client, _ := makeAsyncPair(t, true, h.handle, nil)
		client.asyncPendingTimeout = 60 * time.Millisecond

		ctx, cancel := openCtx()
		defer cancel()
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		// Let the unconfirmed-phase deadline terminate the
		// stream locally.
		deadline := time.Now().Add(3 * time.Second)
		for st.openPhase.Load() != openPhaseClosed {
			if time.Now().After(deadline) {
				t.Fatal("local deadline did not terminate the stream")
			}
			time.Sleep(5 * time.Millisecond)
		}
		// A legal CONNECTED landing in that window is
		// swallowed, and the session stays up.
		frame, err := protocol.NewStreamConnected(st.id)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.handleStreamConnected(frame); err != nil {
			t.Fatalf("late CONNECTED after local timeout: %v", err)
		}
		select {
		case <-client.Done():
			t.Fatal("session died from a late confirmation")
		default:
		}
		// A second, healthy stream on the same session still
		// echoes end to end.
		close(h.gate)
		st2, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open healthy stream: %v", err)
		}
		payload := []byte("still alive")
		if _, err := st2.WriteContext(ctx, payload); err != nil {
			t.Fatalf("healthy stream write: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(st2, buf); err != nil {
			t.Fatalf("healthy stream echo: %v", err)
		}
		if string(buf) != string(payload) {
			t.Fatalf("echo = %q, want %q", buf, payload)
		}
	})
}

// frameCollector drains a pipe end and records every frame.
type frameCollector struct {
	mu     sync.Mutex
	frames []*protocol.Frame
}

func (c *frameCollector) countRST(streamID uint32) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, f := range c.frames {
		if f.Command == protocol.CmdRST && f.StreamID == streamID {
			n++
		}
	}
	return n
}

func (c *frameCollector) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// rework2Server builds a launched accepting session on a pipe
// whose peer end is drained by a frame collector.
func rework2Server(t *testing.T, handler IncomingStreamHandler) (*Session, *frameCollector) {
	t.Helper()
	serverEnd, peerEnd := net.Pipe()
	sess := rework2Session(t, serverEnd)
	sess.asyncOpen.Store(true)
	if err := sess.SetIncomingStreamHandler(handler); err != nil {
		t.Fatal(err)
	}
	collector := &frameCollector{}
	go func() {
		reader := bufio.NewReader(peerEnd)
		for {
			frame, err := protocol.ReadFrame(reader, 1<<20)
			if err != nil {
				return
			}
			collector.mu.Lock()
			collector.frames = append(collector.frames, frame)
			collector.mu.Unlock()
		}
	}()
	sess.launch()
	t.Cleanup(func() { _ = sess.Close(); _ = peerEnd.Close() })
	return sess, collector
}

func rework2SYN(t *testing.T, sess *Session, id uint32) {
	t.Helper()
	frame, err := protocol.NewSYN(id, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handleIncomingSYN(frame); err != nil {
		t.Fatalf("handle SYN: %v", err)
	}
}

// TestCloseAndDeadlineEmitExactlyOneRST pins round 2 P0-3 for
// the local-close path: whichever of Stream.Close and the
// pending deadline wins the terminal claim, exactly one RST
// reaches the wire for the stream.
func TestCloseAndDeadlineEmitExactlyOneRST(t *testing.T) {
	setup := func(t *testing.T) (*Session, *frameCollector, *Stream, *gatedHandler) {
		h := newGatedHandler()
		captured := make(chan *Stream, 1)
		sess, collector := rework2Server(t, func(ctx context.Context, st *Stream, dst protocol.Address) error {
			select {
			case captured <- st:
			default:
			}
			return h.handle(ctx, st, dst)
		})
		rework2SYN(t, sess, 1)
		collector.waitFor(t, "SYNACK Accepted", func() bool {
			collector.mu.Lock()
			defer collector.mu.Unlock()
			for _, f := range collector.frames {
				if f.Command == protocol.CmdSYNACK {
					return true
				}
			}
			return false
		})
		select {
		case srvStream := <-captured:
			return sess, collector, srvStream, h
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not capture the stream")
			return nil, nil, nil, nil
		}
	}

	t.Run("deadline first, then close", func(t *testing.T) {
		sess, collector, srvStream, _ := setup(t)
		sess.expireAsyncPending(1)
		collector.waitFor(t, "deadline RST", func() bool { return collector.countRST(1) == 1 })
		_ = srvStream.Close()
		// Give a buggy second RST a chance to land.
		time.Sleep(150 * time.Millisecond)
		if n := collector.countRST(1); n != 1 {
			t.Fatalf("RST count = %d, want exactly 1", n)
		}
	})

	t.Run("close first, then deadline", func(t *testing.T) {
		sess, collector, srvStream, _ := setup(t)
		_ = srvStream.Close()
		collector.waitFor(t, "close RST", func() bool { return collector.countRST(1) == 1 })
		sess.expireAsyncPending(1)
		time.Sleep(150 * time.Millisecond)
		if n := collector.countRST(1); n != 1 {
			t.Fatalf("RST count = %d, want exactly 1", n)
		}
		if got := serverPending(t, sess); got != 0 {
			t.Fatalf("pending slots = %d after close, want 0", got)
		}
	})

	t.Run("concurrent close and deadline", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			sess, collector, srvStream, _ := setup(t)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); sess.expireAsyncPending(1) }()
			go func() { defer wg.Done(); _ = srvStream.Close() }()
			wg.Wait()
			collector.waitFor(t, "the single RST", func() bool { return collector.countRST(1) >= 1 })
			time.Sleep(30 * time.Millisecond)
			if n := collector.countRST(1); n != 1 {
				t.Fatalf("iteration %d: RST count = %d, want exactly 1", i, n)
			}
			if got := serverPending(t, sess); got != 0 {
				t.Fatalf("iteration %d: pending slots = %d, want 0", i, got)
			}
		}
	})
}

// TestShutdownSettlesAsyncPending pins round 2 P0-3 for the
// teardown path: session shutdown must run pending streams
// through the same terminal arbitration — slot released,
// handler context cancelled, pending-buffered gauge settled —
// instead of deleting the stream table directly (which left
// asyncPending at 1 and the dial running).
func TestShutdownSettlesAsyncPending(t *testing.T) {
	h := newGatedHandler()
	handlerCtxSeen := make(chan context.Context, 1)
	serverEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, serverEnd)
	counters := &metrics.Counters{}
	sess.SetCounters(counters) // before launch, per SetCounters' contract
	sess.asyncOpen.Store(true)
	if err := sess.SetIncomingStreamHandler(func(ctx context.Context, st *Stream, dst protocol.Address) error {
		handlerCtxSeen <- ctx
		return h.handle(ctx, st, dst)
	}); err != nil {
		t.Fatal(err)
	}
	sess.launch()
	defer sess.Close()

	rework2SYN(t, sess, 1)

	var handlerCtx context.Context
	select {
	case handlerCtx = <-handlerCtxSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("handler was not entered")
	}
	if got := serverPending(t, sess); got != 1 {
		t.Fatalf("pending slots = %d, want 1", got)
	}

	// Buffer early data against the pending stream so the
	// gauge is non-zero going into the teardown.
	sess.mu.Lock()
	srvStream := sess.streams[1]
	sess.mu.Unlock()
	psh, err := protocol.NewPSH(1, []byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh); err != nil {
		t.Fatalf("deliver early data: %v", err)
	}
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 5 {
		t.Fatalf("pending buffered gauge = %d, want 5", got)
	}
	_ = srvStream

	_ = sess.Close()

	if got := serverPending(t, sess); got != 0 {
		t.Fatalf("pending slots = %d after shutdown, want 0", got)
	}
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 0 {
		t.Fatalf("pending buffered gauge = %d after shutdown, want 0", got)
	}
	select {
	case <-handlerCtx.Done():
	default:
		t.Fatal("handler context was not cancelled by shutdown")
	}
}

// TestFirstConfirmationEnqueueFailureTerminatesSession pins
// round 2 P0-5: a must-deliver establishment confirmation that
// cannot even be queued — the Accepted on the two-phase path,
// the SYNACK on the synchronous path — converges on session
// termination instead of being silently dropped.
func TestFirstConfirmationEnqueueFailureTerminatesSession(t *testing.T) {
	build := func(t *testing.T, async bool) *Session {
		clientEnd, peerEnd := net.Pipe()
		t.Cleanup(func() { peerEnd.Close() })
		sess := rework2Session(t, clientEnd)
		sess.asyncOpen.Store(async)
		sess.queue.controlLimit = 0 // every control frame enqueue fails
		if err := sess.SetIncomingStreamHandler(func(context.Context, *Stream, protocol.Address) error {
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return sess
	}

	t.Run("Accepted", func(t *testing.T) {
		sess := build(t, true)
		rework2SYN(t, sess, 1)
		select {
		case <-sess.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session did not terminate after the Accepted frame could not be queued")
		}
		if got := serverPending(t, sess); got != 0 {
			t.Fatalf("pending slots = %d, want 0", got)
		}
	})

	t.Run("synchronous SYNACK", func(t *testing.T) {
		sess := build(t, false)
		rework2SYN(t, sess, 1)
		select {
		case <-sess.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session did not terminate after the SYNACK frame could not be queued")
		}
	})
}

// TestCachedUnconfirmedDeathForcesSyncProbe pins round 2
// P0-6: when a CACHED optimistic session dies before its
// correction arrives, the next dial must go straight to the
// synchronous probe — cache dropped AND cold-optimistic
// failure marked — instead of spending the redial budget on
// another provisional optimistic dial. (The other two cells
// of the gate's downgrade matrix — v5 cache against a v3+V2
// server and against an explicitly V2-less server — are
// covered by TestNegotiationOptimisticRedial /
// TestCachedV2CorrectionWithoutV2FailsSession and the
// synchronous fallback they exercise.)
func TestCachedUnconfirmedDeathForcesSyncProbe(t *testing.T) {
	fx := newNegotiationFixture(t)

	first, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool1, err := first.StartPool(ctx)
	if err != nil {
		t.Fatalf("first pool: %v", err)
	}
	echoRoundTrip(t, pool1)
	cached, _ := first.negotiationSnapshot()
	if cached == nil || cached.V2 == nil {
		t.Fatal("first client has no cache to seed from")
	}
	masterCopy := append([]byte(nil), first.masterSecret...)
	_ = first.Close()

	codec, err := protocol.DeriveCommandCodec(masterCopy)
	if err != nil {
		t.Fatal(err)
	}
	maxFrame := fx.clientCfg.Flow.MaxFrameBytes

	client, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Cached optimistic dial, closed before the correction
	// can be applied — the unconfirmed-death case. The close
	// races the correction frame on the wire; retry the cycle
	// (re-seeding the cache each time, as a fresh process
	// would have it) until the close wins once.
	for attempt := 0; attempt < 8 && !client.coldOptimisticFailed(); attempt++ {
		client.recordNegotiation(*cached)
		sess, err := client.dialSession(ctx, codec, maxFrame)
		if err != nil {
			t.Fatalf("cached optimistic dial: %v", err)
		}
		if sess.settingsConfirm == nil {
			t.Fatal("seeded dial was not optimistic")
		}
		_ = sess.Close()
	}
	if !client.coldOptimisticFailed() {
		t.Fatal("no unconfirmed-death cycle landed in 8 attempts")
	}

	cachedNow, legacy := client.negotiationSnapshot()
	if legacy {
		t.Fatal("unconfirmed cached death marked the server legacy (only the sync probe may)")
	}
	if cachedNow != nil {
		t.Fatal("cache survived the unconfirmed death")
	}
	if !client.coldOptimisticFailed() {
		t.Fatal("cold-optimistic failure not marked: the next dial would re-enter the provisional optimistic path")
	}

	// The next dial is the synchronous probe: no optimistic
	// confirmation channel, and it works end to end.
	sess2, err := client.dialSession(ctx, codec, maxFrame)
	if err != nil {
		t.Fatalf("synchronous probe dial: %v", err)
	}
	defer sess2.Close()
	if sess2.settingsConfirm != nil {
		t.Fatal("dial after an unconfirmed cached death was optimistic again, want the synchronous probe")
	}
	st, err := sess2.OpenStream(ctx, protocol.Address{Host: "example.com", Port: 443})
	if err != nil {
		t.Fatalf("open stream on probe session: %v", err)
	}
	defer st.Close()
	msg := []byte("probe-echo")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// TestRejectedSetEvictionKeepsFreshEntries pins round 2
// P1-1: the rejected-stream record must never be cleared
// wholesale — an entry still inside the late-data window
// survives any amount of later churn, while entries past the
// retention TTL may be evicted.
func TestRejectedSetEvictionKeepsFreshEntries(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, clientEnd)
	defer sess.Close()

	sess.mu.Lock()
	// Fill the set past its bound with fresh rejections, then
	// record one more fresh rejection — whose trailing data
	// may still be in flight — at the bound: its own
	// insertion runs the eviction check, and a fresh entry
	// must never be forgotten by it. (Since rework round 3
	// eviction consumes the rejection queue in refusal order,
	// the fresh entry is recorded after the fill so the
	// entries aged below form the queue's expired prefix —
	// the only aging pattern real time can produce.)
	for id := uint32(100000); len(sess.rejected) <= maxRejectedStreamIDs; id++ {
		sess.noteRejectedLocked(id)
	}
	sess.noteRejectedLocked(4242)
	if !sess.isRejectedLocked(4242) {
		sess.mu.Unlock()
		t.Fatal("fresh rejection was forgotten when the set filled (wholesale clear or unsafe eviction)")
	}
	// Entries past the TTL are evictable: backdate everything
	// except the fresh one, then insert past the bound. The
	// backdating ages the rejection queue's records together
	// with the map entries — eviction consumes the queue in
	// refusal order, so the two must tell the same time
	// story, exactly as production insertions write them.
	aged := time.Now().Add(-2 * rejectedStreamTTL)
	for id := range sess.rejected {
		if id != 4242 {
			sess.rejected[id] = aged
		}
	}
	for e := sess.rejectedQueue.Front(); e != nil; e = e.Next() {
		record := e.Value.(rejectedRecord)
		if record.id != 4242 {
			record.at = aged
			e.Value = record
		}
	}
	before := len(sess.rejected)
	for id := uint32(200000); id < 200100; id++ {
		sess.noteRejectedLocked(id)
	}
	if len(sess.rejected) >= before {
		sess.mu.Unlock()
		t.Fatal("expired entries were not evicted at the bound")
	}
	if !sess.isRejectedLocked(4242) {
		sess.mu.Unlock()
		t.Fatal("fresh rejection was evicted together with the expired ones")
	}
	sess.mu.Unlock()

	// A late PSH for the still-remembered rejection is
	// discarded per-stream, never a session failure.
	psh, err := protocol.NewPSH(4242, []byte("trailing"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh); err != nil {
		t.Fatalf("late PSH for a remembered rejection escalated: %v", err)
	}
	// And a truly unknown stream ID remains a protocol error.
	psh2, err := protocol.NewPSH(999999, []byte("bogus"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh2); err == nil {
		t.Fatal("PSH for a truly unknown stream was silently accepted")
	}
}

// TestSyncFallbackHandlerContextCancelledOnRemoval pins
// round 2 P1-2: streams admitted on the synchronous fallback
// path (the 33rd and beyond) get the same stream-scoped
// handler context as the async path, so removing the stream
// mid-dial cancels the dial instead of leaving it running on
// the session context.
func TestSyncFallbackHandlerContextCancelledOnRemoval(t *testing.T) {
	started := make(chan context.Context, 1)
	released := make(chan struct{})
	handler := func(ctx context.Context, st *Stream, dst protocol.Address) error {
		started <- ctx
		<-ctx.Done()
		close(released)
		return ctx.Err()
	}
	client, server := makeAsyncPair(t, false, handler, nil)

	ctx, cancel := openCtx()
	defer cancel()
	openDone := make(chan error, 1)
	go func() {
		_, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		openDone <- err
	}()

	var handlerCtx context.Context
	select {
	case handlerCtx = <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("sync handler was not entered")
	}

	// The peer resets the stream mid-dial.
	rst, err := protocol.NewRST(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.handleRST(rst); err != nil {
		t.Fatalf("handle RST: %v", err)
	}

	select {
	case <-handlerCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("sync fallback handler context was not cancelled by stream removal")
	}
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("sync handler did not unwind after cancellation")
	}
	// The reset was injected on the accepting side only; the
	// opener is released by cancelling its context.
	cancel()
	select {
	case err := <-openDone:
		if err == nil {
			t.Fatal("opener reported success for a reset stream")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opener was not released by context cancellation")
	}
}

// TestPendingBufferedGaugeSettlesAfterResolution pins round
// 2 P1-3: bytes consumed AFTER the terminal claim — the relay
// the handler started reading the early data — must still
// settle the pending-buffered gauge, through the per-stream
// ledger, so the gauge returns to exactly zero instead of
// keeping a permanent residue.
func TestPendingBufferedGaugeSettlesAfterResolution(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, clientEnd)
	defer sess.Close()
	counters := &metrics.Counters{}
	sess.counters = counters

	stream := newStream(sess, 1)
	stream.acceptPhase.Store(asyncPhasePending)
	sess.mu.Lock()
	sess.streams[1] = stream
	sess.asyncPending = 1
	sess.mu.Unlock()

	psh, err := protocol.NewPSH(1, []byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh); err != nil {
		t.Fatalf("deliver early data: %v", err)
	}
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 5 {
		t.Fatalf("gauge = %d after delivery, want 5", got)
	}

	// The establishment resolves (terminal claim) BEFORE the
	// buffered bytes are consumed — the interleaving that
	// leaked: consumption after the phase flip was never
	// subtracted, and the release then read an empty buffer.
	if !sess.resolveAsyncPending(stream) {
		t.Fatal("terminal claim was lost")
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("consume early data after resolution: %v", err)
	}
	sess.releasePendingBuffered(stream)
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 0 {
		t.Fatalf("gauge = %d after resolution + consumption + release, want exactly 0", got)
	}
	if stream.pendingBuffered != 0 {
		t.Fatalf("per-stream ledger = %d, want 0", stream.pendingBuffered)
	}

	// The abort path settles too: buffer more data on a fresh
	// pending stream, then abort (which discards the buffer
	// through consumeLocked) and release.
	stream2 := newStream(sess, 3)
	stream2.acceptPhase.Store(asyncPhasePending)
	sess.mu.Lock()
	sess.streams[3] = stream2
	sess.mu.Unlock()
	psh2, err := protocol.NewPSH(3, []byte("more-data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh2); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 9 {
		t.Fatalf("gauge = %d after second delivery, want 9", got)
	}
	stream2.abort(errors.New("test abort"))
	sess.releasePendingBuffered(stream2)
	if got := counters.Snapshot().AsyncPendingBufferedBytes; got != 0 {
		t.Fatalf("gauge = %d after abort + release, want exactly 0", got)
	}
}

// TestUDPReservationReleasedOnNegoFailed pins round 2 P1-4:
// the failed-negotiation early return in UDP openClient must
// settle the pool reservation exactly once, like every other
// exit path.
func TestUDPReservationReleasedOnNegoFailed(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, clientEnd)
	defer sess.Close()
	sess.settingsConfirm = make(chan struct{})
	sess.failSettings() // negotiation failed, confirmation closed

	mgr, err := NewUDPClientManager(sess, time.Minute)
	if err != nil {
		t.Fatalf("new UDP manager: %v", err)
	}
	entry := &sessionEntry{session: sess, notify: make(chan struct{}, 1)}
	entry.reservations.Store(1)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = mgr.openClient(ctx, protocol.Address{Host: "example.org", Port: 53}, entry)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("openClient error = %v, want ErrSessionClosed", err)
	}
	if got := entry.reservations.Load(); got != 0 {
		t.Fatalf("reservation count = %d after failed-negotiation return, want 0 (leaked)", got)
	}
}

// TestZeroEarlyDataAtFrameLevel is the frame-level regression
// for the optimistic capability gate, kept as a permanent
// test: with optimistic_open NOT confirmed, holding the
// SYNACK for 80ms must show exactly one frame on the wire —
// the SYN — and no PSH; after the Accepted lands, data flows.
// The positive control (capability on) shows the PSH inside
// the same hold window.
func TestZeroEarlyDataAtFrameLevel(t *testing.T) {
	run := func(t *testing.T, optimistic bool) (sawPSHBeforeAck bool, st *Stream, sess *Session, peerEnd net.Conn, reader *bufio.Reader) {
		clientEnd, peer := net.Pipe()
		sess = rework2Session(t, clientEnd)
		sess.asyncOpen.Store(true)
		sess.optimisticOpen.Store(optimistic)
		sess.launch()
		t.Cleanup(func() { _ = sess.Close(); _ = peer.Close() })
		reader = bufio.NewReader(peer)

		ctx, cancel := openCtx()
		t.Cleanup(cancel)
		openDone := make(chan *Stream, 1)
		go func() {
			s, err := sess.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
			if err == nil {
				openDone <- s
			}
		}()

		// Read the SYN.
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		syn, err := protocol.ReadFrame(reader, 1<<20)
		if err != nil {
			t.Fatalf("read SYN: %v", err)
		}
		if syn.Command != protocol.CmdSYN {
			t.Fatalf("first frame = %s, want SYN", syn.Command)
		}

		if optimistic {
			// OpenStream has already returned; write at once
			// and expect the PSH inside the hold window.
			select {
			case st = <-openDone:
			case <-time.After(2 * time.Second):
				t.Fatal("optimistic OpenStream did not return before any ack")
			}
			if _, err := st.WriteContext(ctx, []byte("early")); err != nil {
				t.Fatalf("optimistic write: %v", err)
			}
			_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			f, err := protocol.ReadFrame(reader, 1<<20)
			if err != nil {
				t.Fatalf("read early PSH: %v", err)
			}
			if f.Command == protocol.CmdPSH {
				sawPSHBeforeAck = true
			}
			return sawPSHBeforeAck, st, sess, peer, reader
		}

		// Capability off: hold the SYNACK 80ms and collect
		// every frame that arrives in the window.
		_ = peer.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		for {
			f, err := protocol.ReadFrame(reader, 1<<20)
			if err != nil {
				break // deadline: window over
			}
			if f.Command == protocol.CmdPSH {
				sawPSHBeforeAck = true
			}
		}
		_ = peer.SetReadDeadline(time.Time{})

		// Release the open with an Accepted; the opener
		// returns, writes, and the PSH must now flow.
		ack, err := protocol.NewSYNACK(syn.StreamID, protocol.SYNACKStatusAccepted)
		if err != nil {
			t.Fatal(err)
		}
		if err := protocol.WriteFrame(peer, ack, 1<<20); err != nil {
			t.Fatalf("write SYNACK: %v", err)
		}
		select {
		case st = <-openDone:
		case <-time.After(2 * time.Second):
			t.Fatal("OpenStream did not return after Accepted")
		}
		if _, err := st.WriteContext(ctx, []byte("after-ack")); err != nil {
			t.Fatalf("write after ack: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		f, err := protocol.ReadFrame(reader, 1<<20)
		if err != nil {
			t.Fatalf("read PSH after ack: %v", err)
		}
		if f.Command != protocol.CmdPSH {
			t.Fatalf("frame after ack = %s, want PSH", f.Command)
		}
		return sawPSHBeforeAck, st, sess, peer, reader
	}

	t.Run("capability off sends nothing before the first ack", func(t *testing.T) {
		sawPSH, _, _, _, _ := run(t, false)
		if sawPSH {
			t.Fatal("PSH reached the wire before any acknowledgement with optimistic_open off")
		}
	})

	t.Run("capability on sends data inside the hold window", func(t *testing.T) {
		sawPSH, _, _, _, _ := run(t, true)
		if !sawPSH {
			t.Fatal("optimistic open did not put data on the wire before the ack (positive control failed)")
		}
	})
}

// TestServerCapabilityConfigSwitches pins the server-side
// configuration gates (round 2, schema v1 form): the
// session.open.mode enum defaults to optimistic when absent,
// each mode yields exactly its capability pair, and
// negotiation honors them. The old tri-state pair's
// "optimistic without async" combination is unrepresentable
// in the enum by construction.
func TestServerCapabilityConfigSwitches(t *testing.T) {
	if !(config.OpenConfig{}).AsyncEnabled() {
		t.Fatal("open mode must default to async-enabled when absent")
	}
	if !(config.OpenConfig{}).OptimisticEnabled() {
		t.Fatal("open mode must default to optimistic-enabled when absent")
	}
	if (config.OpenConfig{Mode: config.OpenModeSync}).AsyncEnabled() {
		t.Fatal("mode sync must disable async open")
	}
	if (config.OpenConfig{Mode: config.OpenModeSync}).OptimisticEnabled() {
		t.Fatal("mode sync must disable optimistic open")
	}
	if !(config.OpenConfig{Mode: config.OpenModeAsync}).AsyncEnabled() {
		t.Fatal("mode async must enable async open")
	}
	if (config.OpenConfig{Mode: config.OpenModeAsync}).OptimisticEnabled() {
		t.Fatal("mode async must leave optimistic open off")
	}
	if !(config.OpenConfig{Mode: config.OpenModeOptimistic}).AsyncEnabled() ||
		!(config.OpenConfig{Mode: config.OpenModeOptimistic}).OptimisticEnabled() {
		t.Fatal("mode optimistic must enable both capabilities")
	}

	v2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}
	client := ClientSettings{ClientName: "lantls-client", MaxVersion: CurrentProtocolVersion, V2: v2}

	negotiate := func(async, optimistic bool) ServerSettings {
		got, err := NegotiateServerSettings(ServerSettings{
			IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048,
			AsyncOpen: async, OptimisticOpen: optimistic, V2: v2,
		}, client)
		if err != nil {
			t.Fatalf("negotiate: %v", err)
		}
		return got
	}
	if got := negotiate(false, false); got.AsyncOpen || got.OptimisticOpen {
		t.Fatalf("async switch off must close both capabilities, got async=%v optimistic=%v", got.AsyncOpen, got.OptimisticOpen)
	}
	// The half-set combination is a validation error at the
	// settings layer; the server construction normalizes the
	// config switches so it can never arise from configuration
	// (see the configured settings in handleSession).
	if err := (ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, OptimisticOpen: true, V2: v2}).Validate(); err == nil {
		t.Fatal("optimistic-without-async settings passed validation")
	}
	if got := negotiate(true, false); !got.AsyncOpen || got.OptimisticOpen {
		t.Fatalf("optimistic switch off must leave async on, got async=%v optimistic=%v", got.AsyncOpen, got.OptimisticOpen)
	}
	if got := negotiate(true, true); !got.AsyncOpen || !got.OptimisticOpen {
		t.Fatalf("both switches on must confirm both, got async=%v optimistic=%v", got.AsyncOpen, got.OptimisticOpen)
	}
}
