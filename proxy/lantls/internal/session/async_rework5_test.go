package session

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 5 regression tests: one orchestrated test per
// counterexample from the fifth gate review of the async-open
// rework (396274a). The round 4 bridge/grace mechanisms closed
// the retirement-truncation class, but their lifecycle edges
// were too loose in three places:
//
//   - NEW-P1-3: an unestablished stream's pending dial could
//     outlive its session. The round 4 preserve predicate
//     (clean transport EOF + peer FIN) did not require the
//     stream to be established, so a stream still dialing when
//     its session ended cleanly was "preserved" and its dial
//     ran on — up to the whole forward grace — after the
//     session was gone (gate review: 10/10). Whether the dial
//     died with the session depended on the race between the
//     FIN/EOF landing and the dial completing. Session
//     termination must cancel EVERY unestablished stream's
//     dial context immediately, and start no new dials.
//   - NEW-P1-4: the same predicate misjudged abnormal EOF
//     teardowns as clean retirements: it never asked whether
//     the half-close chain had actually completed, so an
//     established stream torn down mid-flight by a transport
//     EOF — local direction never closed, relay still in
//     flight in both directions — was preserved and its
//     forwarding waited out the grace instead of being
//     cancelled promptly. Preserve now requires the provable
//     clean chain: established, never reset, both directions
//     FIN-closed, natural read-end EOF. (The receive buffer
//     is not part of the chain: at a real rotation teardown
//     the upload stream measurably still holds its full
//     payload — the relay has not been scheduled into its
//     first read — and requiring it drained would
//     reintroduce the round 4 truncation. See
//     teardownPreservesForwarding.)
//   - NEW-P1-5: the bridge's session-end preserve branch
//     armed a bare AfterFunc(forwardGrace, cancel) and
//     exited, so when the relay then completed and closed
//     the stream, nothing was listening any more: the
//     handler context waited out the whole grace (~30s in
//     production) even though forwarding had finished.
//     Completion-driven retirement must stay in force past
//     the session's end; the grace timer is only the
//     backstop for a relay that never finishes, and it must
//     not linger once completion retires the context.

// rework5DialGate is a handler whose establishment IS a
// pending dial: it announces itself, then blocks until its
// handler context is cancelled, exactly as a dial to an
// unresponsive destination blocks in egress.DialContext. It
// records how many times it was invoked (no new dial may
// start after the session ends) and the context it ran
// under, so tests can assert prompt cancellation.
type rework5DialGate struct {
	mu      sync.Mutex
	calls   int
	ctx     context.Context
	started chan struct{}
	exited  chan struct{}
}

func newRework5DialGate() *rework5DialGate {
	return &rework5DialGate{
		started: make(chan struct{}, 1),
		exited:  make(chan struct{}, 1),
	}
}

func (g *rework5DialGate) handler() IncomingStreamHandler {
	return func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		g.mu.Lock()
		g.calls++
		g.ctx = ctx
		g.mu.Unlock()
		select {
		case g.started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		select {
		case g.exited <- struct{}{}:
		default:
		}
		return ctx.Err()
	}
}

func (g *rework5DialGate) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *rework5DialGate) handlerCtx() context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ctx
}

// --- NEW-P1-3: session end cancels every unestablished dial ---

// TestUnestablishedDialCancelledAtSessionEnd pins round 5
// NEW-P1-3. The fixture stages the gate review's reproducer
// deterministically: the client sends its payload and FINs
// the stream (so the server-side stream is RemoteClosed),
// the server handler is still inside its dial, and then the
// transport closes cleanly — the server session observes a
// natural EOF, the exact shape the round 4 preserve clause
// rewarded. On the old code the unestablished stream was
// preserved and the dial ran on toward the (here 10s)
// forward grace; the dial context must now be cancelled
// immediately when the session terminates, the handler must
// exit, and no further dial may start. Both admission paths
// are exercised: the pending dial exists on the synchronous
// path exactly as on the Accepted path.
func TestUnestablishedDialCancelledAtSessionEnd(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-pending"), 4096)

	paths := []struct {
		name  string
		async bool
		// finStages reports whether this path can put the
		// server-side stream into RemoteClosed while its
		// establishment is still pending. On the Accepted
		// path the opener holds its stream from the Accepted
		// reply and can FIN at once; on the synchronous path
		// the opener has no stream handle until the handler
		// returns, so a pre-establishment FIN cannot exist
		// and the cell is a guard rather than a reproducer.
		finStages bool
	}{
		{"synchronous", false, false},
		{"accepted", true, true},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				gate := newRework5DialGate()
				client, server := makeHalfClosePair(t, path.async,
					gate.handler(), func(s *Session) {
						// The grace must not be what saves
						// the old code: at 10s, a dial that
						// merely waits out the grace is
						// indistinguishable from a leak
						// inside the assertion window.
						s.forwardGrace = 10 * time.Second
					})

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				openErr := make(chan error, 1)
				go func() {
					st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: 9})
					if err == nil {
						// The payload + FIN are what put
						// the server-side stream into
						// RemoteClosed before the
						// transport closes.
						_, _ = st.Write(payload)
						_ = st.CloseWrite()
					}
					openErr <- err
				}()

				// The server handler is inside its dial.
				select {
				case <-gate.started:
				case <-time.After(3 * time.Second):
					cancel()
					t.Fatalf("iteration %d: server handler never started its dial", i)
				}

				if path.finStages {
					// Deterministically stage the FIN: the
					// server-side stream must be
					// RemoteClosed BEFORE the transport
					// closes, or the EOF teardown races
					// the FIN frame and the cell exercises
					// nothing.
					deadline := time.Now().Add(3 * time.Second)
					for {
						server.mu.Lock()
						srv := server.streams[1]
						server.mu.Unlock()
						if srv != nil && srv.RemoteClosed() {
							break
						}
						if time.Now().After(deadline) {
							cancel()
							t.Fatalf("iteration %d: server stream never became RemoteClosed; FIN did not stage", i)
						}
						time.Sleep(2 * time.Millisecond)
					}
				}

				// End the session the rotation way: the
				// peer closes, this side observes a clean
				// transport EOF.
				_ = client.Close()
				select {
				case <-server.Done():
				case <-time.After(3 * time.Second):
					cancel()
					t.Fatalf("iteration %d: server session did not end", i)
				}

				// The pending dial's context must be
				// cancelled immediately — orders of
				// magnitude inside the 10s grace.
				hctx := gate.handlerCtx()
				if hctx == nil {
					cancel()
					t.Fatalf("iteration %d: handler context not recorded", i)
				}
				select {
				case <-hctx.Done():
				case <-time.After(1 * time.Second):
					cancel()
					t.Fatalf("iteration %d: unestablished dial context still live 1s after session end (grace is 10s)", i)
				}

				// The handler actually stops (its dial is
				// interrupted, not merely disowned), and
				// no new dial starts after the session
				// ended.
				select {
				case <-gate.exited:
				case <-time.After(1 * time.Second):
					cancel()
					t.Fatalf("iteration %d: pending dial handler did not exit after session end", i)
				}
				if got := gate.callCount(); got != 1 {
					cancel()
					t.Fatalf("iteration %d: handler invoked %d times, want exactly 1 (no dial may start after session end)", i, got)
				}

				cancel()
				_ = <-openErr
			}
		})
	}
}

// --- NEW-P1-4: abnormal EOF is not a clean retirement ---

// rework5GatedRelayHandler is an established-stream fixture:
// it dials the target at once (establishment completes, the
// handler returns success), but the relay it starts parks on
// readGate before its first read of the stream. With the
// gate shut the stream's receive buffer provably has NOT
// drained when the test tears the session down; with the
// gate open from the start the relay drains the stream into
// a gated destination write (the round 4 shape). The handler
// context is captured for promptness assertions. The parked
// goroutine exits on relay-context cancellation as well as
// on the gate release, and relayDone reports its exit, so a
// teardown that cancels the handler context provably reaps
// the goroutine too — a fixture goroutine parked with no
// exit path would leak past the test that staged it
// (rework round 6, P1-4 fixture hardening).
type rework5GatedRelayHandler struct {
	target  string
	gate    *gatedConn
	readRel chan struct{}

	relayDone chan struct{}

	mu  sync.Mutex
	ctx context.Context
}

func (h *rework5GatedRelayHandler) handler() IncomingStreamHandler {
	return func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		h.mu.Lock()
		h.ctx = ctx
		h.mu.Unlock()
		relayCtx, cancel := context.WithCancel(ctx)
		upstream, err := (&net.Dialer{}).DialContext(relayCtx, "tcp", h.target)
		if err != nil {
			cancel()
			return err
		}
		h.gate.Conn = upstream
		go func() {
			defer cancel()
			defer h.gate.Close()
			if h.relayDone != nil {
				defer close(h.relayDone)
			}
			select {
			case <-h.readRel: // park before the first stream read
			case <-relayCtx.Done():
				return
			}
			mirrorRelay(relayCtx, stream, h.gate)
			_ = stream.Close()
		}()
		return nil
	}
}

func (h *rework5GatedRelayHandler) handlerCtx() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ctx
}

// recordingTarget is a plain TCP destination: it accepts,
// reads to EOF and records exactly what arrived. Unlike
// halfCloseTarget it does not close its own write direction
// first, so the relay's upstream->stream copy stays open and
// the server-side stream stays in the session table until
// the relay itself finishes.
type recordingTarget struct {
	addr string

	mu       sync.Mutex
	received [][]byte
}

func startRecordingTarget(t *testing.T) *recordingTarget {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tgt := &recordingTarget{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				tgt.mu.Lock()
				tgt.received = append(tgt.received, data)
				tgt.mu.Unlock()
			}(conn)
		}
	}()
	return tgt
}

func (tgt *recordingTarget) waitReceived(t *testing.T, idx int) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tgt.mu.Lock()
		if len(tgt.received) > idx {
			data := tgt.received[idx]
			tgt.mu.Unlock()
			return data
		}
		tgt.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("target did not finish reading connection %d", idx)
	return nil
}

// TestAbnormalEOFTeardownCancelsEstablishedStream pins round
// 5 NEW-P1-4's abnormal cell: an established stream whose
// peer FIN'd, but whose half-close chain is provably
// incomplete — the relay is parked before its first read,
// so the receive buffer has NOT drained and the local
// direction was never closed (the silent target never
// FINs, so the relay never CloseWrites the stream) — is
// torn down by a clean transport EOF. The round 4 predicate
// (EOF + RemoteClosed, and the bridge's established-only
// branch) preserved exactly this stream and its forwarding
// waited out the grace; with the chain incomplete in two
// places the teardown must cancel the handler context
// promptly and abort the stream, not preserve it.
func TestAbnormalEOFTeardownCancelsEstablishedStream(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-halfclose"), 4096) // 65536 bytes

	target := startRecordingTarget(t)
	h := &rework5GatedRelayHandler{
		gate:      newGatedConn(nil),
		readRel:   make(chan struct{}), // never released: buffer cannot drain
		relayDone: make(chan struct{}),
	}
	_, portStr, _ := net.SplitHostPort(target.addr)
	port, _ := strconv.Atoi(portStr)
	h.target = target.addr

	client, server := makeHalfClosePair(t, false, h.handler(), func(s *Session) {
		s.forwardGrace = 10 * time.Second
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	// The handler returned success (the stream is
	// established), the peer's FIN has provably landed on
	// the server stream (RemoteClosed — the round 6 fixture
	// hardening requires the FIN's arrival to be staged
	// explicitly, not inferred from the payload's: the two
	// travel in separate frames and only the FIN completes
	// the half of the chain this cell exercises), and the
	// payload is provably still sitting in the server
	// stream's receive buffer: the relay is parked before
	// its first read.
	deadline := time.Now().Add(3 * time.Second)
	for {
		server.mu.Lock()
		srv := server.streams[1]
		server.mu.Unlock()
		if srv == nil {
			t.Fatal("server stream vanished before teardown")
		}
		if !srv.established.Load() {
			if time.Now().After(deadline) {
				t.Fatal("stream never became established")
			}
			time.Sleep(2 * time.Millisecond)
			continue
		}
		srv.mu.Lock()
		buffered := srv.recv.Len()
		srv.mu.Unlock()
		if buffered == len(payload) && srv.RemoteClosed() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("staged state never reached: receive buffer holds %d of %d bytes, remoteClosed=%v; fixture could not stage the undrained state", buffered, len(payload), srv.RemoteClosed())
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Tear the session down with a clean transport EOF.
	_ = client.Close()
	select {
	case <-server.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("server session did not end")
	}

	// Not a provably clean retirement: the forwarding must
	// be cancelled promptly, orders of magnitude inside the
	// 10s grace the old predicate would have granted it.
	hctx := h.handlerCtx()
	if hctx == nil {
		t.Fatal("handler context not recorded")
	}
	select {
	case <-hctx.Done():
	case <-time.After(1 * time.Second):
		t.Fatal("established stream with undrained buffer was preserved at EOF teardown: handler context still live 1s after session end (grace is 10s)")
	}

	// The cancellation must also reap the parked relay
	// goroutine: it was blocked with no read in flight, and
	// the round 6 fixture guarantees it an exit on the relay
	// context — assert that exit actually happens, so the
	// fixture can never silently park a goroutine past the
	// test again.
	select {
	case <-h.relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("parked relay goroutine did not exit after its context was cancelled")
	}
}

// rework5CleanRelayHandler stages the completed half-close
// chain deterministically. Its stream->target copy drains
// the stream into a gated destination write (the round 4
// parked-write shape); its target->stream copy CloseWrites
// the stream only when the test releases finRel, and the
// target is silent, so the copy then blocks on the target
// connection. The release ordering matters: the draining
// Read must observe the peer's FIN while the local
// direction is still open — if the local FIN landed first,
// that Read would be the terminal one and would retire the
// stream before its buffer was staged as drained. When the
// gated write completes, the first copy CloseWrites and
// then closes the destination, which ends the second copy;
// the relay then closes the stream, as the production relay
// does.
type rework5CleanRelayHandler struct {
	target string
	gate   *gatedConn
	finRel chan struct{}

	mu  sync.Mutex
	ctx context.Context
}

func (h *rework5CleanRelayHandler) handler() IncomingStreamHandler {
	return func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		h.mu.Lock()
		h.ctx = ctx
		h.mu.Unlock()
		relayCtx, cancel := context.WithCancel(ctx)
		upstream, err := (&net.Dialer{}).DialContext(relayCtx, "tcp", h.target)
		if err != nil {
			cancel()
			return err
		}
		h.gate.Conn = upstream
		go func() {
			defer cancel()
			stop := context.AfterFunc(relayCtx, func() {
				_ = stream.Close()
				_ = h.gate.Close()
			})
			defer stop()
			doneA := make(chan struct{})
			go func() { // stream -> target, parks inside the gated write
				defer close(doneA)
				buf := make([]byte, 256<<10)
				_, _ = io.CopyBuffer(mirrorWriterOnly{h.gate}, mirrorReaderOnly{stream}, buf)
				_ = h.gate.CloseWrite()
			}()
			// Local FIN on the test's schedule, then the
			// target->stream copy (the silent target keeps
			// it blocked until the destination closes).
			<-h.finRel
			_ = stream.CloseWrite()
			buf := make([]byte, 256<<10)
			_, _ = io.CopyBuffer(mirrorWriterOnly{stream}, mirrorReaderOnly{h.gate}, buf)
			<-doneA
			_ = h.gate.Close()
			_ = stream.Close()
		}()
		return nil
	}
}

func (h *rework5CleanRelayHandler) handlerCtx() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ctx
}

// TestCleanEOFTeardownPreservesDrainedStream pins the other
// half of NEW-P1-4: when the clean chain IS provable —
// established, never reset, BOTH directions FIN-closed
// (the peer's FIN received and the relay already closed the
// stream's write side), natural transport EOF — the
// teardown still preserves the forwarding, the target
// receives the upload byte for byte once its gate opens,
// and (NEW-P1-5's in-table shape) the handler context is
// then retired by the completion, not by the grace timer.
func TestCleanEOFTeardownPreservesDrainedStream(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-halfclose"), 4096) // 65536 bytes

	target := startRecordingTarget(t)
	gate := newGatedConn(nil)
	h := &rework5CleanRelayHandler{
		target: target.addr,
		gate:   gate,
		finRel: make(chan struct{}),
	}

	client, server := makeHalfClosePair(t, false, h.handler(), func(s *Session) {
		s.forwardGrace = 10 * time.Second
	})

	_, portStr, _ := net.SplitHostPort(target.addr)
	port, _ := strconv.Atoi(portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	// Stage the provably clean state in two steps. First
	// the relay drains the receive buffer into its parked
	// write: established, peer FIN received, buffer empty,
	// local direction still open.
	deadline := time.Now().Add(3 * time.Second)
	for {
		server.mu.Lock()
		srv := server.streams[1]
		server.mu.Unlock()
		if srv == nil {
			t.Fatal("server stream left the table before the chain completed; fixture staged the wrong shape")
		}
		srv.mu.Lock()
		buffered := srv.recv.Len()
		localClosed := srv.localClosed
		srv.mu.Unlock()
		if srv.established.Load() && srv.RemoteClosed() && buffered == 0 && !localClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drained state never staged: established=%v remoteClosed=%v buffered=%d localClosed=%v",
				srv.established.Load(), srv.RemoteClosed(), buffered, localClosed)
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Then the local FIN lands, completing the half-close
	// chain. Completion is itself the removal trigger
	// (CloseWrite retires a fully closed stream), so the
	// stream leaves the table here with the relay's write
	// still parked — the round 4 retirement shape, reached
	// under an EOF teardown instead of a local Close.
	close(h.finRel)
	waitStreamRemoved(t, server, 1)

	// Retire the session with a clean transport EOF while
	// the write is still parked.
	_ = client.Close()
	select {
	case <-server.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("server session did not retire")
	}
	target.mu.Lock()
	completed := len(target.received)
	target.mu.Unlock()
	if completed != 0 {
		t.Fatal("target completed a connection before the parked write was released")
	}

	// The preserved forwarding completes byte for byte.
	close(gate.release)
	got := target.waitReceived(t, 0)
	if !bytes.Equal(got, payload) {
		t.Fatalf("target received %d of %d bytes (clean-EOF preservation regressed)", len(got), len(payload))
	}

	// And the completion — not the 10s grace — retires the
	// handler context.
	hctx := h.handlerCtx()
	if hctx == nil {
		t.Fatal("handler context not recorded")
	}
	select {
	case <-hctx.Done():
	case <-time.After(1 * time.Second):
		t.Fatal("handler context not retired within 1s of forwarding completion (grace is 10s)")
	}
}

// --- NEW-P1-5: completion, not the grace timer, retires the context ---

// TestForwardingCompletionRetiresHandlerContextPromptly pins
// round 5 NEW-P1-5 in the round 4 shape: the stream drains,
// both FINs land, the stream leaves the session table, the
// session retires — and only then does the parked write
// complete. On the old code the bridge had already exited
// through its session-end branch with a bare grace AfterFunc
// armed, so the completion closed a stream nobody was
// listening to and the handler context waited out the whole
// grace. The completion must now retire the context at
// once; TestEstablishedRelayReapedAfterForwardGrace (round
// 4) continues to pin the other side — a relay that never
// completes is still reaped by the timer, so the timer is
// the backstop and only the backstop.
func TestForwardingCompletionRetiresHandlerContextPromptly(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-halfclose"), 4096) // 65536 bytes

	target := startHalfCloseTarget(t)
	gate := newGatedConn(nil)
	base := mirrorRelayHandler(target.addr, gate)
	var mu sync.Mutex
	var hctx context.Context
	handler := func(ctx context.Context, stream *Stream, addr protocol.Address) error {
		mu.Lock()
		hctx = ctx
		mu.Unlock()
		return base(ctx, stream, addr)
	}

	client, server := makeHalfClosePair(t, false, handler, func(s *Session) {
		s.forwardGrace = 10 * time.Second
	})

	_, portStr, _ := net.SplitHostPort(target.addr)
	port, _ := strconv.Atoi(portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	// Both FINs landed and the stream left the table; the
	// relay's write is still parked at the gate.
	waitStreamRemoved(t, server, 1)

	// Retire the session while the write is parked.
	go func() { _ = server.Close() }()
	select {
	case <-server.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("session did not retire while its relay was parked")
	}

	// Forwarding now completes, byte for byte.
	close(gate.release)
	got := target.waitReceived(t, 0)
	if !bytes.Equal(got, payload) {
		t.Fatalf("target received %d of %d bytes", len(got), len(payload))
	}
	select {
	case <-gate.closeCh:
	case <-time.After(3 * time.Second):
		t.Fatal("relay goroutine did not exit after completing")
	}

	// The completion retires the handler context promptly —
	// nowhere near the 10s grace the old AfterFunc imposed.
	mu.Lock()
	recorded := hctx
	mu.Unlock()
	if recorded == nil {
		t.Fatal("handler context not recorded")
	}
	select {
	case <-recorded.Done():
	case <-time.After(1 * time.Second):
		t.Fatal("handler context still live 1s after forwarding completed (grace is 10s): completion-driven retirement lost past session end")
	}
}
