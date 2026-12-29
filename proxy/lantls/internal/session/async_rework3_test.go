package session

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 3 regression tests: one orchestrated test per
// counterexample from the third gate review of the async-open
// rework (7af504d). NEW-P0-1 (half-close truncation) is pinned
// here at the mechanism level for all three admission paths,
// and end-to-end with the production TCPServerProxy in the
// root test package (TestAsyncHalfCloseIntegrity).

// TestEarlyOKRequiresAuthoritativeConfirmation pins round 3
// NEW-P0-2: the round 2 P0-4 gate covered only SYNACK
// Accepted, but SYNACK OK is a business-write release too
// (handleSYNACK markReadies the stream), so an OK that
// arrives on an optimistic session before THIS session's
// authoritative settings are confirmed must be rejected the
// same way — from both the synchronous wait and the local
// optimistic (LocalPending) phase. Sessions without a
// correction in flight are unaffected (settingsConfirm nil).
func TestEarlyOKRequiresAuthoritativeConfirmation(t *testing.T) {
	mkStream := func(t *testing.T, phase uint32) (*Session, *Stream) {
		clientEnd, peerEnd := net.Pipe()
		t.Cleanup(func() { peerEnd.Close() })
		sess := rework2Session(t, clientEnd)
		t.Cleanup(func() { _ = sess.Close() })
		sess.settingsConfirm = make(chan struct{})
		sess.asyncOpen.Store(true) // inherited from cache, unconfirmed
		stream := newStream(sess, 1)
		stream.openPhase.Store(phase)
		sess.mu.Lock()
		sess.streams[1] = stream
		sess.pending[1] = make(chan synResult, 1)
		sess.mu.Unlock()
		return sess, stream
	}

	for _, phase := range []uint32{openPhaseAwaitingSYNACK, openPhaseLocalPending} {
		sess, stream := mkStream(t, phase)
		frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusOK)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.handleSYNACK(frame); err == nil {
			t.Fatalf("phase %d: OK was honored before this session's authoritative confirmation", phase)
		}
		if stream.Connected() {
			t.Fatalf("phase %d: stream marked connected by an unconfirmed OK", phase)
		}

		// Once the correction lands and confirms the
		// negotiation, the same frame is legal and completes
		// the open.
		sess.confirmSettings()
		sess.mu.Lock()
		sess.pending[1] = make(chan synResult, 1)
		sess.mu.Unlock()
		if err := sess.handleSYNACK(frame); err != nil {
			t.Fatalf("phase %d: OK after confirmation: %v", phase, err)
		}
		if got := stream.openPhase.Load(); got != openPhaseConnected {
			t.Fatalf("phase after confirmed OK = %d, want Connected", got)
		}
	}
}

// TestPendingCloseRSTEnqueueFailureTerminatesSession pins
// round 3 NEW-P1-1: Stream.Close on a still-pending Accepted
// stream wins the establishment claim and the terminal-RST
// claim (rstClaimed), so its RST is the stream's only
// terminal signal. If that RST cannot even be queued, the
// close must converge deterministically — terminate the
// session, as the dial-failure and pending-timeout paths
// already do — instead of returning an error, dropping the
// stream locally and leaving the opener to wait out its full
// second-phase deadline against a live session.
func TestPendingCloseRSTEnqueueFailureTerminatesSession(t *testing.T) {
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
	var srvStream *Stream
	select {
	case srvStream = <-captured:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not capture the stream")
	}

	// From here every control-frame enqueue fails, so the
	// close's terminal RST cannot be queued.
	sess.queue.controlLimit = 0

	if err := srvStream.Close(); err == nil {
		t.Fatal("pending close reported success although its only RST could not be queued")
	}
	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("session did not terminate after the pending close's RST could not be queued")
	}
	if got := serverPending(t, sess); got != 0 {
		t.Fatalf("pending slots = %d after failed close, want 0", got)
	}
}

// TestRejectedQueueRefreshSurvivesEviction pins the refresh
// guard of the ordered eviction: a stream refused twice
// keeps its record fresh. Since rework round 4 the refresh
// updates the ID's single queue record in place (P1-2: the
// round 3 design appended a record per refusal, so a stale
// record existed and needed an exact-time guard; now there
// is nothing stale to survive — the record IS the fresh
// one). The eviction must still drop the expired prefix
// around it and keep the refreshed entry.
func TestRejectedQueueRefreshSurvivesEviction(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, clientEnd)
	defer sess.Close()

	sess.mu.Lock()
	defer sess.mu.Unlock()

	// First refusal of 777, then a set filled to the bound
	// with other fresh rejections, then a second refusal of
	// 777 (refreshing its record).
	sess.noteRejectedLocked(777)
	for id := uint32(300000); len(sess.rejected) <= maxRejectedStreamIDs; id++ {
		sess.noteRejectedLocked(id)
	}
	sess.noteRejectedLocked(777)

	// The refresh must not have created a second record:
	// queue length equals the number of distinct live IDs.
	if got := sess.rejectedQueue.Len(); got != len(sess.rejected) {
		t.Fatalf("queue length = %d, want one record per live ID (%d)", got, len(sess.rejected))
	}

	// Age everything except the refreshed 777 record: its
	// map entry and its single queue record keep the current
	// time; everything else ages past the TTL.
	aged := time.Now().Add(-2 * rejectedStreamTTL)
	for id := range sess.rejected {
		if id != 777 {
			sess.rejected[id] = aged
		}
	}
	for e := sess.rejectedQueue.Front(); e != nil; e = e.Next() {
		record := e.Value.(rejectedRecord)
		if record.id != 777 {
			record.at = aged
			e.Value = record
		}
	}

	// One more insertion at the bound runs eviction: the
	// refreshed entry must survive it, and the expired
	// entries ahead of it must be evicted.
	before := len(sess.rejected)
	sess.noteRejectedLocked(400001)
	if !sess.isRejectedLocked(777) {
		t.Fatal("refreshed rejection was dropped by eviction")
	}
	if len(sess.rejected) >= before {
		t.Fatal("expired entries were not evicted by the ordered walk")
	}
	if got := sess.rejectedQueue.Len(); got != len(sess.rejected) {
		t.Fatalf("queue length = %d after eviction, want %d (one record per live ID)", got, len(sess.rejected))
	}
}

// --- NEW-P0-1: half-close integrity across admission paths ---

// halfCloseTarget is a real TCP destination that closes its
// own write direction first, before any data arrives, then
// reads to EOF and records exactly what arrived.
type halfCloseTarget struct {
	addr string

	mu       sync.Mutex
	received [][]byte
}

func startHalfCloseTarget(t *testing.T) *halfCloseTarget {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tgt := &halfCloseTarget{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*net.TCPConn); ok {
					// The target closes its write direction
					// first, before any data arrives.
					_ = tc.CloseWrite()
				}
				data, _ := io.ReadAll(conn)
				tgt.mu.Lock()
				tgt.received = append(tgt.received, data)
				tgt.mu.Unlock()
			}(conn)
		}
	}()
	return tgt
}

// waitReceived returns the bytes of the idx-th accepted
// connection once its read completes.
func (tgt *halfCloseTarget) waitReceived(t *testing.T, idx int) []byte {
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

// gatedConn wraps the relay's destination connection with a
// write gate: every Write parks until the test releases the
// gate, and a Close while a write is parked fails that write,
// exactly as closing a real connection interrupts a blocked
// writer. The gate models the production precondition of
// NEW-P0-1 — the relay's write toward the destination still
// pending in user space at the moment the stream is removed
// from the session table. On a fast loopback the kernel
// queues absorb the gate review's 65536-byte fixture whole
// (measured: the write completes into kernel buffers in
// ~1ms regardless of clamped socket buffers), so the pending
// write cannot be staged with socket buffer sizes alone;
// the gate stages it deterministically instead. Everything
// else in the fixture is real: a real TCP target, a real
// session pair over loopback TCP, the production relay
// structure.
type gatedConn struct {
	net.Conn

	release chan struct{}
	closeCh chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
}

func newGatedConn(conn net.Conn) *gatedConn {
	return &gatedConn{
		Conn:    conn,
		release: make(chan struct{}),
		closeCh: make(chan struct{}),
	}
}

func (c *gatedConn) Write(p []byte) (int, error) {
	select {
	case <-c.release:
	case <-c.closeCh:
		return 0, net.ErrClosed
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *gatedConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return c.Conn.Close()
}

// CloseWrite forwards the half-close the relay performs on
// its destination at EOF, so the target observes the same
// end-of-data as with the production proxy's raw connection.
func (c *gatedConn) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

type mirrorWriterOnly struct{ io.Writer }
type mirrorReaderOnly struct{ io.Reader }

// mirrorRelay is relayTCP's structure reduced to what the
// NEW-P0-1 mechanism touches: the relay context derives from
// the handler context, its end closes both endpoints, EOF
// half-closes the destination, and an error closes both. The
// copies hide the TCP fast paths behind writerOnly /
// readerOnly wrappers and use the production relay's 256KiB
// buffer — exactly like relay.Copy — so one Read can drain
// the stream's whole receive buffer while the write toward
// the destination is still pending: the interleaving that
// truncated the tail.
func mirrorRelay(ctx context.Context, stream *Stream, upstream net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		_ = stream.Close()
		_ = upstream.Close()
	})
	defer stop()

	results := make(chan error, 2)
	go func() { // stream -> upstream
		buf := make([]byte, 256<<10)
		_, err := io.CopyBuffer(mirrorWriterOnly{upstream}, mirrorReaderOnly{stream}, buf)
		if err == nil {
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			}
		}
		results <- err
	}()
	go func() { // upstream -> stream
		buf := make([]byte, 256<<10)
		_, err := io.CopyBuffer(mirrorWriterOnly{stream}, mirrorReaderOnly{upstream}, buf)
		if err == nil {
			err = stream.CloseWrite()
		}
		results <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			_ = stream.Close()
			_ = upstream.Close()
		}
	}
}

// mirrorRelayHandler mirrors TCPServerProxy.HandleIncoming's
// shape (dial in the handler, relay in a goroutine, stream
// closed when the relay returns) against a real TCP target,
// with the destination wrapped in the write gate. The
// production proxy itself is exercised end-to-end by the
// root test package; this mirror exists because the session
// package cannot import the proxy package, and the fallback
// admission path needs its pending budget forced from inside
// the session.
func mirrorRelayHandler(target string, gate *gatedConn) IncomingStreamHandler {
	return func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		relayCtx, cancel := context.WithCancel(ctx)
		upstream, err := (&net.Dialer{}).DialContext(relayCtx, "tcp", target)
		if err != nil {
			cancel()
			return err
		}
		gate.Conn = upstream
		go func() {
			defer cancel()
			defer gate.Close()
			mirrorRelay(relayCtx, stream, gate)
			_ = stream.Close()
		}()
		return nil
	}
}

// makeHalfClosePair builds a client/server session pair over
// a real loopback TCP connection — not net.Pipe. The frame
// sizes are forced so the 65536-byte payload is exactly one
// frame: its delivery into the server-side receive buffer is
// atomic, so the relay's first Read drains it whole while
// its gated write is still pending.
func makeHalfClosePair(t *testing.T, serverAsync bool, handler IncomingStreamHandler, configureServer func(*Session)) (client, server *Session) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan accepted, 1)
	go func() {
		conn, err := ln.Accept()
		acceptCh <- accepted{conn, err}
	}()
	left, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	right := (<-acceptCh).conn

	v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = 64<<10, 256<<10
	opts.dataFrame, opts.multiFrame, opts.singleFrame = 65536, 65536, 65536
	a, err := newConfiguredSession(left, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newConfiguredSession(right, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	b.asyncOpen.Store(serverAsync)
	a.asyncOpen.Store(serverAsync)
	if configureServer != nil {
		configureServer(b)
	}
	if handler != nil {
		if err := b.SetIncomingStreamHandler(handler); err != nil {
			t.Fatal(err)
		}
	}
	a.launch()
	b.launch()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

// waitStreamRemoved polls until the stream has left the
// server session's table — the bookkeeping removal at the
// heart of NEW-P0-1.
func waitStreamRemoved(t *testing.T, sess *Session, id uint32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sess.mu.Lock()
		_, present := sess.streams[id]
		sess.mu.Unlock()
		if !present {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("stream %d was not removed from the server session", id)
}

// TestHalfCloseIntegrityAcrossAdmissionPaths pins round 3
// NEW-P0-1: a target that closes its write direction first
// must still receive the client's full upload after the
// client half-closes — on the synchronous path, on the
// synchronous fallback (async negotiated, pending budget
// exhausted) and on the Accepted path. Before the fix,
// removing the both-FIN-drained stream cancelled the handler
// context; the relay's context hook closed the destination
// connection, its parked write failed, and the upload's tail
// — already read out of the stream, never written — was
// silently truncated. The test holds the relay's write
// parked (gatedConn) until the stream has been observed
// leaving the server session's table, then releases it.
func TestHalfCloseIntegrityAcrossAdmissionPaths(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-halfclose"), 4096) // 65536 bytes
	if len(payload) != 65536 {
		t.Fatalf("payload = %d bytes, want 65536", len(payload))
	}

	paths := []struct {
		name      string
		async     bool
		configure func(*Session)
	}{
		{"synchronous", false, nil},
		{"sync fallback (budget exhausted)", true, func(s *Session) {
			s.asyncPendingLimit = 0
		}},
		{"accepted", true, nil},
	}

	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for i := 0; i < 10; i++ {
				target := startHalfCloseTarget(t)
				gate := newGatedConn(nil)
				client, server := makeHalfClosePair(t, path.async,
					mirrorRelayHandler(target.addr, gate), path.configure)

				_, portStr, _ := net.SplitHostPort(target.addr)
				port, _ := strconv.Atoi(portStr)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
				if err != nil {
					cancel()
					t.Fatalf("iteration %d: open stream: %v", i, err)
				}
				if _, err := st.Write(payload); err != nil {
					cancel()
					t.Fatalf("iteration %d: write payload: %v", i, err)
				}
				if err := st.CloseWrite(); err != nil {
					cancel()
					t.Fatalf("iteration %d: close write: %v", i, err)
				}

				// The relay has drained the stream and its
				// write is parked at the gate; the both-FIN
				// stream now leaves the server's table. On
				// the broken code that removal cancels the
				// handler context and the parked write dies
				// with the destination connection.
				waitStreamRemoved(t, server, 1)
				close(gate.release)

				got := target.waitReceived(t, 0)
				cancel()
				_ = st.Close()
				if !bytes.Equal(got, payload) {
					t.Fatalf("iteration %d: target received %d of %d bytes (silent truncation)", i, len(got), len(payload))
				}
			}
		})
	}
}
