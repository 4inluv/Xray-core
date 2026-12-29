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

// Rework round 8: the strengthened bidirectional rotation
// fixture — the closure of NEW-P1-7, the one item the
// eighth gate review left open after production code passed.
//
// The gap, as the gate's instrumented reruns measured it:
// the round 7 fixture's upload leg never actually crossed
// the retirement. Its target held a read barrier behind a
// 4096-byte receive buffer, but that could not keep the
// relay's write in flight: in 12 of 12 runs the target had
// already received the whole upload more than 2.1s before
// the session ended, and in 9 of 12 the relay's write had
// completed before the barrier was even released (the
// kernel queues absorb the 65536-byte payload whole, in
// ~1ms, whatever the socket buffers say — the same finding
// the round 3 gate recorded for gatedConn). Worse, the
// fixture released the barrier BEFORE the retirement, so
// even the bytes' timing proved nothing: a simulated fault
// that drops the relay's in-flight tail write at retirement
// passed the old fixture green, every time.
//
// This fixture stages the upload the way the gate's own
// strengthened harness does:
//
//   - the relay's destination connection is wrapped in a
//     lastWriteGate: every write passes through except the
//     one that would complete the expected upload total.
//     That final write parks INSIDE the gate — observable
//     as entered (the gate's entered channel closed, its
//     written counter short of the total) and not completed
//     — until the test releases it. No socket-buffer
//     shrinkage stands in for an in-flight write.
//   - the barrier is held across the WHOLE retirement: the
//     server session reaches its natural lifetime expiry
//     and ends (termination reason verified: expired), the
//     client session ends on the resulting transport EOF
//     (reason verified: eof), and only then is the gate
//     released. While the barrier holds, the target must
//     still have received zero upload bytes and the gate's
//     final write must still be incomplete — the tail is
//     provably inside the relay, in user space, at the
//     mercy of the preservation machinery, for the entire
//     teardown.
//   - after release, both directions are verified byte for
//     byte (65536 up, 65536 down), the download via the
//     delayed post-retirement read, and the relay must
//     finish cleanly (its completion is the no-abnormal-
//     reset evidence for the server stream: a reset would
//     have failed the parked write instead).
//
// The staging preconditions keep the round 7 discipline:
// establishment confirmed, all four FIN signals observed
// as polled state predicates — no fixed sleep stands in
// for any of them.
//
// The relay is the mirror relay (see async_rework3_test.go)
// because the session package cannot import the proxy
// package; the production proxy stack is exercised by the
// root package's TestAsyncBidirectionalRotationIntegrity,
// which as of this round likewise holds its target barrier
// until after the server's natural expiry and the client
// session's end, and records the production handler's
// return as its server-side termination evidence. The
// deterministic write-level pin lives here, as it did for
// NEW-P0-1 in round 3.
//
// Negative controls (procedures, recorded in the design
// document §11.10): this fixture run against the pre-round-6
// code (5695bf8) fails on the download leg, as the round 7
// fixture did; and against a scratch copy whose handler-
// context bridge is mutated to cancel preserved relays at
// session end — the simulated "retirement drops the
// in-flight upload tail write" fault — it fails on the
// upload leg on the first iteration, while the round 7
// fixture passes that same mutation green.

// lastWriteGate wraps the relay's destination connection
// with a deterministic barrier on the final write: writes
// pass through until one would complete the expected total;
// that write signals entered and parks until Release or
// Close. A Close while parked fails the write, exactly as
// closing a real connection interrupts a blocked writer —
// the property the fault-injection negative control relies
// on. All other operations forward to the wrapped
// connection.
type lastWriteGate struct {
	net.Conn

	total   int64
	written atomic.Int64

	entered chan struct{}
	release chan struct{}
	closeCh chan struct{}

	parked    atomic.Bool
	completed atomic.Bool
	closed    atomic.Bool

	parkOnce    sync.Once
	releaseOnce sync.Once
	closeOnce   sync.Once
}

func newLastWriteGate(conn net.Conn, total int64) *lastWriteGate {
	return &lastWriteGate{
		Conn:    conn,
		total:   total,
		entered: make(chan struct{}),
		release: make(chan struct{}),
		closeCh: make(chan struct{}),
	}
}

func (g *lastWriteGate) Write(p []byte) (int, error) {
	if g.closed.Load() {
		return 0, net.ErrClosed
	}
	if w := g.written.Load(); w < g.total && w+int64(len(p)) >= g.total {
		var parkErr error
		g.parkOnce.Do(func() {
			g.parked.Store(true)
			close(g.entered)
			select {
			case <-g.release:
			case <-g.closeCh:
				parkErr = net.ErrClosed
			}
			g.parked.Store(false)
		})
		if parkErr != nil {
			return 0, parkErr
		}
		if g.closed.Load() {
			return 0, net.ErrClosed
		}
	}
	n, err := g.Conn.Write(p)
	if n > 0 && g.written.Add(int64(n)) >= g.total && err == nil {
		g.completed.Store(true)
	}
	return n, err
}

// Release opens the barrier: the parked final write
// proceeds. Idempotent — the failure-path cleanup releases
// it too, so a failed staging never leaves the relay parked
// past the test.
func (g *lastWriteGate) Release() {
	g.releaseOnce.Do(func() { close(g.release) })
}

func (g *lastWriteGate) Close() error {
	g.closeOnce.Do(func() {
		g.closed.Store(true)
		close(g.closeCh)
	})
	return g.Conn.Close()
}

// CloseWrite forwards the half-close the relay performs on
// its destination at EOF, so the target observes the same
// end-of-data as with the production proxy's raw connection.
func (g *lastWriteGate) CloseWrite() error {
	if tc, ok := g.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

// lastWriteRelayHandler mirrors mirrorRelayHandler's shape
// (dial in the handler, relay in a goroutine, stream closed
// when the relay returns) with the destination wrapped in
// the last-write gate, and reports the relay goroutine's
// return on relayDone.
func lastWriteRelayHandler(target string, gate *lastWriteGate, relayDone chan<- struct{}) IncomingStreamHandler {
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
			defer close(relayDone)
			mirrorRelay(relayCtx, stream, gate)
			_ = stream.Close()
		}()
		return nil
	}
}

// rotationStreamCapture records the server-side streams of
// the rotation fixture as the handler admits them, so the
// test can prove the server stream's FIN chain directly.
type rotationStreamCapture struct {
	mu      sync.Mutex
	streams []*Stream
}

func (c *rotationStreamCapture) add(stream *Stream) {
	c.mu.Lock()
	c.streams = append(c.streams, stream)
	c.mu.Unlock()
}

func (c *rotationStreamCapture) waitStream(t *testing.T, idx int) *Stream {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		if len(c.streams) > idx {
			stream := c.streams[idx]
			c.mu.Unlock()
			return stream
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("server stream %d never reached the handler", idx)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// receivedLen reports how many upload bytes the idx-th
// target connection has recorded so far.
func (tgt *duplexTarget) receivedLen(idx int) int {
	tgt.mu.Lock()
	defer tgt.mu.Unlock()
	if len(tgt.received) > idx {
		return len(tgt.received[idx])
	}
	return 0
}

// makeRotationPair builds a client/server session pair over
// a real loopback TCP connection with the round 3 half-close
// fixture's frame forcing (the 65536-byte payload is exactly
// one frame, so the relay's first Read drains it whole and
// its single Write toward the destination is the final
// write the gate parks), but with split lifetimes: the
// SERVER session's maxLifetime is the fixture's retirement
// trigger — its natural expiry — while the client session
// lives long enough that its end can only be caused by the
// server's transport closing, which keeps the client-side
// termination reason a deterministic clean EOF.
func makeRotationPair(t *testing.T, serverAsync bool, handler IncomingStreamHandler, serverLifetime time.Duration) (client, server *Session) {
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
	mk := func(conn net.Conn, lifetime time.Duration) *Session {
		opts := defaultSessionOptions(1 << 20)
		opts.local, opts.peer = v, v
		opts.streamBuffer, opts.sessionBuffer = 64<<10, 256<<10
		opts.dataFrame, opts.multiFrame, opts.singleFrame = 65536, 65536, 65536
		s, err := newConfiguredSession(conn, nil, 1<<20, 64, lifetime, 4096, opts)
		if err != nil {
			t.Fatal(err)
		}
		s.asyncOpen.Store(serverAsync)
		return s
	}
	a := mk(left, time.Minute)
	b := mk(right, serverLifetime)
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

// waitRotationSignal waits for a channel to close, with a
// deadline — the fixture's only synchronization shape.
func waitRotationSignal(t *testing.T, iteration int, what string, ch <-chan struct{}, timeout time.Duration) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(timeout):
		t.Fatalf("iteration %d: %s (deadline %s)", iteration, what, timeout)
	}
}

// waitRotationPred polls a state predicate until it holds
// or the deadline passes.
func waitRotationPred(t *testing.T, iteration int, what string, cond func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("iteration %d: %s (deadline %s)", iteration, what, timeout)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// sessionTerminalReason returns the session's recorded
// termination classification once the session has ended.
func sessionTerminalReason(s *Session) string {
	s.mu.Lock()
	err := s.terminalErr
	s.mu.Unlock()
	return LogReason(err)
}

// TestBidirectionalRotationLastWriteBarrier is the round 8
// strengthened bidirectional rotation fixture described at
// the top of this file: both directions in flight, the
// upload's final write parked inside the gate, the barrier
// held across the server session's natural expiry and the
// client session's end, both payloads verified byte for
// byte after release. Twenty consecutive iterations per
// path.
func TestBidirectionalRotationLastWriteBarrier(t *testing.T) {
	upload := bytes.Repeat([]byte("lantls-halfclose"), 4096)   // 65536 bytes
	download := bytes.Repeat([]byte("lantls-download!"), 4096) // 65536 bytes
	if len(upload) != 65536 || len(download) != 65536 {
		t.Fatalf("payload sizes = %d/%d, want 65536/65536", len(upload), len(download))
	}

	paths := []struct {
		name  string
		async bool
	}{
		{"synchronous", false},
		{"accepted", true},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for i := 0; i < 20; i++ {
				runRotationIteration(t, path.async, upload, download, i)
			}
		})
	}
}

func runRotationIteration(t *testing.T, asyncOpen bool, upload, download []byte, iteration int) {
	t.Helper()
	target := startDuplexTarget(t, download)
	gate := newLastWriteGate(nil, int64(len(upload)))
	defer gate.Release() // failure-path safety net; the flow releases it explicitly below
	relayDone := make(chan struct{})
	capture := &rotationStreamCapture{}
	relayHandler := lastWriteRelayHandler(target.addr, gate, relayDone)
	handler := func(ctx context.Context, stream *Stream, dst protocol.Address) error {
		capture.add(stream)
		return relayHandler(ctx, stream, dst)
	}
	client, server := makeRotationPair(t, asyncOpen, handler, 1500*time.Millisecond)

	_, portStr, _ := net.SplitHostPort(target.addr)
	port, _ := strconv.Atoi(portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
	if err != nil {
		t.Fatalf("iteration %d: open stream: %v", iteration, err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Write(upload); err != nil {
		t.Fatalf("iteration %d: write upload: %v", iteration, err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("iteration %d: close write: %v", iteration, err)
	}

	// Staging, part 1: the relay has read the whole upload
	// from the server stream and is parked INSIDE its final
	// write toward the target. The gate is the only path to
	// the target, so its written counter and the target's
	// record are exact: with the pair's single-frame pin
	// the relay issues exactly one write, hence zero bytes
	// have been issued and zero have arrived.
	waitRotationSignal(t, iteration, "relay final write never entered the gate", gate.entered, 5*time.Second)
	if !gate.parked.Load() {
		t.Fatalf("iteration %d: gate reports the final write entered but not parked", iteration)
	}
	if got := gate.written.Load(); got != 0 {
		t.Fatalf("iteration %d: gate issued %d upload bytes before the barrier (want 0: the single final write is the parked one)", iteration, got)
	}
	if n := target.receivedLen(0); n != 0 {
		t.Fatalf("iteration %d: target received %d upload bytes while the final write was parked", iteration, n)
	}

	// Staging, part 2: the bidirectional FIN chain and the
	// establishment, proven as state predicates. Client
	// side: upload FIN sent (LocalClosed), download FIN
	// received with the whole download buffered unread
	// (waitClientDownloadStaged: Connected, RemoteClosed,
	// buffer exactly the payload). Server side: upload FIN
	// received (RemoteClosed), download FIN sent
	// (LocalClosed).
	waitClientDownloadStaged(t, st, len(download))
	if !st.LocalClosed() {
		t.Fatalf("iteration %d: client stream upload FIN not sent", iteration)
	}
	srvStream := capture.waitStream(t, 0)
	waitRotationPred(t, iteration, "server stream FIN chain incomplete", func() bool {
		return srvStream.LocalClosed() && srvStream.RemoteClosed()
	}, 5*time.Second)

	// The retirement, with the barrier still held: the
	// server session reaches its natural lifetime expiry
	// and ends; the client session ends on the resulting
	// transport EOF. Both termination reasons are verified
	// — expired on the server, a clean eof on the client —
	// and the parked write must STILL be incomplete, with
	// the target still at zero upload bytes: the tail
	// crossed the entire teardown inside the relay.
	waitRotationSignal(t, iteration, "server session did not end after natural expiry", server.Done(), 15*time.Second)
	waitRotationSignal(t, iteration, "client session did not end after server retirement", client.Done(), 15*time.Second)
	if reason := sessionTerminalReason(server); reason != "expired" {
		t.Fatalf("iteration %d: server termination reason = %q, want %q (natural lifetime expiry)", iteration, reason, "expired")
	}
	if reason := sessionTerminalReason(client); reason != "eof" {
		t.Fatalf("iteration %d: client termination reason = %q, want %q (clean transport EOF)", iteration, reason, "eof")
	}
	if gate.completed.Load() {
		t.Fatalf("iteration %d: final write completed while the barrier was held across the retirement", iteration)
	}
	if n := target.receivedLen(0); n != 0 {
		t.Fatalf("iteration %d: target received %d upload bytes across the retirement while the barrier was held", iteration, n)
	}

	// Release: the preserved relay finishes the parked
	// write, and both directions verify byte for byte —
	// the upload at the target, the download through the
	// delayed post-retirement read (a nil error there is
	// the client side's no-abnormal-reset evidence; the
	// relay's clean completion below is the server side's).
	gate.Release()
	if up := target.waitReceivedBytes(t, 0, len(upload)); !bytes.Equal(up, upload) {
		t.Fatalf("iteration %d: target received %d of %d upload bytes after release (silent truncation)", iteration, len(up), len(upload))
	}
	waitRotationSignal(t, iteration, "relay did not finish after gate release", relayDone, 5*time.Second)
	if !gate.completed.Load() {
		t.Fatalf("iteration %d: gate final write not marked completed after release", iteration)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("iteration %d: read download after retirement: %v", iteration, err)
	}
	if !bytes.Equal(got, download) {
		t.Fatalf("iteration %d: read %d of %d download bytes after retirement (silent truncation)", iteration, len(got), len(download))
	}
}
