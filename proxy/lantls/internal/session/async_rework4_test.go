package session

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 4 regression tests: one orchestrated test per
// counterexample from the fourth gate review of the async-open
// rework (6939359). P0-1 (session-level retirement truncating
// in-flight forwarding tails) is pinned here at the mechanism
// level for all three admission paths and both retirement
// shapes; the production-stack rotation form lives in the
// root test package (TestAsyncRotationIntegrity). P1-1
// (terminal-claim / delivery-duty separation) and P1-2
// (rejected-queue duplicate accumulation) are pinned at
// their claim and queue sites.

// --- P1-2: rejected queue stays bounded under refresh ---

// TestRejectedQueueRefreshStaysBounded pins round 4 P1-2:
// the round 3 queue appended one record per refusal call
// while the map deduplicated by ID, so refusing the same ID
// 10000 times left 10001 queue records behind a one-entry
// map, and the eviction walk — gated on the map reaching its
// bound — never ran to reclaim even the expired history.
// The queue must hold exactly one record per live ID, so
// after any number of refreshes its length equals the map
// length (here: 1), expired history must be reclaimable at
// the bound, and fresh records must survive.
func TestRejectedQueueRefreshStaysBounded(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()
	sess := rework2Session(t, clientEnd)
	defer sess.Close()

	sess.mu.Lock()

	// The gate review's reproducer: one ID refused over and
	// over (a peer retransmitting a refused SYN).
	for i := 0; i < 10000; i++ {
		sess.noteRejectedLocked(777)
	}
	if got := len(sess.rejected); got != 1 {
		t.Fatalf("live rejected IDs = %d after 10000 refreshes of one ID, want 1", got)
	}
	if got := sess.rejectedQueue.Len(); got != 1 {
		t.Fatalf("queue records = %d after 10000 refreshes of one ID, want 1 (one record per live ID)", got)
	}

	// Expired history is reclaimable: age the entry past the
	// TTL, then fill past the bound with fresh IDs — the
	// expired record must be evicted by the ordered walk.
	aged := time.Now().Add(-2 * rejectedStreamTTL)
	sess.rejected[777] = aged
	for e := sess.rejectedQueue.Front(); e != nil; e = e.Next() {
		record := e.Value.(rejectedRecord)
		record.at = aged
		e.Value = record
	}
	for id := uint32(300000); len(sess.rejected) <= maxRejectedStreamIDs; id++ {
		sess.noteRejectedLocked(id)
	}
	if sess.isRejectedLocked(777) {
		t.Fatal("expired rejection was not reclaimed at the bound")
	}
	if got := sess.rejectedQueue.Len(); got != len(sess.rejected) {
		t.Fatalf("queue records = %d, want one per live ID (%d)", got, len(sess.rejected))
	}

	// Fresh records are never evicted by the walk, and a
	// truly unknown ID is still a protocol error.
	sess.noteRejectedLocked(4242)
	sess.mu.Unlock()
	psh, err := protocol.NewPSH(4242, []byte("trailing"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh); err != nil {
		t.Fatalf("late PSH for a remembered rejection escalated: %v", err)
	}
	psh2, err := protocol.NewPSH(999999, []byte("bogus"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.handlePSH(psh2); err == nil {
		t.Fatal("PSH for a truly unknown stream was silently accepted")
	}
}

// --- P1-1: terminal claim and delivery duty stay unified ---

// TestTerminalRSTDeliveryDutyAcrossInterleavings pins round
// 4 P1-1: winning a stream's terminal-RST claim owns the
// delivery duty. Round 3 attached session termination on
// delivery failure only to the Stream.Close path that had
// also won the establishment claim; under other terminal
// interleavings the claim and the duty came apart — the
// unique RST failed to queue, the session stayed alive, and
// the peer got no terminal signal at all (gate review:
// 20/20). Every cell below forces control-frame enqueue
// failure (controlLimit = 0) and asserts the deterministic
// convergence: session termination, exactly zero RSTs on the
// wire (none could be queued), no pending residue.
func TestTerminalRSTDeliveryDutyAcrossInterleavings(t *testing.T) {
	assertConverged := func(t *testing.T, sess *Session, collector *frameCollector) {
		t.Helper()
		select {
		case <-sess.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session did not terminate after the unique RST could not be queued")
		}
		if got := serverPending(t, sess); got != 0 {
			t.Fatalf("pending slots = %d after failed terminal delivery, want 0", got)
		}
		if collector != nil {
			if n := collector.countRST(1); n != 0 {
				t.Fatalf("RST frames on wire = %d, want 0 (enqueue was forced to fail)", n)
			}
		}
	}

	// Cell 1: an ESTABLISHED stream's Close wins the RST
	// claim after the establishment claim was already
	// resolved by the handler's success — the interleaving
	// round 3 left uncovered.
	t.Run("established close", func(t *testing.T) {
		captured := make(chan *Stream, 1)
		sess, collector := rework2Server(t, func(ctx context.Context, st *Stream, dst protocol.Address) error {
			select {
			case captured <- st:
			default:
			}
			return nil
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
		// Establishment completes (Connected queued while
		// the queue still works), then every control
		// enqueue starts failing.
		collector.waitFor(t, "CmdStreamConnected", func() bool {
			collector.mu.Lock()
			defer collector.mu.Unlock()
			for _, f := range collector.frames {
				if f.Command == protocol.CmdStreamConnected {
					return true
				}
			}
			return false
		})
		sess.queue.controlLimit = 0
		_ = srvStream.Close()
		assertConverged(t, sess, collector)
	})

	// Cell 2: the opener-side second-phase deadline
	// (expireUnconfirmedOpen) wins the claim; its RST used
	// to be best-effort, so a queue failure left the session
	// alive and the peer uninformed.
	t.Run("opener deadline", func(t *testing.T) {
		clientEnd, peerEnd := net.Pipe()
		defer peerEnd.Close()
		sess := rework2Session(t, clientEnd)
		defer sess.Close()
		stream := newStream(sess, 1)
		stream.openPhase.Store(openPhaseAccepted)
		sess.mu.Lock()
		sess.streams[1] = stream
		sess.mu.Unlock()
		sess.queue.controlLimit = 0
		sess.expireUnconfirmedOpen(1)
		assertConverged(t, sess, nil)
	})

	// Cell 3: dial failure on the two-phase path — the
	// handler-failure RST. Already converged before round 4;
	// kept as a guard so the unified helper cannot regress
	// it.
	t.Run("dial failure", func(t *testing.T) {
		h := newGatedHandler()
		h.err = errors.New("dial refused")
		sess, collector := rework2Server(t, h.handle)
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
		sess.queue.controlLimit = 0
		close(h.gate)
		assertConverged(t, sess, collector)
	})

	// Cell 4: Close racing the pending deadline, 20 rounds,
	// enqueue forced to fail: exactly one of them owns the
	// claim, its delivery fails, and the session terminates
	// deterministically every round — no duplicate RST, no
	// pending residue, no live session.
	t.Run("close races deadline, delivery failing", func(t *testing.T) {
		for i := 0; i < 20; i++ {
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
			var srvStream *Stream
			select {
			case srvStream = <-captured:
			case <-time.After(2 * time.Second):
				t.Fatalf("round %d: handler did not capture the stream", i)
			}
			sess.queue.controlLimit = 0
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = srvStream.Close()
			}()
			go func() {
				defer wg.Done()
				sess.expireAsyncPending(1)
			}()
			wg.Wait()
			assertConverged(t, sess, collector)
			close(h.gate)
		}
	})

	// Cell 5: the same race with a working queue: exactly
	// one RST reaches the wire, the session stays alive, and
	// the pending slot is released — the arbitration itself
	// is unchanged by the delivery duty.
	t.Run("close races deadline, delivery working", func(t *testing.T) {
		for i := 0; i < 20; i++ {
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
			var srvStream *Stream
			select {
			case srvStream = <-captured:
			case <-time.After(2 * time.Second):
				t.Fatalf("round %d: handler did not capture the stream", i)
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = srvStream.Close()
			}()
			go func() {
				defer wg.Done()
				sess.expireAsyncPending(1)
			}()
			wg.Wait()
			collector.waitFor(t, "exactly one RST", func() bool {
				return collector.countRST(1) == 1
			})
			// Give a hypothetical duplicate a chance to land.
			time.Sleep(20 * time.Millisecond)
			if n := collector.countRST(1); n != 1 {
				t.Fatalf("round %d: RST frames on wire = %d, want exactly 1", i, n)
			}
			select {
			case <-sess.Done():
				t.Fatalf("round %d: session terminated although the RST was delivered", i)
			default:
			}
			if got := serverPending(t, sess); got != 0 {
				t.Fatalf("round %d: pending slots = %d, want 0", i, got)
			}
			close(h.gate)
		}
	})
}

// --- P0-1: normal session retirement preserves in-flight tails ---

// TestSessionRetirementPreservesInFlightTail pins round 4
// P0-1 at the mechanism level: the round 3 fixture (target
// closes its write direction first, client uploads 65536B
// and half-closes, the relay's write toward the target parked
// at the gate until the stream has left the server session's
// table) — but now the SERVER SESSION retires normally while
// the write is still parked. Round 3 protected the tail
// against stream-table removal; session teardown still
// cancelled the handler context through the session context
// and killed the parked write (gate review: session alive
// 30/30 intact, session retiring 30/30 truncated, target
// receiving as little as 10240 of 65536 bytes).
//
// The fix detaches forwarding completion from session
// teardown: an established stream's handler context is not
// parented to the session context, and its bridge gives it
// forwardGrace past the session's end. Two retirement shapes
// are exercised per admission path: an explicit server-side
// Close, and the peer closing its session (the reuse-
// rotation shape: this side observes a clean EOF). In both,
// the session itself retires WITHOUT waiting (its Done
// closes while the gate is still shut), the parked write
// survives the retirement, and once the gate opens the
// target receives the upload byte for byte, after which the
// relay goroutine exits — no forwarding resources leak. A
// separate cell keeps the gate shut forever: the relay must
// be reaped when the (shrunk) forwardGrace elapses.
func TestSessionRetirementPreservesInFlightTail(t *testing.T) {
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
	retirements := []string{"server close", "peer close (rotation EOF)"}

	for _, path := range paths {
		for _, retirement := range retirements {
			t.Run(path.name+"/"+retirement, func(t *testing.T) {
				for i := 0; i < 5; i++ {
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

					// The relay has drained the stream, its
					// write is parked at the gate, and the
					// both-FIN stream has left the server
					// session's table.
					waitStreamRemoved(t, server, 1)

					// Retire the session normally while the
					// write is still parked.
					if retirement == "server close" {
						go func() { _ = server.Close() }()
					} else {
						go func() { _ = client.Close() }()
					}

					// The session retires on its own
					// schedule: Done closes even though the
					// relay is still parked. The target
					// cannot have the data yet — the write
					// producing it is the parked one.
					select {
					case <-server.Done():
					case <-time.After(3 * time.Second):
						t.Fatalf("iteration %d: session did not retire while its relay was parked", i)
					}
					target.mu.Lock()
					completed := len(target.received)
					target.mu.Unlock()
					if completed != 0 {
						t.Fatalf("iteration %d: target completed a connection before the parked write was released", i)
					}

					close(gate.release)

					got := target.waitReceived(t, 0)
					if !bytes.Equal(got, payload) {
						t.Fatalf("iteration %d: target received %d of %d bytes (silent truncation at session retirement)", i, len(got), len(payload))
					}

					// The detached forwarding now completes
					// and the relay goroutine exits (it
					// closes the gate on its way out); the
					// stream table is empty.
					select {
					case <-gate.closeCh:
					case <-time.After(3 * time.Second):
						t.Fatalf("iteration %d: relay goroutine did not exit after completing (forwarding leak)", i)
					}
					server.mu.Lock()
					streamsLeft := len(server.streams)
					server.mu.Unlock()
					if streamsLeft != 0 {
						t.Fatalf("iteration %d: stream table holds %d streams after retirement", i, streamsLeft)
					}

					cancel()
					_ = st.Close()
				}
			})
		}
	}
}

// TestEstablishedRelayReapedAfterForwardGrace pins the
// bound of the detached lifecycle: a relay still parked
// when its forwardGrace elapses after the session ended is
// cancelled and reaped — its destination is closed and its
// goroutine exits — so detached forwarding cannot leak
// without bound. (The data is lost in this cell by
// construction: a destination that never reads is the
// abnormal case, and the grace is exactly its bound.)
func TestEstablishedRelayReapedAfterForwardGrace(t *testing.T) {
	payload := bytes.Repeat([]byte("lantls-halfclose"), 4096) // 65536 bytes

	target := startHalfCloseTarget(t)
	gate := newGatedConn(nil)
	client, server := makeHalfClosePair(t, false,
		mirrorRelayHandler(target.addr, gate), func(s *Session) {
			s.forwardGrace = 300 * time.Millisecond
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
	waitStreamRemoved(t, server, 1)

	start := time.Now()
	if err := server.Close(); err != nil {
		t.Fatalf("server close: %v", err)
	}

	// The gate never opens: the relay must be reaped by the
	// grace expiry, not before it and not never.
	select {
	case <-gate.closeCh:
	case <-time.After(3 * time.Second):
		t.Fatal("parked relay was not reaped after the forward grace")
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
		t.Fatalf("relay reaped after %s, before the 300ms forward grace elapsed", elapsed)
	}
	// The reaped relay's destination saw a truncated stream:
	// the target's read finished (its connection was closed)
	// with strictly less than the full upload.
	got := target.waitReceived(t, 0)
	if len(got) >= len(payload) {
		t.Fatalf("target received the full %d bytes from a relay that never wrote", len(got))
	}
}
