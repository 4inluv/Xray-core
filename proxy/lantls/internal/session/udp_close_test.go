package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

var closeTarget = protocol.Address{Host: "127.0.0.1", Port: 12345}

type closeGate struct {
	net.Conn
	release <-chan struct{}
	err     error
}

func (c *closeGate) Close() error {
	if c.release != nil {
		<-c.release
	}
	_ = c.Conn.Close()
	return c.err
}

type closeFixture struct {
	sessionPair
	pool    *SessionPool
	server  *UDPManager
	out, in *Stream
}

func newCloseFixture(t *testing.T) closeFixture {
	t.Helper()
	pair := makePair(t, 4096, 8192)
	pair.sender.udpCloseRole.Store(uint32(udpRoleClient))
	pair.receiver.udpCloseRole.Store(uint32(udpRoleServer))
	for _, s := range []*Session{pair.sender, pair.receiver} {
		s.mu.Lock()
		s.maxStreams = 2
		s.mu.Unlock()
	}
	m, err := NewUDPServerManager(pair.receiver, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pool := singleSessionPool(t, pair.sender, 2)
	out, in := pair.open(t)
	return closeFixture{pair, pool, m, out, in}
}

func (f closeFixture) tcp(t *testing.T) {
	t.Helper()
	before := time.Now()
	writeBytes(t, f.out, 16)
	readBytes(t, f.in, 16)
	if time.Since(before) != 0 {
		t.Fatal("TCP waited on UDP")
	}
}

// Preinstall a local pipe in place of a real UDP socket, charging it exactly
// as dispatch does before a dial. No external resolution or traffic.
func (f closeFixture) attach(t *testing.T, a *UDPAssociation, gate <-chan struct{}, failure error) net.Conn {
	t.Helper()
	m, id := f.server, a.StreamID()
	server, other := net.Pipe()
	t.Cleanup(func() { _ = other.Close() })
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.claimInboundLocked(id); !ok {
		t.Fatalf("server could not claim %d", id)
	}
	m.associations[id] = &UDPAssociation{manager: m, streamID: id, target: a.target, conn: &closeGate{server, gate, failure}, lastActivity: time.Now()}
	return other
}

func (f closeFixture) openUDP(t *testing.T) *UDPAssociation {
	t.Helper()
	a, err := f.pool.OpenUDP(t.Context(), closeTarget, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f closeFixture) checkSlots(t *testing.T, live, pending, uncertain, server int) {
	t.Helper()
	synctest.Wait()
	s := f.sender
	s.mu.Lock()
	l, p, u := s.clientUDP, len(s.udpWaiting), s.udpUnconfirmed
	s.mu.Unlock()
	f.receiver.mu.Lock()
	n := f.receiver.serverUDP
	f.receiver.mu.Unlock()
	if l != live || p != pending || u != uncertain || n != server {
		t.Fatalf("client live/pending/uncertain=%d/%d/%d server=%d, want %d/%d/%d and %d", l, p, u, n, live, pending, uncertain, server)
	}
}

func sendCloseTest(t *testing.T, s *Session, cmd protocol.Command, id uint32) {
	t.Helper()
	if err := s.sendFrame(t.Context(), &protocol.Frame{Command: cmd, StreamID: id}); err != nil {
		t.Fatal(err)
	}
}

func TestUDPCloseFIFOAndReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		a := f.openUDP(t)
		id := a.StreamID()
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		pipe := f.attach(t, a, gate, nil)
		for _, data := range []string{"a", "b"} {
			if err := a.Send(t.Context(), []byte(data)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if err := a.Send(t.Context(), []byte("late")); !errors.Is(err, ErrUDPAssociationClosed) {
			t.Fatalf("late send: %v", err)
		}
		sendCloseTest(t, f.sender, protocol.CmdUDPClose, id)
		if err := f.sender.sendFrame(t.Context(), newDispatchFrame(t, id, closeTarget, "after")); err != nil {
			t.Fatal(err)
		}
		f.checkSlots(t, 0, 1, 0, 1)
		if f.pool.Prune() != 0 || f.receiver.CanOpenStream() {
			t.Fatal("premature reclamation while UDP write blocked")
		}
		f.tcp(t)
		var next *UDPAssociation
		ready := make(chan error, 1)
		go func() {
			var err error
			next, err = f.pool.OpenUDP(t.Context(), closeTarget, time.Minute)
			ready <- err
		}()
		synctest.Wait()
		if len(ready) != 0 {
			t.Fatal("acquisition did not wait for ACK")
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(pipe, buf); err != nil || string(buf) != "ab" {
			t.Fatalf("accepted queue: %q %v", buf, err)
		}
		f.checkSlots(t, 0, 1, 0, 1)
		if len(ready) != 0 || f.server.Count() != 0 || !f.server.hasWork() {
			t.Fatal("ACK before socket.Close completed")
		}
		f.tcp(t)
		sendCloseTest(t, f.receiver, protocol.CmdUDPCloseAck, id+2)
		sendCloseTest(t, f.sender, protocol.CmdUDPClose, id)
		f.checkSlots(t, 0, 1, 0, 1)
		release()
		if err := <-ready; err != nil {
			t.Fatal(err)
		}
		if n, err := pipe.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("post-close write %d %v", n, err)
		}
		f.checkSlots(t, 1, 0, 0, 0)
		if next.StreamID() <= id {
			t.Fatal("reused generation")
		}
		f.attach(t, next, nil, nil)
		if _, err := f.pool.OpenUDP(t.Context(), closeTarget, time.Minute); !errors.Is(err, ErrPoolAtCapacity) {
			t.Fatalf("true capacity: %v", err)
		}
		// Replays, wrong directions and a close addressing TCP are harmless.
		sendCloseTest(t, f.sender, protocol.CmdUDPClose, id)
		sendCloseTest(t, f.sender, protocol.CmdUDPClose, f.out.ID())
		sendCloseTest(t, f.receiver, protocol.CmdUDPClose, next.StreamID())
		sendCloseTest(t, f.sender, protocol.CmdUDPCloseAck, next.StreamID())
		sendCloseTest(t, f.receiver, protocol.CmdUDPCloseAck, id)
		for i, a := range []*UDPAssociation{a, next} {
			if err := f.receiver.sendFrame(t.Context(), newDispatchFrame(t, a.StreamID(), closeTarget, []string{"old", "new"}[i])); err != nil {
				t.Fatal(err)
			}
		}
		f.checkSlots(t, 1, 0, 0, 1)
		if got, err := next.Receive(t.Context()); err != nil || string(got) != "new" {
			t.Fatalf("cross-generation delivery: %q %v", got, err)
		}
		f.tcp(t)
		_ = next.Close()
		f.checkSlots(t, 0, 0, 0, 0)
		if err := f.sender.sendFrame(t.Context(), newDispatchFrame(t, id, closeTarget, "replay")); err != nil {
			t.Fatal(err)
		}
		f.checkSlots(t, 0, 0, 0, 0)
		f.receiver.mu.Lock()
		state := f.receiver.udpStateLocked(id)
		f.receiver.mu.Unlock()
		if state != udpRetired || f.server.hasWork() {
			t.Fatal("retired ID reopened")
		}
	})
}

func TestUDPCloseOneTLSBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		f.sender.mu.Lock()
		f.sender.reuseLimit = 13
		f.sender.mu.Unlock()
		f.receiver.mu.Lock()
		f.receiver.reuseLimit = 13
		f.receiver.mu.Unlock()
		for i := 0; i < 12; i++ {
			a := f.openUDP(t)
			if a.StreamID() != uint32(3+2*i) || a.manager.session != f.sender {
				t.Fatal("ID/session changed")
			}
			peer := f.attach(t, a, nil, nil)
			if err := a.Send(t.Context(), []byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
			_ = a.Close()
			var b [1]byte
			if _, err := io.ReadFull(peer, b[:]); err != nil || int(b[0]) != i {
				t.Fatalf("payload %d: %x %v", i, b, err)
			}
			f.tcp(t)
		}
		f.checkSlots(t, 0, 0, 0, 0)
		if f.sender.TotalStreams() != 13 || f.receiver.TotalStreams() != 13 || f.sender.CanOpenStream() || f.receiver.CanOpenStream() {
			t.Fatal("close refunded the lifetime reuse budget")
		}
		if f.pool.Prune() != 0 {
			t.Fatal("interrupted active TCP")
		}
		f.tcp(t)
	})
}
func TestUDPCloseFailureIsolation(t *testing.T) {
	for _, mode := range []string{"write-timeout", "close-error", "lost-ack", "queue-full"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCloseFixture(t)
				a := f.openUDP(t)
				var failure error
				if mode == "close-error" {
					failure = errors.New("uncertain socket close")
				}
				f.attach(t, a, nil, failure)
				if mode == "write-timeout" {
					if err := a.Send(t.Context(), []byte("pending")); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				if mode == "lost-ack" || mode == "queue-full" {
					q := f.sender.queue
					if mode == "lost-ack" {
						q = f.receiver.queue
					}
					q.mu.Lock()
					q.controlLimit = 0
					q.mu.Unlock()
				}
				_ = a.Close()
				synctest.Wait()
				f.tcp(t)
				time.Sleep(defaultUDPWriteTimeout + time.Millisecond)
				if mode == "write-timeout" {
					f.checkSlots(t, 0, 0, 0, 0)
					if f.server.hasWork() {
						t.Fatal("write timeout leaked an association")
					}
					return
				}
				n := 1
				if mode == "lost-ack" {
					n = 0
				}
				time.Sleep(udpCloseAckTimeout)
				f.checkSlots(t, 0, 0, 1, n)
				// Late, even valid, control bytes must not resurrect an uncertain ID.
				f.sender.endUDPClose(a.StreamID(), true)
				if f.sender.CanOpenStream() {
					t.Fatal("uncertain socket reused for TCP")
				}
				if _, err := a.manager.OpenClient(context.Background(), closeTarget); !errors.Is(err, ErrUDPCloseUnconfirmed) {
					t.Fatalf("quarantine: %v", err)
				}
				if f.pool.Prune() != 0 {
					t.Fatal("failure interrupted active TCP")
				}
				f.tcp(t)
			})
		})
	}
}

func TestUDPCloseDrainAndDisconnect(t *testing.T) {
	for _, mode := range []string{"normal", "eof", "truncated", "local"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				counts := new(metrics.Counters)
				s, peer := guardTestSession(t, counts)
				defer peer.Close()
				defer s.Close()
				s.udpCloseRole.Store(uint32(udpRoleClient))
				m, err := NewUDPClientManager(s, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				a, err := m.OpenClient(t.Context(), closeTarget)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.Send(t.Context(), []byte("one")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait() // flush blocked
				_ = a.Close()
				s.mu.Lock()
				s.beginDrainLocked(false)
				s.mu.Unlock()
				s.wakeDrain()
				for _, cmd := range []protocol.Command{protocol.CmdUDP, protocol.CmdUDPClose} {
					frame, err := protocol.ReadFrame(peer, 1<<20)
					if err != nil || frame.Command != cmd || frame.StreamID != a.StreamID() {
						t.Fatalf("flush: %v %v", frame, err)
					}
				}
				synctest.Wait()
				if stopped(s.done) {
					t.Fatal("drained without confirmation")
				}
				ack := &protocol.Frame{Command: protocol.CmdUDPCloseAck, StreamID: a.StreamID()}
				switch mode {
				case "normal":
					if err := protocol.WriteFrame(peer, ack, 1<<20); err != nil {
						t.Fatal(err)
					}
				case "eof":
					_ = peer.Close()
				case "truncated":
					_, _ = peer.Write([]byte{byte(ack.Command)})
					_ = peer.Close()
				case "local":
					_ = s.Close()
				}
				synctest.Wait()
				s.mu.Lock()
				n := len(s.udpWaiting)
				s.mu.Unlock()
				if !stopped(s.done) || n != 0 || m.Count() != 0 {
					t.Fatalf("termination leaked pending state: %d", n)
				}
				if (counts.Snapshot().ProtocolErrors != 0) != (mode == "truncated") {
					t.Fatal("unexpected protocol error count")
				}
			})
		})
	}
}

func TestUDPCloseBoundedControls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := guardTestSession(t, new(metrics.Counters))
		defer s.Close()
		defer peer.Close()
		m, err := NewUDPServerManager(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		inject := func(cmd protocol.Command, id uint32) {
			t.Helper()
			if err := s.dispatchFrame(&protocol.Frame{Command: cmd, StreamID: id}); err != nil {
				t.Fatal(err)
			}
		}
		inject(protocol.CmdUDPClose, 1) // no offer
		s.udpCloseRole.Store(uint32(udpRoleServer))
		inject(protocol.CmdUDPClose, 2)
		inject(protocol.CmdUDPClose, protocol.MaxStreamID)
		inject(protocol.CmdUDPCloseAck, 1)
		synctest.Wait()
		if s.counters.Snapshot().FramesSent != 0 {
			t.Fatal("replied to a control without authority")
		}
		// Block Flush, then repeat one unknown ID and many distinct ones.
		q := s.queue
		q.mu.Lock()
		q.controlLimit = 8
		q.mu.Unlock()
		inject(protocol.CmdUDPClose, 1)
		synctest.Wait()
		for i := 0; i < 100; i++ {
			inject(protocol.CmdUDPClose, 3)
		}
		q.mu.Lock()
		n := q.controlCount
		q.mu.Unlock()
		if n != 1 {
			t.Fatalf("queued %d duplicate ACKs", n)
		}
		for id := uint32(5); id < 400; id += 2 {
			inject(protocol.CmdUDPClose, id)
		}
		q.mu.Lock()
		n = q.controlCount
		q.mu.Unlock()
		if n != 4 || m.hasWork() || s.TotalStreams() != 0 || len(s.udpStates) != 0 {
			t.Fatalf("unbounded unknown-close state: %d", n)
		}
		if err := s.sendFrame(t.Context(), &protocol.Frame{Command: protocol.CmdFIN, StreamID: 7}); err != nil {
			t.Fatal("ACKs crowded out FIN")
		}
		m.mu.Lock()
		m.maxAssociations = 1
		claim := func(id uint32) bool { _, ok := m.claimInboundLocked(id); return ok }
		ok := claim(127) && !claim(129) && !claim(3) && !claim(2)
		m.releaseInboundLocked(127, false)
		ok = ok && claim(127)
		m.releaseInboundLocked(127, true)
		ok = ok && !claim(127)
		m.mu.Unlock()
		if !ok || len(s.udpStates) != 16 || s.TotalStreams() != 1 {
			t.Fatal("generation, lifetime or association limit violated")
		}
	})
}

func TestUDPCloseSweepAndRebuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		a := f.openUDP(t)
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		f.attach(t, a, gate, nil)
		m := f.server
		m.mu.Lock()
		m.associations[a.StreamID()].lastActivity = time.Now().Add(-2 * time.Minute)
		m.mu.Unlock()
		swept := make(chan int, 1)
		go func() { swept <- m.SweepIdle() }()
		synctest.Wait()
		if m.Count() != 0 || len(swept) != 1 || !m.hasWork() {
			t.Fatal("sweep did not hand off socket close")
		}
		var wg sync.WaitGroup
		for i := 0; i < 24; i++ {
			wg.Go(func() { _ = a.Close() })
			wg.Go(func() { _ = a.manager.Close() })
		}
		wg.Wait()
		f.checkSlots(t, 0, 1, 0, 1)
		f.tcp(t)
		release()
		if <-swept != 1 {
			t.Fatal("lost sweep")
		}
		f.checkSlots(t, 0, 0, 0, 0)
		b := f.openUDP(t)
		if a.manager == b.manager || b.StreamID() <= a.StreamID() {
			t.Fatal("recreated old manager or generation")
		}
		_ = a.Close()
		f.checkSlots(t, 1, 0, 0, 0)
		_ = b.Close()
		f.checkSlots(t, 0, 0, 0, 0)
	})
}

func TestUDPCloseSendRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, peer := guardTestSession(t, new(metrics.Counters))
		defer s.Close()
		defer peer.Close()
		s.udpCloseRole.Store(uint32(udpRoleClient))
		m, err := NewUDPClientManager(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		a, err := m.OpenClient(t.Context(), closeTarget)
		if err != nil {
			t.Fatal(err)
		}
		// Block the first Flush before racing the producers. Otherwise
		// burst coalescing can accept additional frames before it blocks.
		if err := a.Send(t.Context(), []byte{255}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		start := make(chan struct{})
		sent := make(chan error, 32)
		for i := 0; i < 32; i++ {
			go func() { <-start; sent <- a.Send(t.Context(), []byte{byte(i)}) }()
		}
		close(start)
		synctest.Wait() // 1 blocked Flush, 2 queued, remaining Send calls blocked
		_ = a.Close()
		accepted := 1
		for i := 0; i < 32; i++ {
			if err := <-sent; err == nil {
				accepted++
			} else if !errors.Is(err, ErrUDPAssociationClosed) {
				t.Fatal(err)
			}
		}
		if accepted != 3 {
			t.Fatalf("accepted %d sends", accepted)
		}
		seen := make(map[byte]bool)
		for i := 0; i <= accepted; i++ {
			f, err := protocol.ReadFrame(peer, 1<<20)
			if err != nil || f.StreamID != a.StreamID() {
				t.Fatalf("wire: %v %v", f, err)
			}
			if i == accepted {
				if f.Command != protocol.CmdUDPClose {
					t.Fatal("CLOSE missing from tail")
				}
			} else {
				_, data, err := DecodeUDPDatagram(f.Payload)
				if f.Command != protocol.CmdUDP || err != nil || len(data) != 1 || seen[data[0]] {
					t.Fatalf("lost, duplicated or reordered close: %v", f)
				}
				seen[data[0]] = true
			}
		}
		synctest.Wait()
		if s.queue.hasPending() || s.counters.Snapshot().FramesSent != uint64(accepted+1) {
			t.Fatal("post-CLOSE data or duplicate CLOSE")
		}
	})
}

func TestUDPCloseDNSDeadline(t *testing.T) {
	// Initialize Go's global resolver semaphore outside the virtual clock.
	stub := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("local test") }}
	_, _ = stub.LookupNetIP(t.Context(), "ip", "init-close.invalid")
	synctest.Test(t, func(t *testing.T) {
		old := net.DefaultResolver
		defer func() { net.DefaultResolver = old }()
		started := make(chan struct{})
		mark := sync.OnceFunc(func() { close(started) })
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			mark()
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		f := newCloseFixture(t)
		a, err := f.pool.OpenUDP(t.Context(), protocol.Address{Host: "slow-close.example", Port: 53}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Send(t.Context(), []byte("pending")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(time.Millisecond):
			t.Fatal("resolver did not start")
		}
		_ = a.Close()
		f.checkSlots(t, 0, 1, 0, 1)
		if f.receiver.CanOpenStream() {
			t.Fatal("pending DNS left slot available")
		}
		f.tcp(t)
		time.Sleep(defaultUDPWriteTimeout + time.Millisecond)
		f.checkSlots(t, 0, 0, 0, 0)
		if f.server.hasWork() {
			t.Fatal("DNS survived close deadline")
		}
		f.tcp(t)
	})
}

func TestUDPCloseFlushWithBacklog(t *testing.T) {
	for _, cmd := range []protocol.Command{protocol.CmdUDPClose, protocol.CmdUDPCloseAck} {
		t.Run(cmd.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, peer := guardTestSession(t, new(metrics.Counters))
				defer s.Close()
				defer peer.Close()
				marker := &protocol.Frame{Command: protocol.CmdHeartRequest, Payload: []byte("test")}
				if err := s.sendFrame(t.Context(), marker); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				sendCloseTest(t, s, cmd, 3)
				if err := s.sendFrame(t.Context(), marker); err != nil {
					t.Fatal(err)
				}
				if f, err := protocol.ReadFrame(peer, 1<<20); err != nil || f.Command != marker.Command {
					t.Fatal(f, err)
				}
				synctest.Wait()
				// With the CLOSE flush blocked, an unrelated frame must still be
				// queued. Waiting for an empty queue would delay the handoff.
				if !s.queue.hasPending() {
					t.Fatal("control did not force Flush")
				}
				for _, want := range []protocol.Command{cmd, marker.Command} {
					if f, err := protocol.ReadFrame(peer, 1<<20); err != nil || f.Command != want {
						t.Fatal(f, err)
					}
				}
			})
		})
	}
}

func TestUDPCloseDirectManagerWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		a := f.openUDP(t)
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		f.attach(t, a, gate, nil)
		m := a.manager
		if _, err := m.OpenClient(t.Context(), closeTarget); !errors.Is(err, ErrSessionCapacity) {
			t.Fatalf("true capacity: %v", err)
		}
		_ = a.Close()
		f.checkSlots(t, 0, 1, 0, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		open := func(ctx context.Context) {
			_, err := m.OpenClient(ctx, closeTarget)
			result <- err
		}
		go open(ctx)
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("reused outstanding slot")
		}
		cancel()
		if !errors.Is(<-result, context.Canceled) {
			t.Fatal("wait ignored cancellation")
		}
		go open(t.Context())
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("cancel affected another waiter")
		}
		release()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		f.checkSlots(t, 1, 0, 0, 0)
		f.tcp(t)
	})
}

func TestUDPCloseServerShutdownDuringRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		a := f.openUDP(t)
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		f.attach(t, a, gate, nil)
		done := make(chan struct{})
		go func() { _ = f.server.Close(); close(done) }()
		f.checkSlots(t, 1, 0, 0, 1)
		if stopped(done) || f.receiver.CanOpenStream() {
			t.Fatal("shutdown returned capacity while socket was closing")
		}
		f.tcp(t)
		release()
		<-done
		f.checkSlots(t, 1, 0, 0, 0)
		if f.server.hasWork() {
			t.Fatal("shutdown leaked a socket")
		}
	})
}

func TestUDPCloseFirstRelayHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCloseFixture(t)
		a := f.openUDP(t)
		f.attach(t, a, nil, nil)
		start := time.Now()
		if _, err := f.pool.OpenUDP(t.Context(), closeTarget, time.Minute); !errors.Is(err, ErrPoolAtCapacity) || time.Since(start) != 0 {
			t.Fatal("regular admission delayed on full pool", err)
		}
		if _, err := f.pool.OpenFirstUDP(t.Context(), closeTarget, time.Minute); !errors.Is(err, ErrPoolAtCapacity) || time.Since(start) != udpControlGrace {
			t.Fatalf("full pool result %v after %v", err, time.Since(start))
		}
		f.checkSlots(t, 1, 0, 0, 1)
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := f.pool.OpenFirstUDP(ctx, closeTarget, time.Minute); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short deadline: %v", err)
		}
		f.checkSlots(t, 1, 0, 0, 1)
		start = time.Now()
		go func() {
			// The new local datagram arrives just before the previous EOF.
			time.Sleep(time.Millisecond)
			_ = a.Close()
		}()
		b, err := f.pool.OpenFirstUDP(t.Context(), closeTarget, time.Minute)
		if err != nil || b.StreamID() <= a.StreamID() || time.Since(start) != time.Millisecond {
			t.Fatalf("missed local handoff: %v after %v", err, time.Since(start))
		}
		f.checkSlots(t, 1, 0, 0, 0)
		f.tcp(t)
	})
}
