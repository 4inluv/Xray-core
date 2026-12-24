package session

import (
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

func TestUDPManagerOwnedBySession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pair := makePair(t, 1024, 4096)
		s := pair.sender
		p := singleSessionPool(t, s, 2)
		var managers [12]*UDPManager
		var work sync.WaitGroup
		for i := range managers {
			work.Go(func() {
				m, err := NewUDPClientManager(s, time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				managers[i] = m
			})
		}
		work.Wait()
		for _, m := range managers {
			if m == nil || m != s.udpManager.Load() {
				t.Fatal("competing session managers")
			}
		}
		dst := protocol.Address{Host: "127.0.0.1", Port: 53}
		open := func() *UDPAssociation {
			t.Helper()
			a, err := p.OpenUDP(t.Context(), dst, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		a, b := open(), open()
		if a.StreamID() == b.StreamID() || managers[0].Count() != 2 || s.CanOpenStream() {
			t.Fatal("shared slots not accounted for")
		}
		reply := func(a *UDPAssociation, data string) {
			t.Helper()
			if err := pair.receiver.sendFrame(t.Context(), newDispatchFrame(t, a.StreamID(), dst, data)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			select {
			case got := <-a.recv:
				if string(got) != data {
					t.Fatalf("misrouted reply %q", got)
				}
			default:
				t.Fatal("reply lost")
			}
		}
		reply(a, "first")
		reply(b, "second")
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		reply(a, "still alive")
		if managers[0].Count() != 1 || !s.CanOpenStream() {
			t.Fatal("wrong owner released")
		}
		if err := managers[0].Close(); err != nil {
			t.Fatal(err)
		}
		s.AttachUDPManager(managers[0])
		c := open()
		if c.manager == managers[0] || c.manager.Count() != 1 {
			t.Fatal("closed manager reused")
		}
		_ = a.Close()
		reply(c, "replacement")
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if c.manager.Count() != 0 || !stopped(c.manager.associationDone(c)) {
			t.Fatal("manager outlived session")
		}
	})
}

// Exercise a frame boundary EOF, the shared grace deadline, forced close,
// and an incomplete frame that wraps io.EOF but is a protocol failure.
func TestUDPDispatchPeerEOF(t *testing.T) {
	for _, mode := range []string{"finish", "deadline", "forced", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				counters := new(metrics.Counters)
				s, peer := guardTestSession(t, counters)
				defer s.Close()
				defer peer.Close()
				m, err := NewUDPServerManager(s, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				go func() { <-s.Done(); _ = m.Close() }()
				dst := protocol.Address{Host: "127.0.0.1", Port: 53}
				endpoint := addPipeAssociation(t, m, 3, dst)
				for _, data := range []string{"a", "b"} {
					if err := protocol.WriteFrame(peer, newDispatchFrame(t, 3, dst, data), 1<<20); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				if mode == "truncated" {
					if _, err := peer.Write([]byte{byte(protocol.CmdUDP)}); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				_ = peer.Close()
				synctest.Wait()
				read := func(want string) {
					t.Helper()
					buf := make([]byte, 1)
					if _, err := io.ReadFull(endpoint, buf); err != nil || string(buf) != want {
						t.Fatalf("tail: want %q got %q err=%v", want, buf, err)
					}
					synctest.Wait()
				}
				var delivered, protocolErrors uint64
				switch mode {
				case "finish":
					read("a")
					read("b")
					delivered = 2
				case "deadline":
					time.Sleep(defaultUDPWriteTimeout / 2)
					read("a")
					delivered = 1
					if stopped(s.Done()) {
						t.Fatal("second datagram was not given the remaining grace")
					}
					time.Sleep(defaultUDPWriteTimeout / 2)
					synctest.Wait()
				case "forced":
					if stopped(s.Done()) {
						t.Fatal("did not start graceful drain")
					}
					_ = s.Close()
					synctest.Wait()
				case "truncated":
					protocolErrors = 1
				}
				if !stopped(s.Done()) || m.hasWork() {
					t.Fatal("drain stalled or exceeded the shared deadline")
				}
				if mode != "deadline" && time.Since(start) != 0 {
					t.Fatal("unexpected wait during teardown")
				}
				snap := counters.Snapshot()
				if snap.UDPDatagramsReceived != delivered || snap.UDPDatagramsDropped != 2-delivered || snap.ProtocolErrors != protocolErrors {
					t.Fatalf("delivered=%d dropped=%d protocol=%d", snap.UDPDatagramsReceived, snap.UDPDatagramsDropped, snap.ProtocolErrors)
				}
			})
		})
	}
}

// A successful Write may return just after another goroutine detached
// its socket. Do not deliver the old backlog to a replacement generation.
type delayedUDPWrite struct {
	net.Conn
	resume chan struct{}
}

func (c *delayedUDPWrite) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	<-c.resume
	return n, err
}

func TestUDPDispatchPinsSocketGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counters := new(metrics.Counters)
		s, peer := guardTestSession(t, counters)
		defer s.Close()
		defer peer.Close()
		m, err := NewUDPServerManager(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		dst := protocol.Address{Host: "127.0.0.1", Port: 53}
		first, other := net.Pipe()
		defer other.Close()
		conn := &delayedUDPWrite{first, make(chan struct{})}
		resume := sync.OnceFunc(func() { close(conn.resume) })
		defer resume()
		a := &UDPAssociation{manager: m, streamID: 3, target: dst, conn: conn, lastActivity: time.Now()}
		m.mu.Lock()
		m.associations[3] = a
		m.wg.Add(1)
		m.mu.Unlock()
		go a.serverReadLoop()
		send := func(data string) {
			t.Helper()
			if err := m.enqueueServerDatagram(newDispatchFrame(t, 3, dst, data)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		send("1")
		buf := make([]byte, 1)
		if _, err := io.ReadFull(other, buf); err != nil {
			t.Fatal(err)
		}
		send("2")
		_ = other.Close()
		synctest.Wait()
		if m.Count() != 0 {
			t.Fatal("failed reader did not detach")
		}
		replacement := addPipeAssociation(t, m, 3, dst)
		resume()
		synctest.Wait()
		if counters.Snapshot().UDPDatagramsDropped != 1 || counters.Snapshot().UDPDatagramsReceived != 1 {
			t.Fatal("wrong generation accounting")
		}
		send("3")
		if _, err := io.ReadFull(replacement, buf); err != nil || string(buf) != "3" {
			t.Fatalf("old packet replayed: %q %v", buf, err)
		}
	})
}

func TestUDPBlockedQueueCancelledWithAssociation(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				counters := new(metrics.Counters)
				s, peer := guardTestSession(t, counters)
				defer s.Close()
				defer peer.Close()
				dst := protocol.Address{Host: "127.0.0.1", Port: 53}
				var a *UDPAssociation
				var remote net.Conn
				if role == "server" {
					m, err := NewUDPServerManager(s, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer m.Close()
					remote = addPipeAssociation(t, m, 1, dst)
					m.mu.Lock()
					a = m.associations[1]
					m.wg.Add(1)
					m.mu.Unlock()
				} else {
					m, err := NewUDPClientManager(s, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					a, err = m.OpenClient(t.Context(), dst)
					if err != nil {
						t.Fatal(err)
					}
				}
				// Block Flush with the first frame, then fill both queue slots.
				for range 3 {
					if err := s.sendFrame(t.Context(), newDispatchFrame(t, a.StreamID(), dst, "x")); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				exited := make(chan error, 1)
				if role == "server" {
					go func() { a.serverReadLoop(); exited <- nil }()
					if _, err := remote.Write([]byte("reply")); err != nil {
						t.Fatal(err)
					}
				} else {
					go func() { exited <- a.Send(t.Context(), []byte("request")) }()
				}
				synctest.Wait()
				if len(exited) != 0 {
					t.Fatal("expected blocked enqueue")
				}
				time.Sleep(2 * time.Second)
				if a.manager.SweepIdle() != 1 {
					t.Fatal("association not swept")
				}
				synctest.Wait()
				select {
				case err := <-exited:
					if role == "client" && !errors.Is(err, ErrUDPAssociationClosed) {
						t.Fatal("cancellation cause", err)
					}
					if role == "server" && counters.Snapshot().UDPDatagramsDropped != 1 {
						t.Fatal("unaccounted blocked reply")
					}
				default:
					t.Fatal("enqueue outlived association")
				}
				if stopped(s.Done()) {
					t.Fatal("unrelated transport closed")
				}
			})
		})
	}
}
