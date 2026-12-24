package session

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func newDispatchFrame(t *testing.T, id uint32, target protocol.Address, data string) *protocol.Frame {
	t.Helper()
	payload, err := EncodeUDPDatagram(target, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Frame{Command: protocol.CmdUDP, StreamID: id, Payload: payload}
}

func addPipeAssociation(t *testing.T, m *UDPManager, id uint32, target protocol.Address) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	m.mu.Lock()
	m.associations[id] = &UDPAssociation{manager: m, conn: a, target: target, streamID: id, lastActivity: time.Now()}
	m.mu.Unlock()
	return b
}

func TestWireSlowUDPDoesNotBlockTCPOrOtherUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counters := new(metrics.Counters)
		p := makePairWithCounters(t, 4096, 8192, counters)
		out, in := p.open(t)
		m, err := NewUDPServerManager(p.receiver, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		target := protocol.Address{Host: "example.org", Port: 53}
		slow := addPipeAssociation(t, m, 3, target)
		fast := addPipeAssociation(t, m, 5, target)
		send := func(id uint32, data string) {
			t.Helper()
			if err := p.sender.sendFrame(t.Context(), newDispatchFrame(t, id, target, data)); err != nil {
				t.Fatal(err)
			}
		}
		send(3, "a")
		synctest.Wait() // first server-side write now blocked on slow
		send(3, "b")
		send(5, "c")
		synctest.Wait()
		m.mu.RLock()
		pending := len(m.dispatch)
		m.mu.RUnlock()
		if pending != 2 {
			t.Fatalf("expected two independent association workers, got %d", pending)
		}
		// Actual wire path: TCP frames still reach the receiving stream.
		start := time.Now()
		writeBytes(t, out, 32)
		readBytes(t, in, 32)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("TCP waited on slow UDP: %v", elapsed)
		}
		got := make([]byte, 1)
		if _, err := io.ReadFull(fast, got); err != nil || string(got) != "c" {
			t.Fatalf("other UDP association blocked: %q %v", got, err)
		}
		if _, err := io.ReadFull(slow, got); err != nil || string(got) != "a" {
			t.Fatalf("first datagram: %q %v", got, err)
		}
		if _, err := io.ReadFull(slow, got); err != nil || string(got) != "b" {
			t.Fatalf("second datagram: %q %v", got, err)
		}
		synctest.Wait()
		m.mu.RLock()
		pending = len(m.dispatch)
		m.mu.RUnlock()
		if pending != 0 || counters.Snapshot().UDPDatagramsReceived != 3 {
			t.Fatalf("workers still present=%d, received=%d", pending, counters.Snapshot().UDPDatagramsReceived)
		}
	})
}

func TestUDPDispatchBoundsAndMismatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counters := new(metrics.Counters)
		p := makePairWithCounters(t, 1024, 4096, counters)
		m, err := NewUDPServerManager(p.receiver, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		target := protocol.Address{Host: "example.org", Port: 53}
		for i := 0; i < maxUDPDispatchWorkers; i++ {
			id := uint32(3 + 2*i)
			addPipeAssociation(t, m, id, target)
			if err := m.enqueueServerDatagram(newDispatchFrame(t, id, target, "x")); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		for i := 0; i < maxUDPDispatchQueue+1; i++ {
			if err := m.enqueueServerDatagram(newDispatchFrame(t, 3, target, "x")); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.enqueueServerDatagram(newDispatchFrame(t, 99, target, "x")); err != nil {
			t.Fatal(err)
		}
		m.mu.RLock()
		workers, queued := len(m.dispatch), len(m.dispatch[3].queue)
		m.mu.RUnlock()
		if workers != maxUDPDispatchWorkers || queued != maxUDPDispatchQueue || counters.Snapshot().UDPDatagramsDropped != 2 {
			t.Fatalf("workers=%d queue=%d drops=%d", workers, queued, counters.Snapshot().UDPDatagramsDropped)
		}
		target.Port++
		if err := m.enqueueServerDatagram(newDispatchFrame(t, 3, target, "x")); !errors.Is(err, ErrUDPAddressMismatch) {
			t.Fatalf("changed destination: %v", err)
		}
		if got := counters.Snapshot().UDPDatagramsDropped; got != 3 {
			t.Fatalf("mismatched address not counted exactly once: %d", got)
		}
		if err := m.enqueueServerDatagram(&protocol.Frame{Command: protocol.CmdUDP, StreamID: 3}); !errors.Is(err, ErrUDPInvalidFrame) {
			t.Fatalf("malformed datagram: %v", err)
		}
		if !m.hasWork() {
			t.Fatal("pending work not visible to drain")
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		if m.hasWork() {
			t.Fatal("pending work leaked on close")
		}
	})
}

func TestAssociationDoneIsSharedAndClosesImmediately(t *testing.T) {
	p := makePair(t, 1024, 4096)
	m, err := NewUDPClientManager(p.sender, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	a, err := m.OpenClient(t.Context(), protocol.Address{Host: "example.org", Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	done := m.associationDone(a)
	for i := 0; i < 100; i++ {
		if m.associationDone(a) != done {
			t.Fatal("allocated another close signal")
		}
	}
	if stopped(done) {
		t.Fatal("premature closure")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if !stopped(done) || m.associationDone(a) != done {
		t.Fatal("close signal did not wake receivers")
	}
	if _, err := a.Receive(t.Context()); !errors.Is(err, ErrUDPAssociationClosed) {
		t.Fatalf("receive after close: %v", err)
	}
}

func TestUDPDispatchFailureDropsQueuedDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counters := new(metrics.Counters)
		p := makePairWithCounters(t, 1024, 4096, counters)
		m, err := NewUDPServerManager(p.receiver, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		// If a bug retries after failure, the default egress policy denies
		// this numeric loopback destination without touching the network.
		target := protocol.Address{Host: "127.0.0.1", Port: 53}
		end := addPipeAssociation(t, m, 3, target)
		if err := m.enqueueServerDatagram(newDispatchFrame(t, 3, target, "a")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := m.enqueueServerDatagram(newDispatchFrame(t, 3, target, "b")); err != nil {
			t.Fatal(err)
		}
		_ = end.Close()
		synctest.Wait()
		snap := counters.Snapshot()
		if m.hasWork() || snap.UDPDatagramsDropped != 2 || snap.UDPDatagramsReceived != 0 || snap.EgressDenied != 0 {
			t.Fatalf("unexpected retry or leaked queue: %+v", snap)
		}
	})
}
