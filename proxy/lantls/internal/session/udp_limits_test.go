package session

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestServerUDPLimits(t *testing.T) {
	c := new(metrics.Counters)
	s := &Session{ctx: t.Context(), createdAt: time.Now(), maxLifetime: time.Minute, maxStreams: 4, counters: c,
		queue: newFairQueue(4), maxFrameSize: 1 << 20, done: make(chan struct{})}
	m, err := NewUDPServerManager(s, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.maxAssociations, m.maxDatagramSize = 1, 512
	target := protocol.Address{Host: "example.org", Port: 53}
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	assoc := &UDPAssociation{manager: m, conn: a, target: target, streamID: 1}
	m.associations[1] = assoc
	if _, err := m.createServerAssociation(3, target); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("limit: %v", err)
	}
	send := func(n int) error {
		data, err := EncodeUDPDatagram(target, make([]byte, n))
		if err != nil {
			return err
		}
		return m.HandleFrame(&protocol.Frame{Command: protocol.CmdUDP, StreamID: 1, Payload: data})
	}
	if err := send(513); err != nil || c.Snapshot().UDPDatagramsDropped != 1 {
		t.Fatalf("oversize: %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- send(512) }()
	if n, err := b.Read(make([]byte, 513)); err != nil || n != 512 {
		t.Fatalf("boundary: %d %v", n, err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}

	m.wg.Add(1)
	go assoc.serverReadLoop()
	for _, n := range []int{513, 512} {
		if _, err := b.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.After(2 * time.Second)
	for {
		f, wake := s.queue.pop()
		if f != nil {
			_, d, err := DecodeUDPDatagram(f.Payload)
			if err != nil || len(d) != 512 || c.Snapshot().UDPDatagramsDropped != 2 {
				t.Fatalf("response: %d %v", len(d), err)
			}
			break
		}
		select {
		case <-wake:
		case <-deadline:
			t.Fatal("no response")
		}
	}
}
