package session

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestUDPWriteFailureLeavesTCPAlive(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	out, in := pair.open(t)
	m, err := NewUDPServerManager(pair.receiver, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	target := protocol.Address{Host: "example.org", Port: 53}
	payload, err := EncodeUDPDatagram(target, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	frame := &protocol.Frame{Command: protocol.CmdUDP, StreamID: 3, Payload: payload}
	a, b := net.Pipe()
	defer b.Close()
	a.Close()
	old := &UDPAssociation{manager: m, conn: a, streamID: 3, target: target}
	m.associations[3] = old
	if err := pair.receiver.handleFrame(frame); err != nil || m.Count() != 0 {
		t.Fatalf("write failure: %v, count %d", err, m.Count())
	}
	current := &UDPAssociation{manager: m, streamID: 3, target: target}
	m.associations[3] = current
	m.removeAssociation(old)
	if m.Count() != 1 {
		t.Fatal("stale cleanup removed a replacement")
	}
	writeBytes(t, out, 32)
	readBytes(t, in, 32)
	frame.Payload = nil
	if !errors.Is(pair.receiver.handleFrame(frame), ErrUDPInvalidFrame) {
		t.Fatal("malformed frame ignored")
	}
}

func TestUDPLocalDropsAndProtocolErrors(t *testing.T) {
	c := new(metrics.Counters)
	s := &Session{counters: c}
	m := &UDPManager{session: s, role: udpRoleClient, ctx: t.Context(), associations: make(map[uint32]*UDPAssociation)}
	s.AttachUDPManager(m)
	target := protocol.Address{Host: "example.org", Port: 53}
	data, err := EncodeUDPDatagram(target, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	f := &protocol.Frame{Command: protocol.CmdUDP, StreamID: 3, Payload: data}
	if err := s.handleFrame(f); err != nil {
		t.Fatal(err)
	}
	a := &UDPAssociation{manager: m, streamID: 3, target: target, recv: make(chan []byte)}
	m.associations[3] = a
	if err := s.handleFrame(f); err != nil {
		t.Fatal(err)
	}
	if got := c.Snapshot().UDPDatagramsDropped; got != 2 {
		t.Fatalf("drops=%d", got)
	}
	a.target.Port++
	if !errors.Is(s.handleFrame(f), ErrUDPAddressMismatch) {
		t.Fatal("destination mismatch ignored")
	}
	m.role = udpRoleServer
	f.StreamID = 5
	if err := s.handleFrame(f); err != nil {
		t.Fatalf("capacity: %v", err)
	}
}
