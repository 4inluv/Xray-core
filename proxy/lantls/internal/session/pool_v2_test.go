package session

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// The score must distinguish two sessions with equal active stream counts.
func TestPoolUsesUnacknowledgedBytesForBothClasses(t *testing.T) {
	a := makePair(t, 1024, 4096)
	b := makePair(t, 1024, 4096)
	st, _ := a.open(t)
	_, _ = b.open(t)
	writeBytes(t, st, 1024)
	pool := &SessionPool{cfg: DefaultSessionPoolConfig(), entries: map[uint64]*sessionEntry{
		1: {id: 1, session: a.sender, createdAt: time.Now()},
		2: {id: 2, session: b.sender, createdAt: time.Now()},
	}}
	for _, class := range []TrafficClass{TrafficInteractive, TrafficBulk} {
		entry := pool.selectEntryLocked(class)
		if entry == nil || entry.session != b.sender {
			t.Fatalf("selected loaded session for class %v", class)
		}
	}
	if DefaultSessionPoolConfig().MaxSessions != 4 {
		t.Fatal("default session maximum is not four")
	}
}

func TestPoolIncludesUDPAssociationsInLoad(t *testing.T) {
	a := makePair(t, 1024, 4096)
	b := makePair(t, 1024, 4096)
	m, err := NewUDPClientManager(a.sender, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	assoc, err := m.OpenClient(t.Context(), protocol.Address{Host: "example.org", Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	pool := &SessionPool{cfg: DefaultSessionPoolConfig(), entries: map[uint64]*sessionEntry{
		1: {id: 1, session: a.sender, createdAt: time.Now()},
		2: {id: 2, session: b.sender, createdAt: time.Now()},
	}}
	if got := pool.selectEntryLocked(TrafficInteractive); got == nil || got.session != b.sender {
		t.Fatal("ignored UDP load for TCP selection")
	}
	if got, err := pool.SelectSession(); err != nil || got != b.sender {
		t.Fatalf("ignored UDP load for UDP selection: %v", err)
	}
	pool.cfg.MaxStreamsPerSession = 1
	if pool.available(pool.entries[1]) {
		t.Fatal("UDP association did not consume pool capacity")
	}
}
