package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestPoolStopsRedialing(t *testing.T) {
	failure := errors.New("upstream unavailable")
	for _, cancelFirst := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		cfg := DefaultSessionPoolConfig()
		cfg.WaitInterval = time.Millisecond
		calls := 0
		p, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) {
			calls++
			if cancelFirst {
				cancel()
			}
			return nil, failure
		}, cfg)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		_, err = p.acquire(ctx, TrafficInteractive)
		cancel()
		p.Close()
		if cancelFirst {
			if calls != 1 || !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled: %d %v", calls, err)
			}
		} else if calls != 2 || !errors.Is(err, failure) {
			t.Fatalf("budget: %d %v", calls, err)
		}
	}
}

func TestPoolRetryRecovers(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	calls := 0
	cfg := DefaultSessionPoolConfig()
	cfg.WaitInterval = time.Millisecond
	p, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("temporary")
		}
		return pair.sender, nil
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	e, err := p.acquire(t.Context(), TrafficBulk)
	if err != nil || calls != 2 || e.session != pair.sender {
		t.Fatalf("retry: %d %v", calls, err)
	}
	p.release(e)
}

// Capacity and reuse-limit errors concern a new open; existing streams
// must not be torn down when a competing allocation wins a reservation.
func TestPoolOpenFailurePreservesExistingTCP(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	out, in := pair.open(t)
	cfg := DefaultSessionPoolConfig()
	cfg.MinWarmSessions, cfg.MaxSessions = 1, 1
	cfg.CheckInterval = time.Hour
	p, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) { return pair.sender, nil }, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry, err := p.acquire(t.Context(), TrafficBulk)
	if err != nil {
		t.Fatal(err)
	}
	p.release(entry)
	p.recoverOpenFailure(entry, ErrSessionCapacity)
	writeBytes(t, out, 32)
	readBytes(t, in, 32)
	pair.sender.mu.Lock()
	pair.sender.totalStreams = pair.sender.reuseLimit
	pair.sender.mu.Unlock()
	p.recoverOpenFailure(entry, ErrSessionReuseLimit)
	if stopped(pair.sender.Done()) || p.Count() != 1 {
		t.Fatal("live exhausted session closed")
	}
	writeBytes(t, out, 32)
	readBytes(t, in, 32)
}

func TestPoolPrunePreservesLiveUDPAssociation(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	m, err := NewUDPClientManager(pair.sender, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg := DefaultSessionPoolConfig()
	cfg.MinWarmSessions, cfg.MaxSessions = 1, 1
	cfg.CheckInterval = time.Hour
	p, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) { return pair.sender, nil }, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, err := m.OpenClient(t.Context(), protocol.Address{Host: "example.org", Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	pair.sender.mu.Lock()
	pair.sender.totalStreams = pair.sender.reuseLimit
	pair.sender.mu.Unlock()
	if removed := p.Prune(); removed != 0 || stopped(pair.sender.Done()) {
		t.Fatalf("active UDP pruned: %d", removed)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if removed := p.Prune(); removed != 1 || p.Count() != 0 {
		t.Fatalf("idle exhausted session retained: %d", removed)
	}
	// Detachment is synchronous. The writer owns the final Flush and close.
	select {
	case <-pair.sender.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("idle exhausted session failed to finish draining")
	}
}
