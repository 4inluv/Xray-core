package session

import (
	"context"
	"errors"
	"testing"
	"time"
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
