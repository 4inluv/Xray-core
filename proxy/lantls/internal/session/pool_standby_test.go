package session

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func standbyPool(t *testing.T, maximum int, factory SessionFactory) *SessionPool {
	t.Helper()
	cfg := DefaultSessionPoolConfig()
	cfg.MinWarmSessions, cfg.MaxSessions, cfg.TCPStandby = 1, maximum, true
	p, err := NewSessionPool(t.Context(), factory, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestTCPStandbyWarmupAndConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, spare := makePair(t, 1024, 4096), makePair(t, 1024, 4096)
		spare.sender.settingsConfirm = make(chan struct{})
		gate := make(chan struct{})
		var calls atomic.Int32
		p := standbyPool(t, 3, func(ctx context.Context) (*Session, error) {
			switch calls.Add(1) {
			case 1:
				return primary.sender, nil
			case 2:
				select {
				case <-gate:
					return spare.sender, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, errors.New("unexpected third transport")
		})
		start := time.Now()
		if err := p.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if p.CreatingCount() != 1 || p.Count() != 1 {
			t.Fatal("spare was not charged before dial")
		}
		open := func(pair sessionPair) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			st, err := p.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
			if err != nil || st.Session() != pair.sender || time.Since(start) != 0 {
				t.Fatalf("wrong transport or waited for spare: %v", err)
			}
			writeBytes(t, st, 8)
			readBytes(t, <-pair.incoming, 8)
		}
		open(primary)
		close(gate)
		synctest.Wait()
		if p.Count() != 2 || p.CreatingCount() != 0 {
			t.Fatal("standby was not registered")
		}
		open(primary) // The spare is idle, but its SETTINGS have not arrived.
		close(spare.sender.settingsConfirm)
		open(spare)
		if calls.Load() != 2 || p.TotalReservationCount() != 0 || p.ActiveStreamCount() != 3 {
			t.Fatal("unexpected redial, migration or reservation")
		}
	})
}

func TestTCPStandbySlowDialHonorsLimitAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := makePair(t, 1024, 4096)
		var calls atomic.Int32
		p := standbyPool(t, 2, func(ctx context.Context) (*Session, error) {
			if calls.Add(1) == 1 {
				return a.sender, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		start := time.Now()
		if err := p.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		const n = 8
		ch := make(chan *sessionEntry, n)
		for i := 0; i < n; i++ {
			go func() { e, _ := p.acquire(t.Context(), TrafficInteractive); ch <- e }()
		}
		for i := 0; i < n; i++ {
			if e := <-ch; e == nil || e.session != a.sender {
				t.Fatal("blocked or missing allocation")
			} else {
				defer p.release(e)
			}
		}
		synctest.Wait()
		if calls.Load() != 2 || p.Count()+p.CreatingCount() != 2 || p.TotalReservationCount() != n {
			t.Fatal("concurrent users exceeded dial or capacity budget")
		}
		if err := p.Close(); err != nil || p.CreatingCount() != 0 || time.Since(start) != 0 {
			t.Fatal("blocked standby not canceled", err)
		}
	})
}

func TestTCPStandbyColdAndCapacity(t *testing.T) {
	for _, limit := range []int{1, 2} {
		synctest.Test(t, func(t *testing.T) {
			a, b := makePair(t, 1024, 4096), makePair(t, 1024, 4096)
			var calls atomic.Int32
			p := standbyPool(t, limit, func(ctx context.Context) (*Session, error) {
				if calls.Add(1) == 1 {
					return a.sender, nil
				}
				return b.sender, nil
			})
			synctest.Wait()
			if calls.Load() != 0 {
				t.Fatal("cold pool dialed eagerly")
			}
			dst := protocol.Address{Host: "example.org", Port: 443}
			udp, err := p.OpenUDP(t.Context(), dst, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			synctest.Wait()
			if calls.Load() != 1 {
				t.Fatal("UDP triggered TCP standby")
			}
			st, err := p.OpenStream(t.Context(), dst)
			if err != nil || st.Session() != a.sender {
				t.Fatal("failed to share UDP transport", err)
			}
			synctest.Wait()
			if int(calls.Load()) != limit || p.Count() != limit || p.TotalReservationCount() != 0 {
				t.Fatal("incorrect growth or leaked reservation")
			}
		})
	}
}

func TestTCPStandbyFailureCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := makePair(t, 1024, 4096)
		var calls atomic.Int32
		p := standbyPool(t, 2, func(context.Context) (*Session, error) {
			if calls.Add(1) == 1 {
				return a.sender, nil
			}
			return nil, errors.New("offline")
		})
		if err := p.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if p.LastCreateError() == nil || calls.Load() != 2 {
			t.Fatal("missing failed attempt")
		}
		dst := protocol.Address{Host: "example.org", Port: 443}
		open := func() {
			t.Helper()
			st, err := p.OpenStream(t.Context(), dst)
			if err != nil {
				t.Fatal(err)
			}
			writeBytes(t, st, 8)
			readBytes(t, <-a.incoming, 8)
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		time.Sleep(p.cfg.WaitInterval)
		open()
		if calls.Load() != 2 {
			t.Fatal("retried standby too soon")
		}
		time.Sleep(p.cfg.CheckInterval)
		if calls.Load() != 2 {
			t.Fatal("standby dial loop without demand")
		}
		open()
		if calls.Load() != 3 || p.CreatingCount() != 0 || !p.Healthy() {
			t.Fatal("failed standby disturbed primary")
		}
	})
}
