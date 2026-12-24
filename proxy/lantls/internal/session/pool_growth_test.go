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

func TestPoolTCPReuseDuringSlowGrowth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := makePair(t, 1024, 4096), makePair(t, 1024, 4096)
		var calls atomic.Int32
		ready := make(chan struct{})
		p := lifecyclePool(t, 4, 8, func(ctx context.Context) (*Session, error) {
			if calls.Add(1) == 1 {
				return a.sender, nil
			}
			select {
			case <-ready:
				return b.sender, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		if err := p.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		dst := protocol.Address{Host: "example.org", Port: 443}
		for i := 1; i <= 4; i++ {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			st, err := p.OpenStream(ctx, dst)
			cancel()
			if err != nil || st.Session() != a.sender || time.Since(start) != 0 {
				t.Fatalf("open %d waited for dial: %v", i, err)
			}
			in := <-a.incoming
			writeBytes(t, st, 8)
			readBytes(t, in, 8)
			synctest.Wait()
			expected := int32(1)
			if i >= 3 {
				expected = 2
			}
			if calls.Load() != expected || p.CreatingCount() != int(expected-1) || p.TotalReservationCount() != 0 {
				t.Fatalf("open %d: dials=%d creating=%d", i, calls.Load(), p.CreatingCount())
			}
		}
		close(ready)
		synctest.Wait()
		if p.Count() != 2 || p.CreatingCount() != 0 {
			t.Fatal("spare not registered")
		}
		next, err := p.OpenStream(t.Context(), dst)
		if err != nil || next.Session() != b.sender {
			t.Fatal("did not select spare", err)
		}
	})
}

func TestPoolGrowthCapacityAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pair := makePair(t, 1024, 4096)
		var calls atomic.Int32
		p := lifecyclePool(t, 2, 2, func(ctx context.Context) (*Session, error) {
			if calls.Add(1) == 1 {
				return pair.sender, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if err := p.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			e, err := p.acquire(t.Context(), TrafficInteractive)
			if err != nil {
				t.Fatal(err)
			}
			defer p.release(e)
		}
		synctest.Wait()
		if p.CreatingCount() != 1 || p.Count() != 1 || p.TotalReservationCount() != 2 {
			t.Fatal("growth not charged")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := p.acquire(ctx, TrafficBulk); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("capacity", err)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if p.CreatingCount() != 0 || p.Count() != 0 || calls.Load() != 2 {
			t.Fatal("leaked or duplicate dial")
		}
	})
}

func TestPoolGrowthFailureCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pair := makePair(t, 1024, 4096)
		var calls atomic.Int32
		p := lifecyclePool(t, 3, 8, func(context.Context) (*Session, error) {
			if calls.Add(1) == 1 {
				return pair.sender, nil
			}
			return nil, errors.New("offline")
		})
		for i := 0; i < 6; i++ {
			e, err := p.acquire(t.Context(), TrafficBulk)
			if err != nil {
				t.Fatal(err)
			}
			defer p.release(e)
			synctest.Wait()
		}
		if calls.Load() != 2 || p.CreatingCount() != 0 || p.LastCreateError() == nil || !pair.sender.Healthy() {
			t.Fatal("expansion failure disturbed active session or redialed immediately")
		}
		time.Sleep(p.cfg.WaitInterval)
		e, err := p.acquire(t.Context(), TrafficInteractive)
		if err != nil {
			t.Fatal(err)
		}
		p.release(e)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatalf("dials after cooldown: %d", calls.Load())
		}
	})
}

func TestPoolPreservesCongestionIsolation(t *testing.T) {
	a, b := makePair(t, 4096, 4096), makePair(t, 4096, 4096)
	out, _ := a.open(t)
	writeBytes(t, out, 2048)
	var calls atomic.Int32
	p := lifecyclePool(t, 3, 8, func(context.Context) (*Session, error) {
		if calls.Add(1) == 1 {
			return a.sender, nil
		}
		return b.sender, nil
	})
	if err := p.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		e, err := p.acquire(t.Context(), TrafficInteractive)
		if err != nil {
			t.Fatal(err)
		}
		defer p.release(e)
		if e.session != b.sender {
			t.Fatal("did not isolate congested session")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unneeded expansion")
	}
}
