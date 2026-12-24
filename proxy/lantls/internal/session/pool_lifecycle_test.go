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

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func lifecyclePool(t *testing.T, sessions, limit int, factory SessionFactory) *SessionPool {
	t.Helper()
	cfg := DefaultSessionPoolConfig()
	cfg.MinWarmSessions, cfg.MaxSessions, cfg.MaxStreamsPerSession = 1, sessions, limit
	cfg.CheckInterval = time.Hour
	p, err := NewSessionPool(t.Context(), factory, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func singleSessionPool(t *testing.T, s *Session, limit int) *SessionPool {
	t.Helper()
	p := lifecyclePool(t, 1, limit, func(context.Context) (*Session, error) { return s, nil })
	if err := p.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPoolReservationCannotBeStolenOrPruned(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	s := pair.sender
	s.mu.Lock()
	s.reuseLimit = 1
	s.mu.Unlock()
	p := singleSessionPool(t, s, 1)
	snapshot, err := p.SelectSession()
	if err != nil {
		t.Fatal(err)
	}
	e, err := p.acquire(t.Context(), TrafficInteractive)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewUDPClientManager(snapshot, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dst := protocol.Address{Host: "127.0.0.1", Port: 443}
	if _, err := m.OpenClient(t.Context(), dst); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("UDP stole reserved slot: %v", err)
	}
	// Reclamation must never wait on the manager with the pool lock held.
	m.mu.Lock()
	defer m.mu.Unlock()
	check := func() {
		t.Helper()
		n := make(chan int, 1)
		go func() { n <- p.Prune() }()
		select {
		case got := <-n:
			if got != 0 || p.Count() != 1 || stopped(s.Done()) {
				t.Fatalf("pruned occupied session: %d", got)
			}
		case <-time.After(time.Second):
			t.Fatal("pruning blocked on UDP lock")
		}
	}
	check()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	out, err := s.openStream(ctx, dst, e)
	if err != nil {
		t.Fatal(err)
	}
	in := <-pair.incoming
	if p.TotalReservationCount() != 0 || s.Load() != 1 || s.TotalStreams() != 1 {
		t.Fatal("reservation conversion was not atomic")
	}
	check()
	writeBytes(t, out, 32)
	readBytes(t, in, 32)
	writeBytes(t, in, 32)
	readBytes(t, out, 32)
	check()
}

func TestPoolPendingSYNCountsOnce(t *testing.T) {
	left, peer := net.Pipe()
	defer peer.Close()
	s, err := NewSession(left, 1<<20, 8, time.Hour, 64)
	if err != nil {
		t.Fatal(err)
	}
	p := singleSessionPool(t, s, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	dst := protocol.Address{Host: "127.0.0.1", Port: 443}
	result := make(chan error, 1)
	go func() { _, err := p.OpenStream(ctx, dst); result <- err }()
	if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	syn, err := protocol.ReadFrame(peer, 1<<20)
	if err != nil || syn.Command != protocol.CmdSYN {
		t.Fatal("missing SYN", err)
	}
	if p.TotalReservationCount() != 0 || s.Load() != 1 {
		t.Fatal("pending SYN counted twice")
	}
	a, err := p.OpenUDP(ctx, dst, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenStream(ctx, dst); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("direct TCP bypassed pool limit: %v", err)
	}
	if _, err := p.OpenUDP(ctx, dst, time.Minute); !errors.Is(err, ErrPoolAtCapacity) {
		t.Fatalf("UDP exceeded capacity: %v", err)
	}
	ack, err := protocol.NewSYNACK(syn.StreamID, protocol.SYNACKStatusOK)
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(peer, ack, 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if !s.CanOpenStream() || s.TotalStreams() != 2 {
		t.Fatal("last slot not released exactly once")
	}
}

func TestPoolRetiresAfterFinalFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, peer := net.Pipe()
		defer peer.Close()
		s, err := NewSession(left, 1<<20, 1, time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
		p := singleSessionPool(t, s, 1)
		dst := protocol.Address{Host: "127.0.0.1", Port: 443}
		opened := make(chan *Stream, 1)
		go func() {
			st, err := p.OpenStream(t.Context(), dst)
			if err != nil {
				t.Error(err)
			}
			opened <- st
		}()
		syn, err := protocol.ReadFrame(peer, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		ack, _ := protocol.NewSYNACK(syn.StreamID, protocol.SYNACKStatusOK)
		fin, _ := protocol.NewFIN(syn.StreamID)
		for _, f := range []*protocol.Frame{ack, fin} {
			if err := protocol.WriteFrame(peer, f, 1<<20); err != nil {
				t.Fatal(err)
			}
		}
		st := <-opened
		if _, err := st.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("missing FIN", err)
		}
		// First block the transport. This lets the writer coalesce PSH+FIN.
		if err := s.sendFrame(t.Context(), &protocol.Frame{Command: protocol.CmdHeartRequest, Payload: []byte("x")}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		writeBytes(t, st, 32)
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if f, err := protocol.ReadFrame(peer, 1<<20); err != nil || f.Command != protocol.CmdHeartRequest {
			t.Fatal(f, err)
		}
		synctest.Wait()
		if s.Load() != 0 || s.queue.hasPending() {
			t.Fatal("fixture did not reach final Flush")
		}
		if p.Prune() != 1 || p.Count() != 0 || stopped(s.Done()) {
			t.Fatal("session must retire but keep flushing")
		}
		if _, err := s.OpenStream(t.Context(), dst); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("reused a retiring session: %v", err)
		}
		f, err := protocol.ReadFrame(peer, 1<<20)
		if err != nil || f.Command != protocol.CmdPSH || len(f.Payload) != 32 {
			t.Fatal("lost PSH", err)
		}
		if f, err := protocol.ReadFrame(peer, 1<<20); err != nil || f.Command != protocol.CmdFIN {
			t.Fatal("lost FIN", err)
		}
		synctest.Wait()
		if !stopped(s.Done()) {
			t.Fatal("writer did not finish after Flush")
		}
	})
}

func TestPoolUDPColdGrowthAndReconnect(t *testing.T) {
	var pairs []sessionPair
	p := lifecyclePool(t, 2, 1, func(context.Context) (*Session, error) {
		pair := makePair(t, 1024, 4096)
		pairs = append(pairs, pair)
		return pair.sender, nil
	})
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
	if a.Session() == b.Session() || len(pairs) != 2 {
		t.Fatal("did not expand on demand")
	}
	if _, err := p.OpenUDP(t.Context(), dst, time.Minute); !errors.Is(err, ErrPoolAtCapacity) {
		t.Fatal("pool limit", err)
	}
	if err := pairs[0].receiver.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.Session().Done():
	case <-time.After(time.Second):
		t.Fatal("transport shutdown stalled")
	}
	c := open()
	if c.Session() == a.Session() || len(pairs) != 3 || p.Count() != 2 || p.TotalReservationCount() != 0 {
		t.Fatal("stale session, leaked slot, or unexpected dial count")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if d := open(); d.Session() != b.Session() || len(pairs) != 3 {
		t.Fatal("failed to reuse released slot")
	}
}

func TestPoolUDPBoundedDialAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("offline")
		dst := protocol.Address{Host: "127.0.0.1", Port: 53}
		calls := 0
		p := lifecyclePool(t, 1, 1, func(context.Context) (*Session, error) { calls++; return nil, failure })
		start := time.Now()
		if _, err := p.OpenUDP(t.Context(), dst, time.Minute); !errors.Is(err, failure) || calls != maxOpenAttempts || time.Since(start) != p.cfg.WaitInterval {
			t.Fatalf("unbounded retry: attempts=%d elapsed=%v error=%v", calls, time.Since(start), err)
		}
		p = lifecyclePool(t, 1, 1, func(ctx context.Context) (*Session, error) { <-ctx.Done(); return nil, ctx.Err() })
		start = time.Now()
		if _, err := p.OpenUDP(t.Context(), dst, time.Minute); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != udpAcquireTimeout {
			t.Fatalf("dial deadline not enforced: %v at %v", err, time.Since(start))
		}
		done := make(chan error, 1)
		go func() { _, err := p.OpenUDP(t.Context(), dst, time.Minute); done <- err }()
		synctest.Wait()
		if p.CreatingCount() != 1 {
			t.Fatal("dial not in progress")
		}
		start = time.Now()
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrPoolClosed) || time.Since(start) != 0 || p.CreatingCount() != 0 {
			t.Fatalf("close did not cancel dial: %v", err)
		}
	})
}

func TestPoolConcurrentSettingsAndUDPAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, peer := net.Pipe()
		defer peer.Close()
		opts := defaultSessionOptions(1 << 20)
		v := &V2Settings{StreamWindow: 65536, SessionWindow: 1 << 20, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
		opts.local, opts.peer = v, v
		s, err := newConfiguredSession(left, nil, 1<<20, 4, time.Hour, 12, opts)
		if err != nil {
			t.Fatal(err)
		}
		s.settingsConfirm = make(chan struct{})
		s.launch()
		p := singleSessionPool(t, s, 4)
		dst := protocol.Address{Host: "127.0.0.1", Port: 53}
		// No payload may be admitted on cached UDP limits, and a canceled
		// wait must leave the reservation available to another caller.
		run := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() { _, err := p.OpenUDP(ctx, dst, time.Minute); result <- err }()
			synctest.Wait()
			if s.TotalStreams() != 0 || p.TotalReservationCount() != 1 {
				t.Fatal("did not await authoritative settings")
			}
			return result
		}
		ctx, cancel := context.WithCancel(t.Context())
		abandoned := run(ctx)
		cancel()
		if err := <-abandoned; !errors.Is(err, context.Canceled) || p.TotalReservationCount() != 0 {
			t.Fatalf("reservation leak: %v", err)
		}
		result := run(t.Context())
		f, err := NewServerSettingsFrame(ServerSettings{MaxStreams: 1, ReuseLimit: 2, IdleTimeoutSeconds: 300, V2: v})
		if err != nil {
			t.Fatal(err)
		}
		var work sync.WaitGroup
		work.Go(func() {
			for range 50 {
				_, _ = p.SelectSession()
				p.Prune()
			}
		})
		if err := protocol.WriteFrame(peer, f, 1<<20); err != nil {
			t.Fatal(err)
		}
		work.Wait()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if p.TotalReservationCount() != 0 || s.CanOpenStream() || s.TotalStreams() != 1 {
			t.Fatal("corrected limit not applied")
		}
	})
}

func TestPoolRetirementBoundAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dials := 0
		p := lifecyclePool(t, 1, 1, func(context.Context) (*Session, error) {
			dials++
			left, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			return NewSession(left, 1<<20, 1, time.Hour, 1)
		})
		dst := protocol.Address{Host: "127.0.0.1", Port: 53}
		block := func() *Session {
			t.Helper()
			a, err := p.OpenUDP(t.Context(), dst, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Send(t.Context(), []byte("stalled")); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			return a.Session()
		}
		first := block()
		start := time.Now()
		if p.Prune() != 1 || stopped(first.Done()) {
			t.Fatal("did not detach blocked writer")
		}
		second := block()
		if p.Prune() != 0 || p.Count() != 1 {
			t.Fatal("unbounded detached transports")
		}
		if _, err := p.OpenUDP(t.Context(), dst, time.Minute); !errors.Is(err, context.DeadlineExceeded) || dials != 2 {
			t.Fatalf("extra dial while retirement full: %d %v", dials, err)
		}
		time.Sleep(sessionDrainGrace - time.Since(start) - time.Nanosecond)
		if stopped(first.Done()) {
			t.Fatal("cut short the first flush")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !stopped(first.Done()) || stopped(second.Done()) || p.Prune() != 1 {
			t.Fatal("retirement slot not released at deadline")
		}
		if err := p.Close(); err != nil || !stopped(second.Done()) {
			t.Fatal("pool shutdown left a retiring session", err)
		}
	})
}

func TestPoolUDPRotationNeverInterruptsTCP(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	pair.sender.mu.Lock()
	pair.sender.maxStreams = 2
	pair.sender.mu.Unlock()
	dials := 0
	p := lifecyclePool(t, 1, 2, func(context.Context) (*Session, error) {
		dials++
		if dials == 1 {
			return pair.sender, nil
		}
		return makePair(t, 1024, 4096).sender, nil
	})
	dst := protocol.Address{Host: "127.0.0.1", Port: 53}
	out, err := p.OpenStream(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	in := <-pair.incoming
	for range 3 {
		a, err := p.OpenUDP(t.Context(), dst, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if dials != 1 || p.Prune() != 0 {
			t.Fatal("premature rotation")
		}
		writeBytes(t, out, 8)
		readBytes(t, in, 8)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if p.Prune() != 0 {
		t.Fatal("UDP history should not prevent TCP reuse")
	}
	a, err := p.OpenUDP(t.Context(), dst, time.Minute)
	if err != nil || dials != 2 || a.Session() == pair.sender {
		t.Fatalf("idle UDP transport not replaced: dials=%d err=%v", dials, err)
	}
}

func TestPoolMixedConcurrentLastSlots(t *testing.T) {
	pair := makePair(t, 1024, 4096)
	s := pair.sender
	p := singleSessionPool(t, s, 4)
	m, err := NewUDPClientManager(s, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dst := protocol.Address{Host: "127.0.0.1", Port: 53}
	start := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var work sync.WaitGroup
	var held [64]io.Closer
	for i := range held {
		work.Go(func() {
			<-start
			var c io.Closer
			var err error
			switch i % 3 {
			case 0:
				c, err = s.OpenStream(ctx, dst)
			case 1:
				c, err = p.OpenUDP(ctx, dst, time.Minute)
			case 2:
				c, err = m.OpenClient(ctx, dst)
			}
			if err == nil {
				held[i] = c
				return
			}
			if !errors.Is(err, ErrSessionCapacity) && !errors.Is(err, ErrPoolAtCapacity) {
				t.Error(err)
			}
		})
	}
	close(start)
	work.Wait()
	if s.Load()+m.Count() != 4 || s.TotalStreams() != 4 || p.TotalReservationCount() != 0 {
		t.Fatalf("over- or under-allocation: TCP=%d UDP=%d total=%d reserved=%d", s.Load(), m.Count(), s.TotalStreams(), p.TotalReservationCount())
	}
	for _, c := range held {
		if c != nil {
			work.Go(func() { _ = c.Close(); p.Prune() })
		}
	}
	work.Wait()
	if s.Load()+m.Count() != 0 || !s.CanOpenStream() || p.Count() != 1 {
		t.Fatal("leaked or retired a reusable slot")
	}
}
