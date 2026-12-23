package session

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func drainPair(t *testing.T) sessionPair {
	t.Helper()
	a, b := net.Pipe()
	client, err := NewSession(a, 1<<20, 16, time.Hour, 64)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewSession(b, 1<<20, 16, time.Minute, 64)
	if err != nil {
		t.Fatal(err)
	}
	incoming := make(chan *Stream, 2)
	if err := server.SetIncomingStreamHandler(func(_ context.Context, st *Stream, _ protocol.Address) error {
		incoming <- st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return sessionPair{client, server, incoming}
}

func TestExpiryDrainPreservesDataAndFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := drainPair(t)
		out, in := p.open(t)
		mgr, err := NewUDPServerManager(p.receiver, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := mgr.createServerAssociation(99, protocol.Address{Host: "127.0.0.1", Port: 53}); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("server UDP: %v", err)
		}
		if p.receiver.Healthy() || p.receiver.CanOpenStream() || stopped(p.receiver.Done()) {
			t.Fatal("bad drain state")
		}
		dst := protocol.Address{Host: "example.org", Port: 443}
		if _, err := p.receiver.OpenStream(t.Context(), dst); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("local open: %v", err)
		}
		if _, err := p.sender.OpenStream(t.Context(), dst); !errors.Is(err, ErrIncomingRejected) {
			t.Fatalf("remote SYN: %v", err)
		}
		writeBytes(t, out, 50)
		readBytes(t, in, 50)
		if err := out.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := in.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("first FIN: %v", err)
		}
		writeBytes(t, in, 64)
		if err := in.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		readBytes(t, out, 64)
		if _, err := out.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("last FIN: %v", err)
		}
		synctest.Wait()
		if !stopped(p.receiver.Done()) {
			t.Fatal("waited after final FIN")
		}
	})
}

func TestExpiryDrainAbsoluteDeadlineAndPrune(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := drainPair(t)
		out, in := p.open(t)
		cfg := DefaultSessionPoolConfig()
		cfg.MinWarmSessions = 1
		cfg.MaxSessions = 1
		cfg.CheckInterval = time.Hour
		pool, err := NewSessionPool(t.Context(), func(context.Context) (*Session, error) { return p.receiver, nil }, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		if err := pool.Warmup(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if pool.Prune() != 1 || pool.Count() != 0 {
			t.Fatal("expired session retained")
		}
		time.Sleep(30*time.Second - time.Nanosecond)
		writeBytes(t, out, 1)
		readBytes(t, in, 1)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !stopped(p.receiver.Done()) || !errors.Is(p.receiver.terminalErr, ErrSessionExpired) {
			t.Fatal("activity extended hard deadline")
		}
	})
}

func TestExpiryDrainUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := drainPair(t)
		m, err := NewUDPClientManager(p.receiver, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		dst := protocol.Address{Host: "example.org", Port: 53}
		a, err := m.OpenClient(t.Context(), dst)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if stopped(p.receiver.Done()) {
			t.Fatal("live association aborted")
		}
		if _, err := m.OpenClient(t.Context(), dst); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("new association: %v", err)
		}
		if err := a.Send(t.Context(), []byte("ok")); err != nil {
			t.Fatal(err)
		}
		a.Close()
		synctest.Wait()
		if !stopped(p.receiver.Done()) {
			t.Fatal("last association did not finish drain")
		}
	})
}
