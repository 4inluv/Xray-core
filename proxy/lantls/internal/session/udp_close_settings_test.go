package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func closeTestSettings() ServerSettings {
	cfg := DefaultServerSettings()
	cfg.V2 = &V2Settings{StreamWindow: 256 << 10, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	cfg.UDPClose = true
	return cfg
}

func TestUDPCloseStrictSettings(t *testing.T) {
	cfg := closeTestSettings()
	for _, tc := range []struct {
		version       byte
		firstV2, want bool
	}{
		{1, false, false}, {2, false, false}, {2, true, false}, {3, false, false}, {3, true, true},
	} {
		first := ClientSettings{ClientName: "test", MaxVersion: tc.version}
		if tc.firstV2 {
			first.V2 = cfg.V2
		}
		data, err := MarshalClientSettings(first)
		if err != nil {
			t.Fatal(err)
		}
		// v2 rejects unknown fields. Preserve the original declaration exactly.
		var oldOffer struct {
			ClientName string      `json:"client_name"`
			MaxVersion byte        `json:"max_version"`
			V2         *V2Settings `json:"v2"`
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&oldOffer); err != nil || oldOffer.MaxVersion != tc.version {
			t.Fatalf("old server rejected offer: %s %v", data, err)
		}
		if version, err := NegotiateProtocolVersion(oldOffer.MaxVersion, 1, 2); err != nil || version != min(tc.version, 2) {
			t.Fatalf("legacy version %d %v", version, err)
		}
		got, err := NegotiateServerSettings(cfg, first)
		if err != nil || got.UDPClose != tc.want {
			t.Fatalf("%+v: %+v %v", tc, got, err)
		}
		data, err = MarshalServerSettings(got)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("udp_close")) != tc.want {
			t.Fatalf("bad extension: %s", data)
		}
		if tc.want {
			continue
		}
		var oldReply struct {
			Idle  uint32      `json:"idle_timeout_seconds"`
			Max   uint32      `json:"max_streams"`
			Reuse uint32      `json:"reuse_limit"`
			V2    *V2Settings `json:"v2"`
		}
		d = json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&oldReply); err != nil || (oldReply.V2 == nil) != (tc.version == 1) {
			t.Fatalf("old client rejected settings: %s %v", data, err)
		}
	}
	cfg.V2 = nil
	if !errors.Is(cfg.Validate(), ErrInvalidServerSettings) {
		t.Fatal("extension accepted without v2 settings")
	}
}

func TestUDPCloseTLSNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		enabled, legacy, seed, want bool
	}{
		{"fresh", true, false, false, true},
		{"two-step", true, true, false, false},
		{"cached-disabled", true, false, true, true},
		{"cached-enabled", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newNegotiationFixtureWithUDP(t, tc.enabled)
			fx.clientCfg.Session.Pool.MaxSessions = 1
			c, err := NewClient(fx.clientCfg, fx.clientTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tc.legacy {
				c.recordLegacyServer()
			}
			if tc.seed {
				seed := closeTestSettings()
				seed.UDPClose = !tc.want
				c.recordNegotiation(seed)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p, err := c.StartPool(ctx)
			if err != nil {
				t.Fatal(err)
			}
			echoRoundTrip(t, p)
			s, err := p.SelectSession()
			if err != nil {
				t.Fatal(err)
			}
			if s.udpCloseEnabled(udpRoleClient) != tc.want {
				t.Fatalf("unexpected role %d", s.udpCloseRole.Load())
			}
			if tc.want {
				if _, err := NewUDPServerManager(s, time.Minute); err == nil {
					t.Fatal("wrong manager role accepted")
				}
			}
			// Unused IDs still finish without creating an outbound socket.
			a, err := p.OpenUDP(ctx, protocol.Address{Host: "127.0.0.1", Port: 1}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			for {
				s.mu.Lock()
				pending, failed := len(s.udpWaiting), s.udpUnconfirmed
				s.mu.Unlock()
				if failed != 0 {
					t.Fatal("close not confirmed")
				}
				if pending == 0 {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("ACK did not arrive")
				case <-time.After(time.Millisecond):
				}
			}
			echoRoundTrip(t, p)
		})
	}
}

func TestUDPCloseWaitForFreshConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		s, err := newConfiguredSession(a, nil, 1<<20, 2, time.Minute, 64, defaultSessionOptions(1<<20))
		if err != nil {
			t.Fatal(err)
		}
		s.settingsConfirm = make(chan struct{})
		s.udpCloseOffered = true
		s.launch()
		defer s.Close()
		m, err := NewUDPClientManager(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ready := make(chan error, 1)
		go func() {
			u, err := m.OpenClient(t.Context(), protocol.Address{Host: "127.0.0.1", Port: 1})
			if err == nil {
				err = u.Close()
			}
			ready <- err
		}()
		synctest.Wait()
		if len(ready) != 0 || m.Count() != 0 || s.udpCloseRole.Load() != 0 {
			t.Fatal("opened UDP before authoritative settings")
		}
		cfg := closeTestSettings()
		send := func() {
			t.Helper()
			f, err := NewServerSettingsFrame(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := protocol.WriteFrame(b, f, 1<<20); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		cfg.UDPClose = false
		send()
		if err := <-ready; err != nil {
			t.Fatal(err)
		}
		cfg.UDPClose = true
		send() // a repeated SETTINGS cannot upgrade a running transport
		if s.udpCloseRole.Load() != 0 || !s.Healthy() {
			t.Fatal("stale settings changed a confirmed session")
		}
		if err := b.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadFrame(b, 1<<20); err == nil {
			t.Fatal("sent UDP_CLOSE to a peer that did not confirm it")
		}
	})
}

// Keep one real TCP stream open for every iteration. The server allows
// only two logical streams, one UDP socket and a 60-second UDP idle time.
// The whole test must complete before one idle timeout can elapse.
func TestUDPCloseTLSContinuousTCP(t *testing.T) {
	fx := newNegotiationFixtureWithUDP(t, true)
	fx.clientCfg.Session.Pool.MaxSessions = 1
	c, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	p, err := c.StartPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.SelectSession()
	if err != nil {
		t.Fatal(err)
	}
	// A cold dial starts from provisional parameters (settings
	// pipelining); the authoritative values land with the
	// server settings correction, which closes the confirmation
	// channel after applying them.
	if s.settingsConfirm != nil {
		select {
		case <-s.settingsConfirm:
		case <-time.After(5 * time.Second):
			t.Fatal("settings confirmation did not arrive")
		}
	}
	if !s.udpCloseEnabled(udpRoleClient) || s.maxStreams != 2 {
		t.Fatal("wrong negotiated session")
	}
	tcp, err := p.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	deadline, _ := ctx.Deadline()
	if err := sock.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	dst := protocol.Address{Host: "127.0.0.1", Port: uint16(sock.LocalAddr().(*net.UDPAddr).Port)}
	for i := 0; i < 12; i++ {
		a, err := p.OpenUDP(ctx, dst, time.Minute)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if a.Session() != s || a.StreamID() != uint32(3+2*i) || p.Count() != 1 {
			t.Fatal("rotated transport or ID reuse")
		}
		payload := []byte{byte(i), 0xff}
		if err := a.Send(ctx, payload); err != nil {
			t.Fatal(err)
		}
		var buf [16]byte
		n, from, err := sock.ReadFromUDP(buf[:])
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("send %d: %x %v", i, buf[:n], err)
		}
		if _, err := sock.WriteToUDP(buf[:n], from); err != nil {
			t.Fatal(err)
		}
		if got, err := a.Receive(ctx); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("reply %d: %x %v", i, got, err)
		}
		if _, err := p.OpenUDP(ctx, dst, time.Minute); !errors.Is(err, ErrPoolAtCapacity) {
			t.Fatal("admission at true capacity", err)
		}
		if _, err := tcp.WriteContext(ctx, payload); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(tcp, buf[:len(payload)]); err != nil || !bytes.Equal(buf[:len(payload)], payload) {
			t.Fatal("TCP interrupted", err)
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
