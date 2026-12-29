package egress

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// TestDialGaugeSettlesAtZero verifies the async dial gauge
// is balanced and correctly scoped (rework round 2): dials
// marked as async establishments (MarkAsyncDial) move the
// gauge and every one of them — successful, refused, or
// expired — returns it to zero; unmarked dials (the
// synchronous fallback and UDP paths) never touch it.
// (Observing the gauge mid-flight needs a target that stays
// silent without being instantly rejected, which this
// sandbox's egress does not provide; the in-flight reading
// is taken on the isolated US rig during the rework
// precheck's slow-dial cells, against the production
// counters path.)
func TestDialGaugeSettlesAtZero(t *testing.T) {
	counters := &metrics.Counters{}
	ctx := MarkAsyncDial(WithPolicy(context.Background(), []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}, counters))

	// A listener that accepts and immediately closes: dials
	// complete successfully.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	for _, ch := range portText {
		port = port*10 + uint16(ch-'0')
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := DialContext(ctx, &net.Dialer{}, "tcp4", protocol.Address{Host: "127.0.0.1", Port: port})
			if err == nil {
				_ = conn.Close()
			}
		}()
	}
	// Concurrent failing dials (nothing listens on port 1 of
	// the discard range on this host; refusal is immediate,
	// which still exercises the decrement path).
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
			defer cancel()
			_, _ = DialContext(dialCtx, &net.Dialer{}, "tcp4", protocol.Address{Host: "192.0.2.1", Port: 81})
		}()
	}
	wg.Wait()

	if got := counters.Snapshot().AsyncDialsActive; got != 0 {
		t.Fatalf("dials gauge = %d after all dials ended, want 0", got)
	}

	// Unmarked dials must not move the gauge at all: it counts
	// async pending dials only, not all egress dials.
	plain := WithPolicy(context.Background(), []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}, counters)
	conn, err := DialContext(plain, &net.Dialer{Timeout: 5 * time.Second}, "tcp4", protocol.Address{Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatalf("unmarked dial: %v", err)
	}
	_ = conn.Close()
	if got := counters.Snapshot().AsyncDialsActive; got != 0 {
		t.Fatalf("dials gauge = %d after an unmarked dial, want 0 (async-only scope)", got)
	}
}
