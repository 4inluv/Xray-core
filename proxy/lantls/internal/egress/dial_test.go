package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestDefaultDeny(t *testing.T) {
	var p policy
	for _, host := range []string{"127.0.0.2", "::1", "10.0.0.1", "172.31.255.255", "192.168.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16", "fc00::1", "fe80::1", "ff02::1", "224.1.2.3", "0.0.0.0", "::", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe"} {
		if p.permits(netip.MustParseAddr(host)) {
			t.Errorf("allowed %s", host)
		}
	}
	p.allow = []netip.Prefix{netip.MustParsePrefix("10.1.2.3/32")}
	if !p.permits(netip.MustParseAddr("::ffff:10.1.2.3")) || p.permits(netip.MustParseAddr("10.1.2.4")) {
		t.Fatal("CIDR exception")
	}
}

func TestCheckAllThenPin(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		c := new(metrics.Counters)
		ctx := WithPolicy(t.Context(), nil, c)
		target := protocol.Address{Host: "example.org", Port: 53}
		ips := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("::ffff:169.254.169.254")}
		lookups, calls := 0, 0
		lookup := func(_ context.Context, n, host string) ([]netip.Addr, error) {
			lookups++
			if n != "ip" || host != target.Host {
				t.Fatal("wrong lookup")
			}
			return ips, nil
		}
		sentinel := errors.New("dial failed")
		connect := func(_ context.Context, n, addr string) (net.Conn, error) {
			calls++
			if n != network || addr != "1.1.1.1:53" {
				t.Fatalf("unvalidated dial %s", addr)
			}
			return nil, sentinel
		}
		if _, err := dial(ctx, network, target, lookup, connect); !errors.Is(err, ErrDenied) || calls != 0 || c.Snapshot().EgressDenied != 1 {
			t.Fatalf("mixed answers: %v", err)
		}
		ips = ips[:1]
		if _, err := dial(ctx, network, target, lookup, connect); !errors.Is(err, sentinel) || calls != 1 || lookups != 2 {
			t.Fatalf("pinning: %v %d %d", err, calls, lookups)
		}
		ips = nil
		if _, err := dial(ctx, network, target, lookup, connect); err == nil || calls != 1 {
			t.Fatal("empty answer dialed")
		}
	}
}
