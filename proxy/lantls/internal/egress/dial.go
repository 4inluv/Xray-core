// Package egress applies the server policy only to peer-selected targets.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

var ErrDenied = errors.New("server egress denied")

type policyKey struct{}
type policy struct {
	allow    []netip.Prefix
	counters *metrics.Counters
	// asyncDial marks a dial admitted on the two-phase
	// (async open) establishment path. Only marked dials count
	// toward the async_dials_active gauge; synchronous-fallback
	// TCP dials and UDP association dials run unmarked (rework
	// round 2: the gauge previously counted every egress dial,
	// whatever path admitted it).
	asyncDial bool
}

// WithPolicy scopes both transports to the authenticated server session.
func WithPolicy(ctx context.Context, allow []netip.Prefix, counters *metrics.Counters) context.Context {
	return context.WithValue(ctx, policyKey{}, policy{allow: slices.Clone(allow), counters: counters})
}

// MarkAsyncDial returns ctx with the egress policy's
// async-dial mark set, preserving the policy installed by
// WithPolicy. The session layer marks the handler context of
// streams admitted on the two-phase path, so DialContext can
// scope the async_dials_active gauge to dials that are
// actually part of an async establishment.
func MarkAsyncDial(ctx context.Context) context.Context {
	p, _ := ctx.Value(policyKey{}).(policy)
	p.asyncDial = true
	return context.WithValue(ctx, policyKey{}, p)
}

var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // Includes 100.100.100.200.
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func (p policy) permits(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	for _, prefix := range p.allow {
		if prefix.Contains(ip) {
			return true
		}
	}
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// DialContext includes DNS and all address attempts in the same timeout.
func DialContext(ctx context.Context, d *net.Dialer, network string, target protocol.Address) (net.Conn, error) {
	// Count the dial for its whole lifetime — but only when
	// the admitting path marked it as an async establishment
	// (see MarkAsyncDial): async_dials_active is the number of
	// two-phase pending dials in flight, not a count of all
	// egress dials.
	p, _ := ctx.Value(policyKey{}).(policy)
	if p.asyncDial {
		p.counters.AddAsyncDials(1)
		defer p.counters.AddAsyncDials(-1)
	}

	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return dial(ctx, network, target, resolver.LookupNetIP, d.DialContext)
}

func dial(ctx context.Context, network string, target protocol.Address,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	connect func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	p, _ := ctx.Value(policyKey{}).(policy)
	ip, err := netip.ParseAddr(target.Host)
	ips := []netip.Addr{ip}
	if err != nil {
		ips, err = lookup(ctx, "ip", target.Host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no destination addresses")
	}
	// Check every A/AAAA answer before trying even the first address.
	for _, ip := range ips {
		if !p.permits(ip) {
			p.counters.IncEgressDenied()
			return nil, fmt.Errorf("%w: %s resolves to %s", ErrDenied, target.Host, ip)
		}
	}
	for i, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Dial a numeric address only. Never re-resolve the hostname.
		address := netip.AddrPortFrom(ip.Unmap(), target.Port).String()
		attempt := ctx
		var cancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); ok && i+1 < len(ips) {
			attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		}
		var conn net.Conn
		conn, err = connect(attempt, network, address)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
