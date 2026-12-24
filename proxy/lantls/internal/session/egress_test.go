package session

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/egress"
	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestServerUDPEgress(t *testing.T) {
	c := new(metrics.Counters)
	target := protocol.Address{Host: "127.0.0.1", Port: 53}
	for _, allow := range [][]netip.Prefix{nil, {netip.MustParsePrefix("127.0.0.1/32")}} {
		s := &Session{ctx: egress.WithPolicy(t.Context(), allow, c), createdAt: time.Now(), maxLifetime: time.Minute, maxStreams: 2, counters: c}
		m, err := NewUDPServerManager(s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		_, err = m.createServerAssociation(1, target)
		if allow == nil && (!errors.Is(err, egress.ErrDenied) || m.Count() != 0) || allow != nil && err != nil {
			t.Fatalf("allow=%v: %v", allow, err)
		}
		m.Close()
	}
	if c.Snapshot().EgressDenied != 1 {
		t.Fatal("wrong denial count")
	}
}
