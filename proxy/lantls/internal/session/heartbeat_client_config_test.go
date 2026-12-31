package session

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
)

// TestHeartbeatParamsResolution verifies that the per-side
// configuration converts into controller parameters verbatim,
// and that absent values resolve to the compiled defaults that
// were in effect before the plumbing existed.
func TestHeartbeatParamsResolution(t *testing.T) {
	server := serverHeartbeatParams(config.SessionConfig{
		HeartbeatMinSeconds: 7,
		HeartbeatMaxSeconds: 13,
		HeartbeatMissLimit:  2,
	}).resolve()

	if server.minInterval != 7*time.Second ||
		server.maxInterval != 13*time.Second ||
		server.timeout != DefaultHeartbeatTimeout ||
		server.missLimit != 2 {
		t.Fatalf("server params = %+v, want 7s/13s/%v/2", server, DefaultHeartbeatTimeout)
	}

	client := clientHeartbeatParams(config.ClientSessionConfig{
		HeartbeatMinSeconds: 7,
		HeartbeatMaxSeconds: 13,
		HeartbeatMissLimit:  2,
	}).resolve()

	if client != server {
		t.Fatalf("client params = %+v, want %+v", client, server)
	}

	absent := clientHeartbeatParams(config.ClientSessionConfig{}).resolve()

	if absent.minInterval != DefaultHeartbeatMin ||
		absent.maxInterval != DefaultHeartbeatMax ||
		absent.timeout != DefaultHeartbeatTimeout ||
		absent.missLimit != 0 {
		t.Fatalf(
			"absent client params = %+v, want defaults %v/%v/%v with miss limit unset",
			absent, DefaultHeartbeatMin, DefaultHeartbeatMax, DefaultHeartbeatTimeout,
		)
	}
}

// TestClientHeartbeatConfigDrivesSession verifies that the
// client session heartbeat keys reach the heartbeat controller
// of a live pooled session: with 7s/13s and miss limit 2
// configured, the controller of the client's session carries
// exactly those values instead of the compiled 30s/90s/3.
func TestClientHeartbeatConfigDrivesSession(t *testing.T) {
	fx := newHeartbeatFixture(t, config.SessionConfig{
		IdleTimeoutSeconds:  300,
		MaxLifetimeSeconds:  21600,
		ReuseLimit:          512,
		HeartbeatMinSeconds: 30,
		HeartbeatMaxSeconds: 90,
		HeartbeatMissLimit:  3,
	})

	fx.clientCfg.Session = config.ClientSessionConfig{
		HeartbeatMinSeconds: 7,
		HeartbeatMaxSeconds: 13,
		HeartbeatMissLimit:  2,
	}

	client, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := client.StartPool(ctx)
	if err != nil {
		t.Fatalf("start pool: %v", err)
	}

	sess, err := pool.SelectSession()
	if err != nil {
		t.Fatalf("select session: %v", err)
	}

	hb := sess.heartbeat.Load()
	if hb == nil {
		t.Fatal("session has no heartbeat controller")
	}

	if hb.minInterval != 7*time.Second || hb.maxInterval != 13*time.Second {
		t.Fatalf(
			"client heartbeat interval = [%v, %v], want [7s, 13s] from configuration",
			hb.minInterval, hb.maxInterval,
		)
	}

	if got := hb.MissLimit(); got != 2 {
		t.Fatalf("client heartbeat miss limit = %d, want 2 from configuration", got)
	}
}
