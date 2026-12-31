// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/mirror_parity_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"net/netip"
	"strings"
	"testing"
)

// This file is part of the mirrored configuration core: it is
// synced verbatim to the xray repository (see
// scripts/sync-xray-mirror.sh in the main repository) and runs
// in both repositories. It pins the validation points that had
// silently forked between the two copies before the P1
// consolidation — server heartbeat miss limit, egress_allow
// CIDR checks, the client local-listen loopback rule, the
// device ID range, and the unified pool defaults — so the same
// configuration cases must produce the same accept/reject
// verdicts on both sides.

// TestMirrorParityServerHeartbeatMissLimit covers the
// session.heartbeat_miss_limit range check the xray mirror's
// validate.go was missing.
func TestMirrorParityServerHeartbeatMissLimit(t *testing.T) {
	cases := []struct {
		miss    int
		wantErr bool
	}{
		{0, false},
		{3, false},
		{100, false},
		{101, true},
		{-1, true},
	}

	for _, tc := range cases {
		cfg := productionServerConfig()
		cfg.Session.HeartbeatMissLimit = tc.miss

		err := ValidateServer(cfg)
		if tc.wantErr && err == nil {
			t.Fatalf("miss_limit %d: ValidateServer succeeded, want error", tc.miss)
		}
		if tc.wantErr && !strings.Contains(err.Error(), "heartbeat_miss_limit") {
			t.Fatalf("miss_limit %d: error does not name the key: %v", tc.miss, err)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("miss_limit %d: ValidateServer: %v", tc.miss, err)
		}
	}
}

// TestMirrorParityServerEgressAllow covers the egress_allow
// canonical-CIDR check the xray mirror's validate.go was
// missing.
func TestMirrorParityServerEgressAllow(t *testing.T) {
	cases := []struct {
		name    string
		prefix  string
		wantErr bool
	}{
		{"canonical v4", "10.0.0.0/8", false},
		{"canonical v6", "fd00::/64", false},
		{"host bits set", "10.0.0.1/8", true},
		{"ipv4-in-ipv6", "::ffff:10.0.0.1/128", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := productionServerConfig()
			cfg.EgressAllow = []netip.Prefix{netip.MustParsePrefix(tc.prefix)}

			err := ValidateServer(cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: ValidateServer succeeded, want error", tc.prefix)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "egress_allow") {
				t.Fatalf("%s: error does not name egress_allow: %v", tc.prefix, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: ValidateServer: %v", tc.prefix, err)
			}
		})
	}
}

// TestMirrorParityDeviceIDRange pins the device ID contract —
// 0..15 inclusive on both the server device table and the
// client device — that the xray adapter previously narrowed
// to >0.
func TestMirrorParityDeviceIDRange(t *testing.T) {
	for _, id := range []int{MinDeviceID, 1, MaxDeviceID} {
		cfg := productionServerConfig()
		cfg.Devices[0].ID = id
		if err := ValidateServer(cfg); err != nil {
			t.Fatalf("server device ID %d: %v", id, err)
		}

		ccfg := validClientConfig()
		ccfg.Device.ID = id
		if err := ValidateClient(ccfg); err != nil {
			t.Fatalf("client device ID %d: %v", id, err)
		}
	}

	for _, id := range []int{-1, MaxDeviceID + 1} {
		cfg := productionServerConfig()
		cfg.Devices[0].ID = id
		if err := ValidateServer(cfg); err == nil {
			t.Fatalf("server device ID %d accepted", id)
		}

		ccfg := validClientConfig()
		ccfg.Device.ID = id
		if err := ValidateClient(ccfg); err == nil {
			t.Fatalf("client device ID %d accepted", id)
		}
	}
}

// TestMirrorParityClientLocalListen covers the local.listen
// loopback rule (validateLocalListen) that the xray mirror's
// ValidateClient was missing, exercised through the public
// validation entry point.
func TestMirrorParityClientLocalListen(t *testing.T) {
	cfg := validClientConfig()
	cfg.Local.Listen = "192.168.1.3:1080"
	if err := ValidateClient(cfg); err == nil {
		t.Fatal("non-loopback local.listen accepted without opt-in")
	}

	cfg.Local.AllowNonLoopbackListen = true
	if err := ValidateClient(cfg); err != nil {
		t.Fatalf("non-loopback local.listen with opt-in: %v", err)
	}

	cfg = validClientConfig()
	if err := ValidateClient(cfg); err != nil {
		t.Fatalf("loopback local.listen: %v", err)
	}
}

// TestMirrorParityClientHeartbeatMissLimit covers the client
// session heartbeat miss limit through ValidateClient.
func TestMirrorParityClientHeartbeatMissLimit(t *testing.T) {
	cfg := validClientConfig()
	cfg.Session.HeartbeatMissLimit = 100
	if err := ValidateClient(cfg); err != nil {
		t.Fatalf("miss_limit 100: %v", err)
	}

	cfg.Session.HeartbeatMissLimit = 101
	if err := ValidateClient(cfg); err == nil {
		t.Fatal("miss_limit 101 accepted")
	}
}

// TestMirrorParityPoolDefaults pins the unified pool defaults
// (P1): one definition in this package, filled by
// ApplyV2Defaults, with explicit values never rewritten.
func TestMirrorParityPoolDefaults(t *testing.T) {
	cfg := validClientConfig()
	cfg.SessionPool = SessionPoolConfig{}
	if err := cfg.ApplyV2Defaults(); err != nil {
		t.Fatalf("ApplyV2Defaults: %v", err)
	}

	want := SessionPoolConfig{
		MinSessions:          DefaultPoolMinSessions,
		MaxSessions:          DefaultPoolMaxSessions,
		MaxStreamsPerSession: DefaultPoolMaxStreamsPerSession,
		Prewarm:              DefaultPoolPrewarm,
	}
	if cfg.SessionPool != want {
		t.Fatalf("zero pool filled to %+v, want %+v", cfg.SessionPool, want)
	}
	if want.MinSessions != 4 || want.MaxSessions != 4 ||
		want.MaxStreamsPerSession != 64 || want.Prewarm {
		t.Fatalf("unified pool defaults drifted: %+v", want)
	}

	explicit := SessionPoolConfig{
		MinSessions:          2,
		MaxSessions:          3,
		MaxStreamsPerSession: 7,
		Prewarm:              true,
	}
	cfg.SessionPool = explicit
	if err := cfg.ApplyV2Defaults(); err != nil {
		t.Fatalf("ApplyV2Defaults: %v", err)
	}
	if cfg.SessionPool != explicit {
		t.Fatalf("explicit pool rewritten to %+v, want %+v", cfg.SessionPool, explicit)
	}

	cfg.SessionPool = SessionPoolConfig{MaxSessions: 2}
	if err := cfg.ApplyV2Defaults(); err != nil {
		t.Fatalf("ApplyV2Defaults: %v", err)
	}
	if cfg.SessionPool.MinSessions != 2 {
		t.Fatalf("min sessions = %d, want min(default, max) = 2", cfg.SessionPool.MinSessions)
	}
}
