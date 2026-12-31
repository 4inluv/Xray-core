// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/schema_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This file is part of the mirrored configuration core: it is
// synced verbatim to the xray repository (see
// scripts/sync-xray-mirror.sh in the main repository) and runs
// in both repositories. It pins the schema-version-1 contract:
// legacy files are rejected, dead keys do not exist, the
// open-mode enum reproduces the old tri-state semantics, the
// cross-key constraints hold at their boundaries, and
// diagnostics carry ID / path / value / source / fix.

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// legacyServerJSON is the pre-P2 (schema-less) server example,
// verbatim in structure. The new loader must refuse it.
const legacyServerJSON = `{
  "deployment_id": "jp",
  "devices": [{"enabled": true, "id": 1, "name": "pc", "public_key_file": "./keys/device_1_public.pem"}],
  "fallback": {"address": "127.0.0.1:8443", "enabled": true},
  "listen": "127.0.0.1:54331",
  "logging": {"counters_only": true, "level": "info", "summary_interval_seconds": 0},
  "master_secret_file": "./keys/master_secret.b64",
  "network": {"dial_timeout_seconds": 10, "handshake_timeout_seconds": 10, "tcp_keepalive_seconds": 60},
  "padding": {"chaff_size": 64, "idle_max_seconds": 20, "idle_min_seconds": 8, "max_overhead_percent": 25, "mode": "sustained"},
  "protocol": {"async_open": true, "optimistic_open": true, "max_streams_per_session": 64},
  "relay_buffer_size": 262144,
  "session": {"heartbeat_max_seconds": 90, "heartbeat_min_seconds": 30, "reuse_limit": 2048},
  "tls": {"cert_file": "./certs/server.crt", "key_file": "./certs/server.key", "min_version": "1.3", "max_version": "1.3"}
}`

// legacyClientJSON is the pre-P2 client example.
const legacyClientJSON = `{
  "deployment_id": "jp",
  "device": {"id": 1, "private_key_file": "./keys/device_1_private.pem"},
  "local": {"listen": "127.0.0.1:1080", "protocol": "socks5"},
  "logging": {"counters_only": true, "level": "info"},
  "master_secret_file": "./keys/master_secret.b64",
  "network": {"dial_timeout_seconds": 10, "handshake_timeout_seconds": 10, "tcp_keepalive_seconds": 60},
  "server": "example.com:443",
  "session_pool": {"max_sessions": 4, "max_streams_per_session": 64, "min_sessions": 2, "prewarm": true},
  "tls": {"enabled": true, "min_version": "1.3", "max_version": "1.3", "server_name": "example.com"}
}`

// TestLegacySchemaRejected is the hard-cutover evidence: a
// legacy file (no config_version, old key layout) is refused
// by the new loaders, with the version gate naming itself.
func TestLegacySchemaRejected(t *testing.T) {
	_, err := LoadServer(writeTempConfig(t, legacyServerJSON))
	if err == nil {
		t.Fatal("legacy server configuration accepted")
	}
	if !strings.Contains(err.Error(), "config_version") {
		t.Fatalf("legacy rejection does not name config_version: %v", err)
	}

	_, err = LoadClient(writeTempConfig(t, legacyClientJSON))
	if err == nil {
		t.Fatal("legacy client configuration accepted")
	}
	if !strings.Contains(err.Error(), "config_version") {
		t.Fatalf("legacy rejection does not name config_version: %v", err)
	}

	// A wrong explicit version is refused by the same gate.
	wrong := strings.Replace(legacyServerJSON, "{", `{"config_version": 99,`, 1)
	_, err = LoadServer(writeTempConfig(t, wrong))
	if err == nil || !strings.Contains(err.Error(), "[config_version.unsupported]") {
		t.Fatalf("config_version 99: %v", err)
	}
}

// TestDeadKeysDoNotExist pins the dead-key dispositions: keys
// that had no consumer (or no meaning for the role) are not
// in the new schema at all, so the strict decoder refuses
// them as unknown fields.
func TestDeadKeysDoNotExist(t *testing.T) {
	base := `{
	  "config_version": 1,
	  "listen": {"address": "127.0.0.1:54331"},
	  "identity": {"master_secret_file": "./keys/master.b64", "devices": [{"id": 1, "name": "pc", "public_key_file": "./keys/pub.pem", "enabled": true}]},
	  "transport": {"tls": {"cert_file": "./certs/server.crt", "key_file": "./certs/server.key"},
	    "network": {"dial_timeout_seconds": 10, "handshake_timeout_seconds": 10}},
	  "session": {"max_lifetime_seconds": 3600}
	}`

	cases := []struct {
		name   string
		mutate func(string) string
	}{
		{"logging group", func(s string) string {
			return strings.Replace(s, `"session":`, `"logging": {"level": "info", "counters_only": true}, "session":`, 1)
		}},
		{"network read timeout", func(s string) string {
			return strings.Replace(s, `"dial_timeout_seconds": 10`, `"dial_timeout_seconds": 10, "read_timeout_seconds": 5`, 1)
		}},
		{"network write timeout", func(s string) string {
			return strings.Replace(s, `"dial_timeout_seconds": 10`, `"dial_timeout_seconds": 10, "write_timeout_seconds": 5`, 1)
		}},
		{"server tls server_name", func(s string) string {
			return strings.Replace(s, `"cert_file"`, `"server_name": "example.com", "cert_file"`, 1)
		}},
		{"server tls fingerprint", func(s string) string {
			return strings.Replace(s, `"cert_file"`, `"fingerprint": "chrome", "cert_file"`, 1)
		}},
		{"old protocol group", func(s string) string {
			return strings.Replace(s, `"session":`, `"protocol": {"max_streams_per_session": 64}, "session":`, 1)
		}},
		{"old session reuse_limit", func(s string) string {
			return strings.Replace(s, `"max_lifetime_seconds": 3600`, `"max_lifetime_seconds": 3600, "reuse_limit": 2048`, 1)
		}},
	}
	for _, tc := range cases {
		t.Run("server/"+tc.name, func(t *testing.T) {
			_, err := LoadServer(writeTempConfig(t, tc.mutate(base)))
			if err == nil {
				t.Fatalf("dead key accepted")
			}
			if !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("rejection is not the strict decoder's: %v", err)
			}
		})
	}

	clientBase := `{
	  "config_version": 1,
	  "server": {"address": "example.com:443"},
	  "identity": {"master_secret_file": "./keys/master.b64", "device": {"id": 1, "private_key_file": "./keys/priv.pem"}},
	  "transport": {"tls": {"enabled": true, "server_name": "example.com"},
	    "network": {"dial_timeout_seconds": 10, "handshake_timeout_seconds": 10}},
	  "listen": {"address": "127.0.0.1:1080"}
	}`
	clientCases := []struct {
		name   string
		mutate func(string) string
	}{
		{"client tls cert_file", func(s string) string {
			return strings.Replace(s, `"server_name"`, `"cert_file": "./c.crt", "server_name"`, 1)
		}},
		{"client protocol group", func(s string) string {
			return strings.Replace(s, `"listen":`, `"protocol": {"async_open": true}, "listen":`, 1)
		}},
		{"client session_pool group", func(s string) string {
			return strings.Replace(s, `"listen":`, `"session_pool": {"min_sessions": 2}, "listen":`, 1)
		}},
		{"client logging summary", func(s string) string {
			return strings.Replace(s, `"listen":`, `"logging": {"summary_interval_seconds": 600}, "listen":`, 1)
		}},
	}
	for _, tc := range clientCases {
		t.Run("client/"+tc.name, func(t *testing.T) {
			_, err := LoadClient(writeTempConfig(t, tc.mutate(clientBase)))
			if err == nil {
				t.Fatalf("dead key accepted")
			}
			if !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("rejection is not the strict decoder's: %v", err)
			}
		})
	}
}

// TestOpenModeSemantics pins the enum against the old
// tri-state pair's effective behaviour. The old pair
// (async_open, optimistic_open) normalised at the
// construction point to exactly three effective states —
// optimistic only ever took effect together with async — and
// the enum names those three states.
func TestOpenModeSemantics(t *testing.T) {
	// Old effective semantics, restated from the pre-P2 code:
	// asyncEff = async (absent = true);
	// optimisticEff = optimistic (absent = true) && asyncEff.
	oldEffective := func(async, optimistic *bool) (bool, bool) {
		a := async == nil || *async
		o := (optimistic == nil || *optimistic) && a
		return a, o
	}
	tru, fls := true, false

	// The migration map of the design: each old combination
	// lands on the mode with the same effective pair.
	cases := []struct {
		name       string
		async      *bool
		optimistic *bool
		mode       string
	}{
		{"default/default", nil, nil, OpenModeOptimistic},
		{"true/true", &tru, &tru, OpenModeOptimistic},
		{"true/false", &tru, &fls, OpenModeAsync},
		{"default/false", nil, &fls, OpenModeAsync},
		{"false/true (normalised to sync)", &fls, &tru, OpenModeSync},
		{"false/false", &fls, &fls, OpenModeSync},
		{"false/default", &fls, nil, OpenModeSync},
	}
	for _, tc := range cases {
		wantAsync, wantOptimistic := oldEffective(tc.async, tc.optimistic)
		open := OpenConfig{Mode: tc.mode}
		if open.AsyncEnabled() != wantAsync || open.OptimisticEnabled() != wantOptimistic {
			t.Fatalf("%s: mode %q gives (async=%v, optimistic=%v), old pair gives (%v, %v)",
				tc.name, tc.mode, open.AsyncEnabled(), open.OptimisticEnabled(), wantAsync, wantOptimistic)
		}
	}

	// Absent mode is the optimistic default.
	if (OpenConfig{}).EffectiveMode() != OpenModeOptimistic {
		t.Fatal("absent mode must default to optimistic")
	}
}

// TestOpenPendingStreams covers the promoted pending-stream
// budget: default derivation, explicit acceptance at the
// boundaries, and the two rejection shapes.
func TestOpenPendingStreams(t *testing.T) {
	if got := (OpenConfig{}).ResolvedMaxPendingStreams(64); got != 32 {
		t.Fatalf("default pending = %d, want min(32, 64) = 32", got)
	}
	if got := (OpenConfig{}).ResolvedMaxPendingStreams(16); got != 16 {
		t.Fatalf("default pending = %d, want min(32, 16) = 16", got)
	}
	five := 5
	if got := (OpenConfig{MaxPendingStreams: &five}).ResolvedMaxPendingStreams(64); got != 5 {
		t.Fatalf("explicit pending = %d, want 5", got)
	}

	mk := func(open OpenConfig) *ServerConfig {
		cfg := productionServerConfig()
		cfg.Session.Open = open
		return cfg
	}

	// Explicit value equal to the concurrency cap is legal.
	atCap := 64
	if err := ValidateServer(mk(OpenConfig{Mode: OpenModeAsync, MaxPendingStreams: &atCap})); err != nil {
		t.Fatalf("pending at cap: %v", err)
	}
	// Above the cap is a range error naming the key.
	above := 65
	err := ValidateServer(mk(OpenConfig{Mode: OpenModeAsync, MaxPendingStreams: &above}))
	if err == nil || !strings.Contains(err.Error(), "[session.open.max_pending_streams.range]") {
		t.Fatalf("pending above cap: %v", err)
	}
	// Zero is out of range (absent selects the default; an
	// explicit zero would be a dead value).
	zero := 0
	err = ValidateServer(mk(OpenConfig{Mode: OpenModeOptimistic, MaxPendingStreams: &zero}))
	if err == nil || !strings.Contains(err.Error(), "[session.open.max_pending_streams.range]") {
		t.Fatalf("pending zero: %v", err)
	}
	// Any explicit value under sync mode is an error: the key
	// would be dead there.
	err = ValidateServer(mk(OpenConfig{Mode: OpenModeSync, MaxPendingStreams: &five}))
	if err == nil || !strings.Contains(err.Error(), "[session.open.max_pending_streams.sync_mode]") {
		t.Fatalf("pending under sync: %v", err)
	}
	// An unknown mode is rejected.
	err = ValidateServer(mk(OpenConfig{Mode: "turbo"}))
	if err == nil || !strings.Contains(err.Error(), "[session.open.mode.invalid]") {
		t.Fatalf("unknown mode: %v", err)
	}
}

// TestDiagnosticAggregationAndSources verifies the diagnostic
// format end to end on a loaded file: several independent
// problems are reported in one pass, each with its stable ID,
// full path, human value, a fix, and the explicit/default
// source annotation.
func TestDiagnosticAggregationAndSources(t *testing.T) {
	body := `{
	  "config_version": 1,
	  "listen": {"address": "127.0.0.1:54331"},
	  "identity": {"master_secret_file": "./keys/master.b64", "devices": [{"id": 1, "name": "pc", "public_key_file": "./keys/pub.pem", "enabled": true}]},
	  "transport": {"tls": {"cert_file": "./certs/server.crt", "key_file": "./certs/server.key"},
	    "network": {"dial_timeout_seconds": 10, "handshake_timeout_seconds": 10}},
	  "session": {"max_lifetime_seconds": 3600, "max_concurrent_streams": 4097,
	    "heartbeat": {"min_interval_seconds": 100}}
	}`

	_, err := LoadServer(writeTempConfig(t, body))
	if err == nil {
		t.Fatal("invalid configuration accepted")
	}

	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("error is not a ValidationError: %T %v", err, err)
	}
	if len(verr.Errors) < 2 {
		t.Fatalf("want aggregated problems, got %d: %v", len(verr.Errors), err)
	}

	text := err.Error()
	// The concurrency violation is explicit in the file.
	if !strings.Contains(text, "[session.max_concurrent_streams.range]") ||
		!strings.Contains(text, "session.max_concurrent_streams = 4097 (explicit)") {
		t.Fatalf("explicit diagnostic missing: %v", err)
	}
	// The heartbeat order violation lands on the defaulted
	// max interval (absent -> 90s) and must say so.
	if !strings.Contains(text, "[session.heartbeat.interval_order]") ||
		!strings.Contains(text, "session.heartbeat.max_interval_seconds = 90s (default)") {
		t.Fatalf("default diagnostic missing: %v", err)
	}
	for _, fe := range verr.Errors {
		if fe.ID == "" || fe.Path == "" || fe.Constraint == "" || fe.Fix == "" {
			t.Fatalf("diagnostic lacks a required field: %+v", fe)
		}
	}
}

// TestCrossKeyBoundaries pins the boundary points of the
// cross-key constraints: equality is legal everywhere the
// chain is non-strict, one step past it is not.
func TestCrossKeyBoundaries(t *testing.T) {
	// Window chain at exact equality.
	cfg := productionServerConfig()
	cfg.Flow.StreamWindowBytes = 1 << 20
	cfg.Flow.SessionWindowBytes = 1 << 20
	cfg.Flow.MaxStreamBufferBytes = 1 << 20
	cfg.Flow.MaxSessionBufferBytes = 1 << 20
	if err := ValidateServer(cfg); err != nil {
		t.Fatalf("window chain at equality: %v", err)
	}
	cfg.Flow.StreamWindowBytes = (1 << 20) + 1
	if err := ValidateServer(cfg); err == nil || !strings.Contains(err.Error(), "[flow.window_chain]") {
		t.Fatalf("window chain one past equality: %v", err)
	}

	// Frame chain at exact equality.
	cfg = productionServerConfig()
	cfg.Flow.MultiStreamFrameBytes = 32768
	cfg.Flow.DataFrameBytes = 32768
	cfg.Flow.SingleStreamFrameBytes = 32768
	if err := ValidateServer(cfg); err != nil {
		t.Fatalf("frame chain at equality: %v", err)
	}
	cfg.Flow.DataFrameBytes = 32767
	if err := ValidateServer(cfg); err == nil || !strings.Contains(err.Error(), "[flow.frame_chain]") {
		t.Fatalf("frame chain one below equality: %v", err)
	}

	// Pool min == max is legal; min > max is not.
	ccfg := validClientConfig()
	ccfg.Session.Pool.MinSessions = 4
	ccfg.Session.Pool.MaxSessions = 4
	if err := ValidateClient(ccfg); err != nil {
		t.Fatalf("pool at equality: %v", err)
	}
	ccfg.Session.Pool.MinSessions = 5
	if err := ValidateClient(ccfg); err == nil || !strings.Contains(err.Error(), "[session.pool.sessions_order]") {
		t.Fatalf("pool min above max: %v", err)
	}

	// Heartbeat min == max is legal.
	cfg = productionServerConfig()
	cfg.Session.Heartbeat.MinIntervalSeconds = 45
	cfg.Session.Heartbeat.MaxIntervalSeconds = 45
	if err := ValidateServer(cfg); err != nil {
		t.Fatalf("heartbeat at equality: %v", err)
	}
}

// TestOpenMechanismSurface pins the read-only mechanism
// constants the reference documentation is generated from.
func TestOpenMechanismSurface(t *testing.T) {
	info := DescribeOpenMechanism()
	if info.DefaultMaxPendingStreams != 32 ||
		info.PendingTimeoutSeconds != 30 ||
		info.AcceptedStreamBufferBytes != 256<<10 ||
		info.LocalPendingBufferBytes != 64<<10 ||
		info.AcceptedBufferTotalBytes != 32*(256<<10) {
		t.Fatalf("mechanism surface drifted: %+v", info)
	}
	if lines := info.Lines(); len(lines) != 5 {
		t.Fatalf("mechanism lines = %d, want 5", len(lines))
	}
}

// TestUDPDisabledValuesStillChecked covers the disabled-group
// rule: explicit out-of-range values are errors even when UDP
// is off (the old short-circuit hid them), while absent
// values of a disabled group stay legal.
func TestUDPDisabledValuesStillChecked(t *testing.T) {
	cfg := productionServerConfig()
	cfg.UDP = UDPConfig{Enabled: false}
	if err := ValidateServer(cfg); err != nil {
		t.Fatalf("disabled UDP with absent values: %v", err)
	}

	cfg.UDP = UDPConfig{Enabled: false, MaxDatagramBytes: 100}
	if err := ValidateServer(cfg); err == nil || !strings.Contains(err.Error(), "[udp.max_datagram_bytes.range]") {
		t.Fatalf("disabled UDP with broken explicit value: %v", err)
	}
}
