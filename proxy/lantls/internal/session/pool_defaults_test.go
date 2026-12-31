// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/session/pool_defaults_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package session

import (
	"testing"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
)

// TestPoolDefaultsUnifiedWithConfig pins the P1
// consolidation: the pool's size defaults are the config
// package's single definition (config.DefaultPoolMinSessions
// and companions), aliased — never restated — by this package,
// and DefaultSessionPoolConfig serves exactly those values.
//
// This file is part of the mirrored core: it is synced to the
// xray repository together with pool.go and runs in both.
func TestPoolDefaultsUnifiedWithConfig(t *testing.T) {
	if DefaultMinWarmSessions != config.DefaultPoolMinSessions {
		t.Fatalf("DefaultMinWarmSessions = %d, config defines %d",
			DefaultMinWarmSessions, config.DefaultPoolMinSessions)
	}
	if DefaultMaxSessions != config.DefaultPoolMaxSessions {
		t.Fatalf("DefaultMaxSessions = %d, config defines %d",
			DefaultMaxSessions, config.DefaultPoolMaxSessions)
	}
	if DefaultMaxStreamsPerSession != config.DefaultPoolMaxStreamsPerSession {
		t.Fatalf("DefaultMaxStreamsPerSession = %d, config defines %d",
			DefaultMaxStreamsPerSession, config.DefaultPoolMaxStreamsPerSession)
	}

	cfg := DefaultSessionPoolConfig()
	if cfg.MinWarmSessions != 4 || cfg.MaxSessions != 4 ||
		cfg.MaxStreamsPerSession != 64 {
		t.Fatalf("DefaultSessionPoolConfig = %+v, want unified 4/4/64", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultSessionPoolConfig does not validate: %v", err)
	}
}
