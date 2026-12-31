// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/local_listen_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

// TestLocalListenRequiresExplicitOptIn exercises the client
// listen.address loopback rule through ValidateClient: literal
// loopback addresses pass, everything else needs the explicit
// listen.allow_non_loopback opt-in, and an invalid port is
// rejected either way.
func TestLocalListenRequiresExplicitOptIn(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:1080", "127.1.2.3:1080", "[::1]:1080", "[::ffff:127.0.0.1]:1080"} {
		cfg := validClientConfig()
		cfg.Listen.Address = addr
		if err := ValidateClient(cfg); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{":1080", "0.0.0.0:1080", "[::]:1080", "192.168.1.3:1080", "[2001:db8::1]:1080", "localhost:1080"} {
		cfg := validClientConfig()
		cfg.Listen.Address = addr
		if err := ValidateClient(cfg); err == nil {
			t.Errorf("accepted %s", addr)
		}
		cfg.Listen.AllowNonLoopback = true
		if err := ValidateClient(cfg); err != nil {
			t.Errorf("%s with opt-in: %v", addr, err)
		}
	}
	cfg := validClientConfig()
	cfg.Listen.Address = "0.0.0.0:0"
	cfg.Listen.AllowNonLoopback = true
	if err := ValidateClient(cfg); err == nil {
		t.Fatal("invalid port")
	}
}
