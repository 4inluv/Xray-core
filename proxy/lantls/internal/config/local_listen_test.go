// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/local_listen_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

func TestLocalListenRequiresExplicitOptIn(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:1080", "127.1.2.3:1080", "[::1]:1080", "[::ffff:127.0.0.1]:1080"} {
		if err := validateLocalListen(LocalConfig{Listen: addr}); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{":1080", "0.0.0.0:1080", "[::]:1080", "192.168.1.3:1080", "[2001:db8::1]:1080", "localhost:1080"} {
		c := LocalConfig{Listen: addr}
		if validateLocalListen(c) == nil {
			t.Errorf("accepted %s", addr)
		}
		c.AllowNonLoopbackListen = true
		if err := validateLocalListen(c); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if validateLocalListen(LocalConfig{Listen: "0.0.0.0:0", AllowNonLoopbackListen: true}) == nil {
		t.Fatal("invalid port")
	}
}
