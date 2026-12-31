// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/egress_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestEgressAllowConfig(t *testing.T) {
	var cfg ServerConfig
	if err := json.Unmarshal([]byte(`{"egress":{"allow":["10.0.0.1/32","fd00::/64"]}}`), &cfg); err != nil || len(cfg.Egress.Allow) != 2 {
		t.Fatalf("CIDRs: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"egress":{"allow":["example.org"]}}`), &cfg); err == nil {
		t.Fatal("accepted a domain exception")
	}
	for _, cidr := range []string{"10.0.0.1/8", "::ffff:10.0.0.1/128"} {
		full := productionServerConfig()
		full.Egress.Allow = []netip.Prefix{netip.MustParsePrefix(cidr)}
		if err := ValidateServer(full); err == nil || !strings.Contains(err.Error(), "egress.allow") {
			t.Fatalf("%s: %v", cidr, err)
		}
	}
}
