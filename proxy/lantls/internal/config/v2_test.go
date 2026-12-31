// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/v2_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

func TestConfigDefaultsAndBounds(t *testing.T) {
	c := ClientConfig{}
	if err := c.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	if c.Session.Pool.MaxSessions != 4 || c.Flow.RelayBufferBytes != 256<<10 ||
		c.Flow.StreamWindowBytes != 8<<20 || c.Flow.SessionWindowBytes != 64<<20 ||
		c.Flow.DataFrameBytes != 32<<10 || c.Flow.MultiStreamFrameBytes != 32<<10 ||
		c.Flow.SingleStreamFrameBytes != 64<<10 || c.Transport.Padding.Mode != "sustained" {
		t.Fatalf("bad defaults: %+v", c)
	}
	if c.Transport.Network.TCPKeepaliveSeconds != DefaultTCPKeepaliveSeconds {
		t.Fatalf("keepalive default = %d, want %d", c.Transport.Network.TCPKeepaliveSeconds, DefaultTCPKeepaliveSeconds)
	}
	c.Flow.MaxStreamBufferBytes = 128 << 10
	if err := c.ApplyDefaults(); err == nil {
		t.Fatal("credit window exceeds buffer")
	}
	c.Flow.StreamWindowBytes = 128 << 10
	if err := c.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	c.Identity.DeploymentID = "illegal/id"
	if err := c.ApplyDefaults(); err == nil {
		t.Fatal("invalid deployment accepted")
	}
}

func TestDefaultWindowsRespectExistingBufferCaps(t *testing.T) {
	s := ServerConfig{Flow: FlowConfig{MaxStreamBufferBytes: 64 << 10, MaxSessionBufferBytes: 512 << 10}}
	if err := s.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	if s.Flow.StreamWindowBytes != 64<<10 || s.Flow.SessionWindowBytes != 512<<10 {
		t.Fatal("default windows not clamped")
	}
}
