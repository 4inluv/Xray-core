// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/v2_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

func TestV2ConfigDefaultsAndBounds(t *testing.T) {
	c := ClientConfig{}
	if err := c.ApplyV2Defaults(); err != nil {
		t.Fatal(err)
	}
	if c.SessionPool.MaxSessions != 4 || c.RelayBufferSize != 256<<10 ||
		c.Protocol.InitialStreamWindow != 8<<20 || c.Protocol.InitialSessionWindow != 64<<20 ||
		c.Protocol.DataFrameSize != 32<<10 || c.Protocol.MultiStreamFrameSize != 32<<10 ||
		c.Protocol.SingleStreamFrameSize != 64<<10 || c.Padding.Mode != "sustained" {
		t.Fatalf("bad defaults: %+v", c)
	}
	c.Protocol.MaxBufferPerStream = 128 << 10
	if err := c.ApplyV2Defaults(); err == nil {
		t.Fatal("credit window exceeds buffer")
	}
	c.Protocol.InitialStreamWindow = 128 << 10
	if err := c.ApplyV2Defaults(); err != nil {
		t.Fatal(err)
	}
	c.DeploymentID = "illegal/id"
	if err := c.ApplyV2Defaults(); err == nil {
		t.Fatal("invalid deployment accepted")
	}
}

func TestDefaultWindowsRespectExistingBufferCaps(t *testing.T) {
	s := ServerConfig{Protocol: ProtocolConfig{MaxBufferPerStream: 64 << 10, MaxBufferPerSession: 512 << 10}}
	if err := s.ApplyV2Defaults(); err != nil {
		t.Fatal(err)
	}
	if s.Protocol.InitialStreamWindow != 64<<10 || s.Protocol.InitialSessionWindow != 512<<10 {
		t.Fatal("default windows not clamped")
	}
}
