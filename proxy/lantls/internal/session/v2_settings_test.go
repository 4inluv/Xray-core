package session

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
)

func TestV2LegacySettingsCompatibility(t *testing.T) {
	// Simulate the exact strict v1 Settings schemas supplied in current-code.md.
	first := ClientSettings{ClientName: "lantls-client", MaxVersion: legacySettingsVersion}
	data, err := MarshalClientSettings(first)
	if err != nil {
		t.Fatal(err)
	}
	var legacyClient struct {
		ClientName string `json:"client_name"`
		MaxVersion byte   `json:"max_version"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&legacyClient); err != nil {
		t.Fatalf("old server rejects initial Settings: %v", err)
	}
	if legacyClient.MaxVersion != 2 {
		t.Fatal("v2 capability missing")
	}

	configured := DefaultServerSettings()
	configured.V2 = &V2Settings{StreamWindow: 256 << 10, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "sustained"}
	oldClient := ClientSettings{ClientName: "old", MaxVersion: 1}
	result, err := NegotiateServerSettings(configured, oldClient)
	if err != nil || result.V2 != nil {
		t.Fatalf("legacy negotiation: %v %v", result, err)
	}
	data, err = MarshalServerSettings(result)
	if err != nil {
		t.Fatal(err)
	}
	var legacyServer struct {
		IdleTimeoutSeconds uint32 `json:"idle_timeout_seconds"`
		MaxStreams         uint32 `json:"max_streams"`
		ReuseLimit         uint32 `json:"reuse_limit"`
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&legacyServer); err != nil {
		t.Fatalf("old client rejects server response: %v", err)
	}
	parsed, err := ParseServerSettings(data)
	if err != nil || parsed.V2 != nil {
		t.Fatalf("new client did not downgrade: %v %v", parsed, err)
	}

	result, err = NegotiateServerSettings(configured, first)
	if err != nil || result.V2 == nil {
		t.Fatal("v2 negotiation failed")
	}
	first.V2 = &V2Settings{StreamWindow: 128 << 10, SessionWindow: 2 << 20, MaxFrameSize: 64 << 10, PaddingMode: "prefix"}
	data, err = MarshalClientSettings(first)
	if err != nil {
		t.Fatal(err)
	}
	extended, err := ParseClientSettings(data)
	if err != nil || extended.V2 == nil || extended.V2.StreamWindow != 128<<10 {
		t.Fatal("extended settings failed")
	}

	cfg := config.ServerConfig{}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	opts := makeSessionOptions(cfg.Flow, cfg.Transport.Padding, cfg.Flow.RelayBufferBytes, 0, configured.V2, extended.V2)
	if opts.sustained != nil || opts.local == nil || opts.peer == nil {
		t.Fatal("mixed padding modes must use prefix but retain credit")
	}
	extended.V2.PaddingMode = "sustained"
	opts = makeSessionOptions(cfg.Flow, cfg.Transport.Padding, cfg.Flow.RelayBufferBytes, 0, configured.V2, extended.V2)
	if opts.sustained == nil {
		t.Fatal("mutual sustained mode not enabled")
	}
}
