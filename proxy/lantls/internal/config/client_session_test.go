// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/client_session_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

// validClientConfig returns a minimal client configuration
// that passes ValidateClient, for session-key case variations.
func validClientConfig() *ClientConfig {
	return &ClientConfig{
		ConfigVersion: CurrentConfigVersion,
		Server: ServerTargetConfig{
			Address: "example.com:443",
		},
		Identity: ClientIdentity{
			MasterSecretFile: "./keys/master_secret.b64",
			Device: ClientDeviceConfig{
				ID:             1,
				PrivateKeyFile: "./keys/device_1_private.pem",
			},
		},
		Transport: ClientTransport{
			TLS: ClientTLSConfig{
				Enabled:    true,
				ServerName: "example.com",
				MinVersion: "1.3",
				MaxVersion: "1.3",
			},
			Network: NetworkConfig{
				DialTimeoutSeconds:      10,
				HandshakeTimeoutSeconds: 10,
				TCPKeepaliveSeconds:     60,
			},
		},
		Listen: ClientListenConfig{
			Address:  "127.0.0.1:1080",
			Protocol: "socks5",
		},
		Session: ClientSessionConfig{
			Pool: PoolConfig{
				MinSessions:          2,
				MaxSessions:          4,
				MaxConcurrentStreams: 64,
			},
		},
	}
}

// TestValidateClientSessionHeartbeat covers the client session
// heartbeat keys: absent keys keep the compiled defaults, set
// keys follow the server-side ranges, and the interval
// ordering is judged on effective (default-filled) values so
// a partial configuration cannot invert the interval.
func TestValidateClientSessionHeartbeat(t *testing.T) {
	cases := []struct {
		name      string
		heartbeat HeartbeatConfig
		wantErr   bool
	}{
		{"absent", HeartbeatConfig{}, false},
		{"full", HeartbeatConfig{MinIntervalSeconds: 7, MaxIntervalSeconds: 13, MaxMisses: 2}, false},
		{"miss only", HeartbeatConfig{MaxMisses: 5}, false},
		{"min only below default max", HeartbeatConfig{MinIntervalSeconds: 45}, false},
		{"max only above default min", HeartbeatConfig{MaxIntervalSeconds: 120}, false},
		{"inverted explicit", HeartbeatConfig{MinIntervalSeconds: 13, MaxIntervalSeconds: 7}, true},
		{"min above default max", HeartbeatConfig{MinIntervalSeconds: 100}, true},
		{"max below default min", HeartbeatConfig{MaxIntervalSeconds: 10}, true},
		{"max too large", HeartbeatConfig{MaxIntervalSeconds: 3601}, true},
		{"miss too large", HeartbeatConfig{MaxMisses: 101}, true},
		{"negative min", HeartbeatConfig{MinIntervalSeconds: -1}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validClientConfig()
			cfg.Session.Heartbeat = tc.heartbeat

			err := ValidateClient(cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateClient(%+v) succeeded, want error", tc.heartbeat)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateClient(%+v): %v", tc.heartbeat, err)
			}
		})
	}
}
