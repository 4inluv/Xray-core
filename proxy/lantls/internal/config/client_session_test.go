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
		Server:           "example.com:443",
		MasterSecretFile: "./keys/master_secret.b64",
		TLS: TLSConfig{
			Enabled:    true,
			ServerName: "example.com",
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
		Device: ClientDeviceConfig{
			ID:             1,
			PrivateKeyFile: "./keys/device_1_private.pem",
		},
		Local: LocalConfig{
			Listen:   "127.0.0.1:1080",
			Protocol: "socks5",
		},
		SessionPool: SessionPoolConfig{
			MinSessions:          2,
			MaxSessions:          4,
			MaxStreamsPerSession: 64,
		},
		Network: NetworkConfig{
			DialTimeoutSeconds:      10,
			HandshakeTimeoutSeconds: 10,
			TCPKeepaliveSeconds:     60,
		},
		Logging: LoggingConfig{Level: "info"},
	}
}

// TestValidateClientSessionHeartbeat covers the optional
// client session heartbeat keys: absent keys keep the compiled
// defaults, set keys follow the server-side ranges, and the
// interval ordering is judged on effective (default-filled)
// values so a partial configuration cannot invert the interval.
func TestValidateClientSessionHeartbeat(t *testing.T) {
	cases := []struct {
		name    string
		session ClientSessionConfig
		wantErr bool
	}{
		{"absent", ClientSessionConfig{}, false},
		{"full", ClientSessionConfig{HeartbeatMinSeconds: 7, HeartbeatMaxSeconds: 13, HeartbeatMissLimit: 2}, false},
		{"miss only", ClientSessionConfig{HeartbeatMissLimit: 5}, false},
		{"min only below default max", ClientSessionConfig{HeartbeatMinSeconds: 45}, false},
		{"max only above default min", ClientSessionConfig{HeartbeatMaxSeconds: 120}, false},
		{"inverted explicit", ClientSessionConfig{HeartbeatMinSeconds: 13, HeartbeatMaxSeconds: 7}, true},
		{"min above default max", ClientSessionConfig{HeartbeatMinSeconds: 100}, true},
		{"max below default min", ClientSessionConfig{HeartbeatMaxSeconds: 10}, true},
		{"max too large", ClientSessionConfig{HeartbeatMaxSeconds: 3601}, true},
		{"miss too large", ClientSessionConfig{HeartbeatMissLimit: 101}, true},
		{"negative min", ClientSessionConfig{HeartbeatMinSeconds: -1}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validClientConfig()
			cfg.Session = tc.session

			err := ValidateClient(cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateClient(%+v) succeeded, want error", tc.session)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateClient(%+v): %v", tc.session, err)
			}
		})
	}
}
