// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/negotiation_constraints_test.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "testing"

// productionServerConfig mirrors the deployed SG/US server
// configuration key-for-key in every value that validation
// looks at (paths are placeholders; validation does not read
// the files). It must keep passing validation after the
// negotiation constraints are enforced at this layer.
func productionServerConfig() *ServerConfig {
	return &ServerConfig{
		DeploymentID:     "sg",
		RelayBufferSize:  262144,
		Listen:           "127.0.0.1:54331",
		MasterSecretFile: "./keys/master_secret.b64",
		Devices: []DeviceConfig{
			{ID: 1, Name: "pc", Enabled: true, PublicKeyFile: "./keys/device_1_public.pem"},
			{ID: 2, Name: "phone", Enabled: true, PublicKeyFile: "./keys/device_2_public.pem"},
		},
		TLS: TLSConfig{
			CertFile:   "./certs/server.crt",
			KeyFile:    "./certs/server.key",
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
		Protocol: ProtocolConfig{
			MinVersion:           1,
			MaxFrameSize:         1048576,
			MaxStreamsPerSession: 64,
			MaxSessions:          128,
			MaxBufferPerStream:   8388608,
			MaxBufferPerSession:  16777216,
			InitialStreamWindow:  8388608,
			InitialSessionWindow: 16777216,
		},
		Session: SessionConfig{
			IdleTimeoutSeconds:  300,
			MaxLifetimeSeconds:  21600,
			ReuseLimit:          2048,
			HeartbeatMinSeconds: 30,
			HeartbeatMaxSeconds: 90,
			HeartbeatMissLimit:  3,
		},
		Network: NetworkConfig{
			DialTimeoutSeconds:      10,
			HandshakeTimeoutSeconds: 10,
			TCPKeepaliveSeconds:     60,
		},
		UDP: UDPConfig{
			Enabled:            true,
			MaxDatagramSize:    65507,
			IdleTimeoutSeconds: 60,
			MaxAssociations:    256,
		},
		Fallback: FallbackConfig{
			Enabled: true,
			Address: "[::1]:8443",
		},
		Logging: LoggingConfig{
			Level:                  "info",
			CountersOnly:           true,
			SummaryIntervalSeconds: 600,
		},
	}
}

// TestValidateServerProductionShape guards the constraint
// unification against false rejections: the configuration
// shape that is deployed and negotiating successfully today
// must still validate.
func TestValidateServerProductionShape(t *testing.T) {
	if err := ValidateServer(productionServerConfig()); err != nil {
		t.Fatalf("production-shaped server config rejected: %v", err)
	}
}

// TestValidateServerNegotiationConstraints verifies that the
// constraints the negotiation layer enforces
// (ServerSettings.Validate) are now rejected at configuration
// load time with the constraint source named, instead of
// passing validation and failing every negotiation at
// runtime.
func TestValidateServerNegotiationConstraints(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*ServerConfig)
		wantErr bool
	}{
		{
			"streams at negotiation cap",
			func(c *ServerConfig) {
				c.Protocol.MaxStreamsPerSession = 4096
				c.Session.ReuseLimit = 4096
			},
			false,
		},
		{
			"streams above negotiation cap",
			func(c *ServerConfig) { c.Protocol.MaxStreamsPerSession = 4097 },
			true,
		},
		{
			"streams at old config cap",
			func(c *ServerConfig) { c.Protocol.MaxStreamsPerSession = 65536 },
			true,
		},
		{
			"reuse below streams",
			func(c *ServerConfig) { c.Session.ReuseLimit = 32 },
			true,
		},
		{
			"reuse equal to streams",
			func(c *ServerConfig) { c.Session.ReuseLimit = 64 },
			false,
		},
		{
			"idle timeout at negotiation cap",
			func(c *ServerConfig) { c.Session.IdleTimeoutSeconds = 86400 },
			false,
		},
		{
			"idle timeout above negotiation cap",
			func(c *ServerConfig) { c.Session.IdleTimeoutSeconds = 86401 },
			true,
		},
		{
			"idle timeout zero selects runtime default",
			func(c *ServerConfig) { c.Session.IdleTimeoutSeconds = 0 },
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := productionServerConfig()
			tc.mutate(cfg)

			err := ValidateServer(cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateServer succeeded, want negotiation-constraint error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateServer: %v", err)
			}
		})
	}
}
