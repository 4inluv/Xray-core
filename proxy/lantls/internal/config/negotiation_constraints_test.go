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
		ConfigVersion: CurrentConfigVersion,
		Listen: ServerListenConfig{
			Address: "127.0.0.1:54331",
			Fallback: FallbackConfig{
				Enabled: true,
				Address: "[::1]:8443",
			},
		},
		Identity: ServerIdentity{
			DeploymentID:     "sg",
			MasterSecretFile: "./keys/master_secret.b64",
			Devices: []DeviceConfig{
				{ID: 1, Name: "pc", Enabled: true, PublicKeyFile: "./keys/device_1_public.pem"},
				{ID: 2, Name: "phone", Enabled: true, PublicKeyFile: "./keys/device_2_public.pem"},
			},
		},
		Transport: ServerTransport{
			TLS: ServerTLSConfig{
				CertFile:   "./certs/server.crt",
				KeyFile:    "./certs/server.key",
				MinVersion: "1.3",
				MaxVersion: "1.3",
			},
			Network: NetworkConfig{
				DialTimeoutSeconds:      10,
				HandshakeTimeoutSeconds: 10,
				TCPKeepaliveSeconds:     60,
			},
		},
		Session: ServerSessionConfig{
			IdleTimeoutSeconds:   300,
			MaxLifetimeSeconds:   21600,
			MaxSessions:          128,
			MaxConcurrentStreams: 64,
			MaxTotalStreams:      2048,
			MinProtocolVersion:   1,
			Heartbeat: HeartbeatConfig{
				MinIntervalSeconds: 30,
				MaxIntervalSeconds: 90,
				MaxMisses:          3,
			},
		},
		Flow: FlowConfig{
			StreamWindowBytes:     8388608,
			SessionWindowBytes:    16777216,
			MaxStreamBufferBytes:  8388608,
			MaxSessionBufferBytes: 16777216,
			MaxFrameBytes:         1048576,
			RelayBufferBytes:      262144,
		},
		UDP: UDPConfig{
			Enabled:            true,
			MaxDatagramBytes:   65507,
			IdleTimeoutSeconds: 60,
			MaxAssociations:    256,
		},
		Observability: ObservabilityConfig{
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
// (ServerSettings.Validate) are rejected at configuration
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
				c.Session.MaxConcurrentStreams = 4096
				c.Session.MaxTotalStreams = 4096
			},
			false,
		},
		{
			"streams above negotiation cap",
			func(c *ServerConfig) { c.Session.MaxConcurrentStreams = 4097 },
			true,
		},
		{
			"streams at old config cap",
			func(c *ServerConfig) { c.Session.MaxConcurrentStreams = 65536 },
			true,
		},
		{
			"total below concurrent",
			func(c *ServerConfig) { c.Session.MaxTotalStreams = 32 },
			true,
		},
		{
			"total equal to concurrent",
			func(c *ServerConfig) { c.Session.MaxTotalStreams = 64 },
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
			"idle timeout zero selects the default",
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
