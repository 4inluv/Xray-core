// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/validate.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	// The device ID bounds are defined once in config.go
	// (MinDeviceID/MaxDeviceID) and aliased here for the
	// validators' local use.
	minDeviceID = MinDeviceID
	maxDeviceID = MaxDeviceID

	maxAllowedFrameSize = 16 << 20
	maxAllowedSessions  = 4096
	maxAllowedStreams   = 65536
	maxAllowedBuffer    = 256 << 20

	// maxNegotiatedStreams mirrors session.MaxNegotiatedStreams:
	// the negotiation layer (ServerSettings.Validate) rejects a
	// larger per-session stream limit, so a configuration above
	// it could never complete a single negotiation. The bound
	// is enforced here, at configuration time, instead of
	// surfacing as a runtime negotiation failure.
	maxNegotiatedStreams = 4096

	// maxNegotiatedIdleTimeoutSeconds mirrors
	// session.MaxIdleTimeoutSeconds: the negotiation layer
	// rejects a larger advertised idle timeout.
	maxNegotiatedIdleTimeoutSeconds = 86400

	minSessionLifetime = 60
	maxSessionLifetime = 86400

	maxHeartbeatInterval = 3600

	maxHeartbeatMissLimit = 100
)

func validateAddress(name, address string) error {
	if strings.TrimSpace(address) == "" {
		return fmt.Errorf("%s cannot be empty", name)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%s is invalid: %w", name, err)
	}

	if strings.ContainsAny(host, "\r\n\t ") {
		return fmt.Errorf("%s contains invalid host characters", name)
	}

	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%s has invalid port %q", name, port)
	}

	return nil
}

func validateFilePath(name, path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%s cannot be empty", name)
	}

	return nil
}

func validateTLSVersion(name, version string) error {
	switch version {
	case "1.3":
		return nil
	default:
		return fmt.Errorf(
			"%s must be TLS 1.3, got %q",
			name,
			version,
		)
	}
}

func validateTLSCommon(cfg TLSConfig) error {
	if err := validateTLSVersion(
		"tls.min_version",

		cfg.MinVersion,
	); err != nil {
		return err
	}

	if err := validateTLSVersion(
		"tls.max_version",
		cfg.MaxVersion,
	); err != nil {
		return err
	}

	if cfg.InsecureSkipVerify {
		return fmt.Errorf(
			"tls.insecure_skip_verify must be false",
		)
	}

	switch cfg.Fingerprint {
	case "", FingerprintChrome, FingerprintGo:
	default:
		return fmt.Errorf(
			"tls.fingerprint must be %q or %q, got %q",
			FingerprintChrome,
			FingerprintGo,
			cfg.Fingerprint,
		)
	}

	if cfg.CertFile != "" {
		if err := validateFilePath(
			"tls.cert_file",
			cfg.CertFile,
		); err != nil {
			return err
		}
	}

	if cfg.KeyFile != "" {
		if err := validateFilePath(
			"tls.key_file",
			cfg.KeyFile,
		); err != nil {
			return err
		}
	}

	if (cfg.CertFile == "") != (cfg.KeyFile == "") {

		return fmt.Errorf(
			"tls.cert_file and tls.key_file must be configured together",
		)
	}

	return nil
}

func validateNetwork(cfg NetworkConfig) error {
	values := []struct {
		name  string
		value int
	}{
		{"dial_timeout_seconds", cfg.DialTimeoutSeconds},
		{"handshake_timeout_seconds", cfg.HandshakeTimeoutSeconds},
		{"read_timeout_seconds", cfg.ReadTimeoutSeconds},
		{"write_timeout_seconds", cfg.WriteTimeoutSeconds},
		{"tcp_keepalive_seconds", cfg.TCPKeepaliveSeconds},
	}

	for _, item := range values {
		if item.value < 0 {
			return fmt.Errorf(
				"network.%s cannot be negative",
				item.name,
			)
		}

		if item.value > 86400 {
			return fmt.Errorf(
				"network.%s exceeds 24 hours",
				item.name,
			)
		}
	}

	if cfg.DialTimeoutSeconds == 0 {

		return fmt.Errorf(
			"network.dial_timeout_seconds must be positive",
		)
	}

	if cfg.HandshakeTimeoutSeconds == 0 {
		return fmt.Errorf(
			"network.handshake_timeout_seconds must be positive",
		)
	}

	return nil
}

func validateLogging(cfg LoggingConfig) error {
	switch strings.ToLower(cfg.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf(
			"logging.level must be debug, info, warn or error",
		)
	}

	if cfg.SummaryIntervalSeconds < 0 {
		return fmt.Errorf(
			"logging.summary_interval_seconds cannot be negative",
		)
	}

	if cfg.SummaryIntervalSeconds > 86400 {
		return fmt.Errorf(
			"logging.summary_interval_seconds exceeds maximum of 86400",
		)
	}

	return nil
}

func validateProtocol(cfg ProtocolConfig) error {
	if cfg.MinVersion < 1 {
		return fmt.Errorf(
			"protocol.min_version must be positive",
		)
	}

	if cfg.MinVersion > 2 {
		return fmt.Errorf(
			"protocol.min_version exceeds supported range (1-2)",
		)
	}

	if cfg.MaxFrameSize < 1024 ||
		cfg.MaxFrameSize > maxAllowedFrameSize {
		return fmt.Errorf(
			"protocol.max_frame_size must be between 1024 and %d",
			maxAllowedFrameSize,
		)
	}

	if cfg.MaxStreamsPerSession < 1 ||
		cfg.MaxStreamsPerSession > maxNegotiatedStreams {
		return fmt.Errorf(
			"protocol.max_streams_per_session must be between 1 and %d (negotiation layer limit)",
			maxNegotiatedStreams,
		)
	}

	if cfg.MaxSessions < 1 ||
		cfg.MaxSessions > maxAllowedSessions {
		return fmt.Errorf(
			"protocol.max_sessions must be between 1 and %d",
			maxAllowedSessions,
		)
	}

	if cfg.MaxBufferPerStream < 1024 ||
		cfg.MaxBufferPerStream > maxAllowedBuffer {
		return fmt.Errorf(
			"protocol.max_buffer_per_stream is out of range",
		)
	}

	if cfg.MaxBufferPerSession < cfg.MaxBufferPerStream {
		return fmt.Errorf(
			"protocol.max_buffer_per_session must be at least max_buffer_per_stream",
		)

	}

	if cfg.MaxBufferPerSession > maxAllowedBuffer {
		return fmt.Errorf(
			"protocol.max_buffer_per_session exceeds %d",
			maxAllowedBuffer,
		)
	}

	return nil
}

func validateSession(cfg SessionConfig) error {
	if cfg.IdleTimeoutSeconds < 0 {
		return fmt.Errorf(
			"session.idle_timeout_seconds cannot be negative",
		)
	}

	if cfg.IdleTimeoutSeconds > maxNegotiatedIdleTimeoutSeconds {
		return fmt.Errorf(
			"session.idle_timeout_seconds must not exceed %d (negotiation layer limit)",
			maxNegotiatedIdleTimeoutSeconds,
		)
	}

	if cfg.MaxLifetimeSeconds < minSessionLifetime ||
		cfg.MaxLifetimeSeconds > maxSessionLifetime {
		return fmt.Errorf(
			"session.max_lifetime_seconds must be between %d and %d",
			minSessionLifetime,
			maxSessionLifetime,
		)
	}

	if cfg.ReuseLimit < 1 || cfg.ReuseLimit > 1000000 {
		return fmt.Errorf(
			"session.reuse_limit must be between 1 and 1000000",
		)
	}

	if cfg.HeartbeatMinSeconds < 1 {
		return fmt.Errorf(
			"session.heartbeat_min_seconds must be positive",
		)
	}

	if cfg.HeartbeatMaxSeconds < cfg.HeartbeatMinSeconds {
		return fmt.Errorf(
			"session.heartbeat_max_seconds cannot be smaller than heartbeat_min_seconds",
		)
	}

	if cfg.HeartbeatMaxSeconds > maxHeartbeatInterval {
		return fmt.Errorf(
			"session.heartbeat_max_seconds exceeds %d",
			maxHeartbeatInterval,
		)
	}

	if cfg.HeartbeatMissLimit < 0 ||
		cfg.HeartbeatMissLimit > maxHeartbeatMissLimit {
		return fmt.Errorf(
			"session.heartbeat_miss_limit must be between 0 and %d",
			maxHeartbeatMissLimit,
		)
	}

	return nil
}

func validateUDP(cfg UDPConfig) error {
	if !cfg.Enabled {
		return nil
	}

	if cfg.MaxDatagramSize < 512 ||
		cfg.MaxDatagramSize > 65507 {
		return fmt.Errorf(
			"udp.max_datagram_size must be between 512 and 65507",
		)
	}

	if cfg.IdleTimeoutSeconds < 1 ||
		cfg.IdleTimeoutSeconds > 86400 {
		return fmt.Errorf(
			"udp.idle_timeout_seconds must be between 1 and 86400",
		)

	}

	if cfg.MaxAssociations < 1 ||
		cfg.MaxAssociations > 65536 {
		return fmt.Errorf(
			"udp.max_associations must be between 1 and 65536",
		)
	}

	return nil
}

// ValidateServer validates all server configuration fields.
func ValidateServer(cfg *ServerConfig) error {
	if cfg == nil {
		return fmt.Errorf("server configuration cannot be nil")
	}

	copyCfg := *cfg
	cfg = &copyCfg
	if err := cfg.ApplyV2Defaults(); err != nil {
		return err
	}

	for i, prefix := range cfg.EgressAllow {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return fmt.Errorf("egress_allow[%d] must be a canonical IPv4 or IPv6 CIDR", i)
		}
	}

	if cfg.Fallback.Enabled {
		address := cfg.Fallback.Address
		if address == "" {
			address = DefaultFallbackAddress
		}
		if err := validateAddress("fallback.address", address); err != nil {
			return err
		}
	}

	if err := validateAddress("listen", cfg.Listen); err != nil {
		return err
	}

	if err := validateTLSCommon(cfg.TLS); err != nil {
		return err
	}

	if err := validateFilePath(
		"tls.cert_file",
		cfg.TLS.CertFile,
	); err != nil {
		return err
	}

	if err := validateFilePath(
		"tls.key_file",
		cfg.TLS.KeyFile,
	); err != nil {

		return err
	}

	if err := validateFilePath(
		"master_secret_file",
		cfg.MasterSecretFile,
	); err != nil {
		return err
	}

	if len(cfg.Devices) == 0 {
		return fmt.Errorf("at least one device must be configured")
	}

	if len(cfg.Devices) > maxDeviceID+1 {
		return fmt.Errorf("maximum number of devices is %d", maxDeviceID+1)
	}

	seen := make(map[int]struct{}, len(cfg.Devices))

	for _, device := range cfg.Devices {
		if device.ID < minDeviceID || device.ID > maxDeviceID {
			return fmt.Errorf(
				"device ID %d is outside the range %d-%d",
				device.ID,
				minDeviceID,
				maxDeviceID,
			)
		}

		if _, exists := seen[device.ID]; exists {
			return fmt.Errorf(
				"duplicate device ID: %d",
				device.ID,
			)
		}

		seen[device.ID] = struct{}{}

		if strings.TrimSpace(device.Name) == "" {
			return fmt.Errorf(
				"device %d name cannot be empty",
				device.ID,
			)
		}

		if device.Enabled {
			if err := validateFilePath(
				fmt.Sprintf("device %d public_key_file", device.ID),
				device.PublicKeyFile,
			); err != nil {
				return err
			}
		}
	}

	if err := validateProtocol(cfg.Protocol); err != nil {
		return err
	}

	if err := validateSession(cfg.Session); err != nil {
		return err
	}

	// The negotiation layer (ServerSettings.Validate) requires
	// the cumulative stream limit to cover the per-session
	// concurrency limit; enforce the same relation here so the
	// configuration is rejected at load time instead of failing
	// every negotiation at runtime.
	if cfg.Session.ReuseLimit < cfg.Protocol.MaxStreamsPerSession {
		return fmt.Errorf(
			"session.reuse_limit (%d) must be at least protocol.max_streams_per_session (%d): negotiation requires reuse_limit >= max_streams",
			cfg.Session.ReuseLimit,
			cfg.Protocol.MaxStreamsPerSession,
		)
	}

	if err := validateNetwork(cfg.Network); err != nil {
		return err
	}

	if err := validateUDP(cfg.UDP); err != nil {
		return err
	}

	if err := validateLogging(cfg.Logging); err != nil {
		return err

	}

	return nil
}

func validateLocalListen(local LocalConfig) error {
	if err := validateAddress("local.listen", local.Listen); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(local.Listen)
	// Require a literal so the bind cannot resolve to a different interface.
	if !local.AllowNonLoopbackListen && !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("local.listen requires a loopback IP unless local.allow_non_loopback_listen is true")
	}
	return nil
}

// defaultHeartbeatMinSeconds and defaultHeartbeatMaxSeconds
// mirror session.DefaultHeartbeatMin/Max: the effective client
// heartbeat interval when the corresponding session key is
// absent. Validation checks the cross-field ordering against
// these effective values so a partial configuration cannot
// smuggle in an inverted interval that only fails when the
// heartbeat controller is constructed at session setup.
const (
	defaultHeartbeatMinSeconds = 30
	defaultHeartbeatMaxSeconds = 90
)

// validateClientSession validates the optional client session
// (heartbeat) keys. All keys are optional; set keys follow the
// same ranges as the server-side session heartbeat keys.
func validateClientSession(cfg ClientSessionConfig) error {
	if cfg.HeartbeatMinSeconds < 0 {
		return fmt.Errorf(
			"session.heartbeat_min_seconds cannot be negative",
		)
	}

	if cfg.HeartbeatMaxSeconds < 0 {
		return fmt.Errorf(
			"session.heartbeat_max_seconds cannot be negative",
		)
	}

	if cfg.HeartbeatMaxSeconds > maxHeartbeatInterval {
		return fmt.Errorf(
			"session.heartbeat_max_seconds exceeds %d",
			maxHeartbeatInterval,
		)
	}

	if cfg.HeartbeatMissLimit < 0 ||
		cfg.HeartbeatMissLimit > maxHeartbeatMissLimit {
		return fmt.Errorf(
			"session.heartbeat_miss_limit must be between 0 and %d",
			maxHeartbeatMissLimit,
		)
	}

	minSeconds := cfg.HeartbeatMinSeconds
	if minSeconds == 0 {
		minSeconds = defaultHeartbeatMinSeconds
	}

	maxSeconds := cfg.HeartbeatMaxSeconds
	if maxSeconds == 0 {
		maxSeconds = defaultHeartbeatMaxSeconds
	}

	if maxSeconds < minSeconds {
		return fmt.Errorf(
			"session.heartbeat_max_seconds cannot be smaller than heartbeat_min_seconds",
		)
	}

	return nil
}

// ValidateClient validates all client configuration fields.
func ValidateClient(cfg *ClientConfig) error {
	if cfg == nil {
		return fmt.Errorf("client configuration cannot be nil")
	}

	copyCfg := *cfg
	cfg = &copyCfg
	if err := cfg.ApplyV2Defaults(); err != nil {
		return err
	}

	if err := validateAddress("server", cfg.Server); err != nil {
		return err
	}

	if !cfg.TLS.Enabled {
		return fmt.Errorf("TLS must be enabled")
	}

	if err := validateTLSCommon(cfg.TLS); err != nil {
		return err
	}

	if strings.TrimSpace(cfg.TLS.ServerName) == "" {
		return fmt.Errorf("tls.server_name cannot be empty")
	}

	if strings.ContainsAny(cfg.TLS.ServerName, "\r\n\t /") {
		return fmt.Errorf("tls.server_name contains invalid characters")
	}

	if cfg.TLS.RootCAFile == "" {
		// An empty RootCAFile means the operating system's
		// trusted certificate pool will be used.
	} else if err := validateFilePath(
		"tls.root_ca_file",
		cfg.TLS.RootCAFile,
	); err != nil {
		return err
	}

	if cfg.Device.ID < minDeviceID ||
		cfg.Device.ID > maxDeviceID {
		return fmt.Errorf(
			"device.id must be between %d and %d",
			minDeviceID,
			maxDeviceID,
		)
	}

	if err := validateFilePath(
		"device.private_key_file",
		cfg.Device.PrivateKeyFile,
	); err != nil {
		return err
	}

	if err := validateFilePath(
		"master_secret_file",
		cfg.MasterSecretFile,
	); err != nil {
		return err
	}

	if err := validateLocalListen(cfg.Local); err != nil {
		return err
	}

	if strings.ToLower(cfg.Local.Protocol) != "socks5" {
		return fmt.Errorf(
			"local.protocol currently supports only socks5",
		)
	}

	pool := cfg.SessionPool

	if pool.MinSessions < 1 {
		return fmt.Errorf(
			"session_pool.min_sessions must be positive",
		)
	}

	if pool.MaxSessions < pool.MinSessions {
		return fmt.Errorf(
			"session_pool.max_sessions cannot be smaller than min_sessions",
		)
	}

	if pool.MaxSessions > 64 {
		return fmt.Errorf(
			"session_pool.max_sessions cannot exceed 64",
		)
	}

	if pool.MaxStreamsPerSession < 1 ||
		pool.MaxStreamsPerSession > maxAllowedStreams {
		return fmt.Errorf(
			"session_pool.max_streams_per_session is out of range",
		)
	}

	if err := validateClientSession(cfg.Session); err != nil {
		return err
	}

	if err := validateNetwork(cfg.Network); err != nil {
		return err
	}

	if err := validateLogging(cfg.Logging); err != nil {
		return err
	}

	return nil
}
