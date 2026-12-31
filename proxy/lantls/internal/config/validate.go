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
	"regexp"
	"strconv"
	"strings"
)

// Validation bounds. The negotiation-derived bounds mirror
// the session layer's limits (session.MaxNegotiatedStreams,
// session.MaxIdleTimeoutSeconds, session.MaxReuseLimit — the
// config package cannot import the session package, which
// imports it): a configuration above them could never
// complete a single negotiation, so they are enforced here,
// at configuration time, with the source of the constraint
// named in the diagnostic.
const (
	maxAllowedFrameSize = 16 << 20
	maxAllowedSessions  = 4096
	maxAllowedBuffer    = 256 << 20

	maxNegotiatedStreams            = 4096
	maxNegotiatedIdleTimeoutSeconds = 86400
	maxReuseLimit                   = 1000000

	minSessionLifetime = 60
	maxSessionLifetime = 86400

	maxHeartbeatInterval  = 3600
	maxHeartbeatMissLimit = 100

	maxNetworkTimeoutSeconds = 86400
	maxPoolSessions          = 64
	maxPoolStreams           = 65536
)

var deploymentIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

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

// ---------------------------------------------------------------------------
// Section validators. Each appends every problem it finds to
// the collector; none returns early, so one pass reports all
// independent errors.
// ---------------------------------------------------------------------------

func checkDeploymentID(c *collector, id string) {
	if id != "" && !deploymentIDPattern.MatchString(id) {
		c.add("identity.deployment_id.format", "identity.deployment_id", "",
			"deployment_id must contain 1-64 letters, digits, underscores or hyphens",
			"remove the deployment_id or rewrite it using only [a-zA-Z0-9_-]")
	}
}

func checkAddress(c *collector, id, path, address string) {
	if err := validateAddress(path, address); err != nil {
		c.add(id, path, address,
			"must be a valid host:port address with a port in 1-65535",
			"write the address as host:port, e.g. 127.0.0.1:443")
	}
}

func checkRequiredPath(c *collector, id, path, value string) {
	if strings.TrimSpace(value) == "" {
		c.add(id, path, "",
			"a file path is required",
			"set "+path+" to the file to load")
	}
}

func checkTLSVersion(c *collector, path, version string) {
	if version != "1.3" {
		c.add("transport.tls.version", path, version,
			"only TLS 1.3 is supported",
			"set "+path+" to \"1.3\" (or omit it: \"1.3\" is the default)")
	}
}

func checkFlow(c *collector, f FlowConfig) {
	if f.MaxFrameBytes < 1024 || f.MaxFrameBytes > maxAllowedFrameSize {
		c.add("flow.max_frame_bytes.range", "flow.max_frame_bytes", humanBytes(f.MaxFrameBytes),
			fmt.Sprintf("must be between %s and %s", humanBytes(1024), humanBytes(maxAllowedFrameSize)),
			"set flow.max_frame_bytes within the range (1048576 is the default)")
	}
	if f.MaxStreamBufferBytes < 1024 || f.MaxStreamBufferBytes > maxAllowedBuffer {
		c.add("flow.max_stream_buffer_bytes.range", "flow.max_stream_buffer_bytes", humanBytes(f.MaxStreamBufferBytes),
			fmt.Sprintf("must be between %s and %s", humanBytes(1024), humanBytes(maxAllowedBuffer)),
			"set flow.max_stream_buffer_bytes within the range")
	}
	if f.MaxSessionBufferBytes < 1024 || f.MaxSessionBufferBytes > maxAllowedBuffer {
		c.add("flow.max_session_buffer_bytes.range", "flow.max_session_buffer_bytes", humanBytes(f.MaxSessionBufferBytes),
			fmt.Sprintf("must be between %s and %s", humanBytes(1024), humanBytes(maxAllowedBuffer)),
			"set flow.max_session_buffer_bytes within the range")
	}
	if f.MaxSessionBufferBytes < f.MaxStreamBufferBytes {
		c.add("flow.buffer_order", "flow.max_session_buffer_bytes", humanBytes(f.MaxSessionBufferBytes),
			fmt.Sprintf("must be at least flow.max_stream_buffer_bytes (%s): the session buffer holds the per-stream buffers", humanBytes(f.MaxStreamBufferBytes)),
			"raise flow.max_session_buffer_bytes or lower flow.max_stream_buffer_bytes")
	}
	if f.RelayBufferBytes < 1024 || f.RelayBufferBytes > 1<<20 {
		c.add("flow.relay_buffer_bytes.range", "flow.relay_buffer_bytes", humanBytes(f.RelayBufferBytes),
			fmt.Sprintf("must be between %s and %s", humanBytes(1024), humanBytes(1<<20)),
			"set flow.relay_buffer_bytes within the range (262144 is the default)")
	}

	// Window chain: 1024 <= stream_window <= session_window,
	// stream_window <= stream_buffer, session_window <=
	// session_buffer, stream_buffer <= session_buffer, and
	// every value <= 256MiB (the single-key ranges above
	// already bound the buffers; the windows are bounded here
	// through the chain).
	if f.StreamWindowBytes < 1024 ||
		f.StreamWindowBytes > f.SessionWindowBytes ||
		f.StreamWindowBytes > f.MaxStreamBufferBytes ||
		f.SessionWindowBytes > f.MaxSessionBufferBytes ||
		f.MaxStreamBufferBytes > f.MaxSessionBufferBytes {
		c.add("flow.window_chain", "flow.stream_window_bytes", humanBytes(f.StreamWindowBytes),
			fmt.Sprintf("windows must satisfy 1024 <= stream_window (%s) <= session_window (%s) <= session_buffer (%s), with stream_window <= stream_buffer (%s)",
				humanBytes(f.StreamWindowBytes), humanBytes(f.SessionWindowBytes), humanBytes(f.MaxSessionBufferBytes), humanBytes(f.MaxStreamBufferBytes)),
			"lower the earlier window or raise the later buffer/window so the chain holds")
	}

	// Frame chain: 1024 <= multi <= data <= single <=
	// min(max_frame, 64KiB).
	frameCeiling := min(f.MaxFrameBytes, 64<<10)
	if f.MultiStreamFrameBytes < 1024 ||
		f.DataFrameBytes < f.MultiStreamFrameBytes ||
		f.SingleStreamFrameBytes < f.DataFrameBytes ||
		f.SingleStreamFrameBytes > frameCeiling {
		c.add("flow.frame_chain", "flow.multi_stream_frame_bytes", humanBytes(f.MultiStreamFrameBytes),
			fmt.Sprintf("frame sizes must satisfy 1024 <= multi_stream (%s) <= data (%s) <= single_stream (%s) <= min(max_frame_bytes, 64KiB) (%s)",
				humanBytes(f.MultiStreamFrameBytes), humanBytes(f.DataFrameBytes), humanBytes(f.SingleStreamFrameBytes), humanBytes(frameCeiling)),
			"order the frame sizes multi <= data <= single and keep single within the ceiling")
	}
}

func checkPadding(c *collector, pad PaddingConfig, maxFrameBytes int) {
	if pad.Mode != "prefix" && pad.Mode != "sustained" {
		c.add("transport.padding.mode.invalid", "transport.padding.mode", pad.Mode,
			"must be \"prefix\" or \"sustained\"",
			"set transport.padding.mode to \"sustained\" (the default) or \"prefix\"")
	}
	if pad.IdleMinSeconds < 1 || pad.IdleMaxSeconds < pad.IdleMinSeconds || pad.IdleMaxSeconds > 3600 {
		c.add("transport.padding.idle_range", "transport.padding.idle_min_seconds", humanSeconds(pad.IdleMinSeconds),
			fmt.Sprintf("must satisfy 1 <= idle_min_seconds (%s) <= idle_max_seconds (%s) <= 3600s",
				humanSeconds(pad.IdleMinSeconds), humanSeconds(pad.IdleMaxSeconds)),
			"raise idle_max_seconds to at least idle_min_seconds, within 3600s")
	}
	chaffCeiling := min(1024, maxFrameBytes)
	if pad.ChaffBytes < 8 || pad.ChaffBytes > chaffCeiling {
		c.add("transport.padding.chaff_bytes.range", "transport.padding.chaff_bytes", humanBytes(pad.ChaffBytes),
			fmt.Sprintf("must be between %s and %s (the ceiling is min(1024, flow.max_frame_bytes))",
				humanBytes(8), humanBytes(chaffCeiling)),
			"set transport.padding.chaff_bytes within the range (64 is the default)")
	}
	if pad.MaxOverheadPercent < 1 || pad.MaxOverheadPercent > 100 {
		c.add("transport.padding.max_overhead_percent.range", "transport.padding.max_overhead_percent", humanInt(pad.MaxOverheadPercent),
			"must be between 1 and 100",
			"set transport.padding.max_overhead_percent within the range (25 is the default)")
	}
}

func checkNetwork(c *collector, n NetworkConfig) {
	if n.DialTimeoutSeconds < 0 || n.DialTimeoutSeconds > maxNetworkTimeoutSeconds {
		c.add("transport.network.dial_timeout_seconds.range", "transport.network.dial_timeout_seconds", humanSeconds(n.DialTimeoutSeconds),
			fmt.Sprintf("must be between 0s and %ds", maxNetworkTimeoutSeconds),
			"set transport.network.dial_timeout_seconds within the range")
	}
	if n.HandshakeTimeoutSeconds < 0 || n.HandshakeTimeoutSeconds > maxNetworkTimeoutSeconds {
		c.add("transport.network.handshake_timeout_seconds.range", "transport.network.handshake_timeout_seconds", humanSeconds(n.HandshakeTimeoutSeconds),
			fmt.Sprintf("must be between 0s and %ds", maxNetworkTimeoutSeconds),
			"set transport.network.handshake_timeout_seconds within the range")
	}
	if n.TCPKeepaliveSeconds < 0 || n.TCPKeepaliveSeconds > maxNetworkTimeoutSeconds {
		c.add("transport.network.tcp_keepalive_seconds.range", "transport.network.tcp_keepalive_seconds", humanSeconds(n.TCPKeepaliveSeconds),
			fmt.Sprintf("must be between 0s and %ds", maxNetworkTimeoutSeconds),
			"set transport.network.tcp_keepalive_seconds within the range (60 is the default)")
	}
}

// checkNetworkRequired adds the file-level requirement that
// the two timeouts be positive: a loaded configuration with a
// zero timeout would silently fall back at runtime, which the
// file schema does not allow to pass unnoticed. (Programmatic
// construction keeps the runtime fallback instead.)
func checkNetworkRequired(c *collector, n NetworkConfig) {
	if n.DialTimeoutSeconds == 0 {
		c.add("transport.network.dial_timeout_seconds.positive", "transport.network.dial_timeout_seconds", humanSeconds(0),
			"must be positive in a configuration file",
			"set transport.network.dial_timeout_seconds to the dial budget, e.g. 10")
	}
	if n.HandshakeTimeoutSeconds == 0 {
		c.add("transport.network.handshake_timeout_seconds.positive", "transport.network.handshake_timeout_seconds", humanSeconds(0),
			"must be positive in a configuration file",
			"set transport.network.handshake_timeout_seconds to the handshake budget, e.g. 10")
	}
}

func checkHeartbeat(c *collector, hb HeartbeatConfig) {
	if hb.MinIntervalSeconds < 1 || hb.MinIntervalSeconds > maxHeartbeatInterval {
		c.add("session.heartbeat.min_interval_seconds.range", "session.heartbeat.min_interval_seconds", humanSeconds(hb.MinIntervalSeconds),
			fmt.Sprintf("must be between 1s and %ds", maxHeartbeatInterval),
			"set session.heartbeat.min_interval_seconds within the range (30 is the default)")
	}
	if hb.MaxIntervalSeconds < 1 || hb.MaxIntervalSeconds > maxHeartbeatInterval {
		c.add("session.heartbeat.max_interval_seconds.range", "session.heartbeat.max_interval_seconds", humanSeconds(hb.MaxIntervalSeconds),
			fmt.Sprintf("must be between 1s and %ds", maxHeartbeatInterval),
			"set session.heartbeat.max_interval_seconds within the range (90 is the default)")
	}
	if hb.MaxIntervalSeconds < hb.MinIntervalSeconds {
		c.add("session.heartbeat.interval_order", "session.heartbeat.max_interval_seconds", humanSeconds(hb.MaxIntervalSeconds),
			fmt.Sprintf("must be at least session.heartbeat.min_interval_seconds (%s)", humanSeconds(hb.MinIntervalSeconds)),
			"raise max_interval_seconds or lower min_interval_seconds")
	}
	if hb.MaxMisses < 0 || hb.MaxMisses > maxHeartbeatMissLimit {
		c.add("session.heartbeat.max_misses.range", "session.heartbeat.max_misses", humanInt(hb.MaxMisses),
			fmt.Sprintf("must be between 0 and %d (0 selects the default of %d)", maxHeartbeatMissLimit, DefaultHeartbeatMaxMisses),
			"set session.heartbeat.max_misses within the range")
	}
}

func checkOpen(c *collector, open OpenConfig, maxConcurrentStreams int) {
	switch open.EffectiveMode() {
	case OpenModeSync, OpenModeAsync, OpenModeOptimistic:
	default:
		c.add("session.open.mode.invalid", "session.open.mode", open.Mode,
			"must be \"sync\", \"async\" or \"optimistic\"",
			"set session.open.mode to one of the three modes (\"optimistic\" is the default)")
		return
	}

	if open.MaxPendingStreams == nil {
		return
	}

	v := *open.MaxPendingStreams
	if open.EffectiveMode() == OpenModeSync {
		c.add("session.open.max_pending_streams.sync_mode", "session.open.max_pending_streams", humanInt(v),
			"must not be configured under mode \"sync\": two-phase opening is off, so the budget would never be used",
			"remove session.open.max_pending_streams, or switch session.open.mode to \"async\"/\"optimistic\"")
		return
	}
	if v < 1 || v > maxConcurrentStreams {
		c.add("session.open.max_pending_streams.range", "session.open.max_pending_streams", humanInt(v),
			fmt.Sprintf("must satisfy 1 <= max_pending_streams <= session.max_concurrent_streams (%d)", maxConcurrentStreams),
			"set session.open.max_pending_streams within the range, or omit it for the default min(32, max_concurrent_streams)")
	}
}

// ---------------------------------------------------------------------------
// Full validation (file loads and the exported Validate*
// entry points)
// ---------------------------------------------------------------------------

func validateServer(cfg *ServerConfig, present map[string]bool) error {
	c := &collector{present: present}

	checkDeploymentID(c, cfg.Identity.DeploymentID)
	checkRequiredPath(c, "identity.master_secret_file.required", "identity.master_secret_file", cfg.Identity.MasterSecretFile)

	if len(cfg.Identity.Devices) == 0 {
		c.add("identity.devices.required", "identity.devices", "",
			"at least one device must be configured",
			"add at least one entry to identity.devices")
	}
	if len(cfg.Identity.Devices) > MaxDeviceID+1 {
		c.add("identity.devices.too_many", "identity.devices", humanInt(len(cfg.Identity.Devices)),
			fmt.Sprintf("at most %d devices can be configured (device IDs span %d-%d)", MaxDeviceID+1, MinDeviceID, MaxDeviceID),
			"remove devices so the table fits the ID range")
	}
	seen := make(map[int]struct{}, len(cfg.Identity.Devices))
	for i, device := range cfg.Identity.Devices {
		base := fmt.Sprintf("identity.devices[%d]", i)
		if device.ID < MinDeviceID || device.ID > MaxDeviceID {
			c.add("identity.devices.id_range", base+".id", humanInt(device.ID),
				fmt.Sprintf("device ID must be between %d and %d", MinDeviceID, MaxDeviceID),
				"assign the device an ID in the range")
		}
		if _, exists := seen[device.ID]; exists {
			c.add("identity.devices.id_duplicate", base+".id", humanInt(device.ID),
				"device IDs must be unique",
				"give each device a distinct ID")
		}
		seen[device.ID] = struct{}{}
		if strings.TrimSpace(device.Name) == "" {
			c.add("identity.devices.name_required", base+".name", "",
				"device name cannot be empty (it is the operator-facing label for this device)",
				"set a name for the device")
		}
		if device.Enabled {
			checkRequiredPath(c, "identity.devices.public_key_file.required", base+".public_key_file", device.PublicKeyFile)
		}
	}

	checkAddress(c, "listen.address.invalid", "listen.address", cfg.Listen.Address)
	if cfg.Listen.Fallback.Enabled {
		checkAddress(c, "listen.fallback.address.invalid", "listen.fallback.address", cfg.Listen.Fallback.Address)
	}

	tlsCfg := cfg.Transport.TLS
	checkRequiredPath(c, "transport.tls.cert_file.required", "transport.tls.cert_file", tlsCfg.CertFile)
	checkRequiredPath(c, "transport.tls.key_file.required", "transport.tls.key_file", tlsCfg.KeyFile)
	checkTLSVersion(c, "transport.tls.min_version", tlsCfg.MinVersion)
	checkTLSVersion(c, "transport.tls.max_version", tlsCfg.MaxVersion)

	s := cfg.Session
	if s.IdleTimeoutSeconds < 1 || s.IdleTimeoutSeconds > maxNegotiatedIdleTimeoutSeconds {
		c.add("session.idle_timeout_seconds.range", "session.idle_timeout_seconds", humanSeconds(s.IdleTimeoutSeconds),
			fmt.Sprintf("must be between 1s and %ds (the upper bound is the negotiation layer's limit)", maxNegotiatedIdleTimeoutSeconds),
			"set session.idle_timeout_seconds within the range (300 is the default)")
	}
	if s.MaxLifetimeSeconds < minSessionLifetime || s.MaxLifetimeSeconds > maxSessionLifetime {
		c.add("session.max_lifetime_seconds.range", "session.max_lifetime_seconds", humanSeconds(s.MaxLifetimeSeconds),
			fmt.Sprintf("must be between %ds and %ds", minSessionLifetime, maxSessionLifetime),
			"set session.max_lifetime_seconds within the range")
	}
	if s.MaxSessions < 1 || s.MaxSessions > maxAllowedSessions {
		c.add("session.max_sessions.range", "session.max_sessions", humanInt(s.MaxSessions),
			fmt.Sprintf("must be between 1 and %d", maxAllowedSessions),
			"set session.max_sessions within the range (128 is the default)")
	}
	if s.MaxConcurrentStreams < 1 || s.MaxConcurrentStreams > maxNegotiatedStreams {
		c.add("session.max_concurrent_streams.range", "session.max_concurrent_streams", humanInt(s.MaxConcurrentStreams),
			fmt.Sprintf("must be between 1 and %d (the upper bound is the negotiation layer's limit)", maxNegotiatedStreams),
			"set session.max_concurrent_streams within the range (64 is the default)")
	}
	if s.MaxTotalStreams < 1 || s.MaxTotalStreams > maxReuseLimit {
		c.add("session.max_total_streams.range", "session.max_total_streams", humanInt(s.MaxTotalStreams),
			fmt.Sprintf("must be between 1 and %d (the upper bound is the negotiation layer's limit)", maxReuseLimit),
			"set session.max_total_streams within the range (2048 is the default)")
	}
	if s.MaxTotalStreams < s.MaxConcurrentStreams {
		c.add("session.streams_order", "session.max_total_streams", humanInt(s.MaxTotalStreams),
			fmt.Sprintf("must be at least session.max_concurrent_streams (%d): negotiation requires the cumulative limit to cover the concurrency limit", s.MaxConcurrentStreams),
			"raise session.max_total_streams or lower session.max_concurrent_streams")
	}
	if s.MinProtocolVersion < 1 || s.MinProtocolVersion > 2 {
		c.add("session.min_protocol_version.range", "session.min_protocol_version", humanInt(s.MinProtocolVersion),
			"must be 1 or 2 (the supported protocol version range)",
			"set session.min_protocol_version to 1 (the default) or 2")
	}
	checkHeartbeat(c, s.Heartbeat)
	checkOpen(c, s.Open, s.MaxConcurrentStreams)

	checkNetwork(c, cfg.Transport.Network)
	checkNetworkRequired(c, cfg.Transport.Network)
	checkFlow(c, cfg.Flow)
	checkPadding(c, cfg.Transport.Padding, cfg.Flow.MaxFrameBytes)

	u := cfg.UDP
	checkUDPRanges(c, u)
	if u.Enabled {
		// Enabled UDP with zero fields was default-filled
		// before validation, so the ranges above already ran
		// against the effective values.
	}

	for i, prefix := range cfg.Egress.Allow {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			c.add("egress.allow.canonical", fmt.Sprintf("egress.allow[%d]", i), prefix.String(),
				"must be a canonical IPv4 or IPv6 CIDR (the masked network address)",
				"write the prefix in masked form, e.g. 203.0.113.0/24")
		}
	}

	if cfg.Observability.SummaryIntervalSeconds < 0 || cfg.Observability.SummaryIntervalSeconds > 86400 {
		c.add("observability.summary_interval_seconds.range", "observability.summary_interval_seconds", humanSeconds(cfg.Observability.SummaryIntervalSeconds),
			"must be between 0s (disabled) and 86400s",
			"set observability.summary_interval_seconds within the range (0 disables the summary)")
	}

	return c.result("server")
}

// checkUDPRanges validates the UDP group's fields whenever
// they carry values. A disabled group with explicitly written
// out-of-range values is still an error — being disabled must
// not hide a broken value from the operator — while absent
// (zero) fields of a disabled group are simply unset.
func checkUDPRanges(c *collector, u UDPConfig) {
	if u.Enabled || u.MaxDatagramBytes != 0 {
		if u.MaxDatagramBytes < 512 || u.MaxDatagramBytes > 65507 {
			c.add("udp.max_datagram_bytes.range", "udp.max_datagram_bytes", humanBytes(u.MaxDatagramBytes),
				fmt.Sprintf("must be between %s and %s", humanBytes(512), humanBytes(65507)),
				"set udp.max_datagram_bytes within the range (65507 is the default when UDP is enabled)")
		}
	}
	if u.Enabled || u.IdleTimeoutSeconds != 0 {
		if u.IdleTimeoutSeconds < 1 || u.IdleTimeoutSeconds > 86400 {
			c.add("udp.idle_timeout_seconds.range", "udp.idle_timeout_seconds", humanSeconds(u.IdleTimeoutSeconds),
				"must be between 1s and 86400s",
				"set udp.idle_timeout_seconds within the range (60 is the default when UDP is enabled)")
		}
	}
	if u.Enabled || u.MaxAssociations != 0 {
		if u.MaxAssociations < 1 || u.MaxAssociations > 65536 {
			c.add("udp.max_associations.range", "udp.max_associations", humanInt(u.MaxAssociations),
				"must be between 1 and 65536",
				"set udp.max_associations within the range (256 is the default when UDP is enabled)")
		}
	}
}

func validateClient(cfg *ClientConfig, present map[string]bool) error {
	c := &collector{present: present}

	checkDeploymentID(c, cfg.Identity.DeploymentID)
	checkRequiredPath(c, "identity.master_secret_file.required", "identity.master_secret_file", cfg.Identity.MasterSecretFile)

	if cfg.Identity.Device.ID < MinDeviceID || cfg.Identity.Device.ID > MaxDeviceID {
		c.add("identity.device.id_range", "identity.device.id", humanInt(cfg.Identity.Device.ID),
			fmt.Sprintf("device ID must be between %d and %d", MinDeviceID, MaxDeviceID),
			"assign the device an ID in the range")
	}
	checkRequiredPath(c, "identity.device.private_key_file.required", "identity.device.private_key_file", cfg.Identity.Device.PrivateKeyFile)

	checkAddress(c, "server.address.invalid", "server.address", cfg.Server.Address)

	tlsCfg := cfg.Transport.TLS
	if !tlsCfg.Enabled {
		c.add("transport.tls.enabled.required", "transport.tls.enabled", "false",
			"TLS must be enabled on a client; there is no plaintext mode",
			"set transport.tls.enabled to true (or remove the key)")
	}
	if strings.TrimSpace(tlsCfg.ServerName) == "" {
		c.add("transport.tls.server_name.required", "transport.tls.server_name", "",
			"server_name cannot be empty: it is the name the server certificate is verified against",
			"set transport.tls.server_name to the server's certificate name")
	} else if strings.ContainsAny(tlsCfg.ServerName, "\r\n\t /") {
		c.add("transport.tls.server_name.invalid", "transport.tls.server_name", "",
			"server_name contains invalid characters",
			"remove whitespace, slashes and control characters from server_name")
	}
	if tlsCfg.InsecureSkipVerify {
		c.add("transport.tls.insecure_skip_verify.forbidden", "transport.tls.insecure_skip_verify", "true",
			"certificate verification is always on; insecure_skip_verify must be false",
			"set transport.tls.insecure_skip_verify to false (or remove the key)")
	}
	switch tlsCfg.Fingerprint {
	case "", FingerprintChrome, FingerprintGo:
	default:
		c.add("transport.tls.fingerprint.invalid", "transport.tls.fingerprint", tlsCfg.Fingerprint,
			fmt.Sprintf("must be %q or %q", FingerprintChrome, FingerprintGo),
			"set transport.tls.fingerprint to \"chrome\" (the default) or \"go\"")
	}
	checkTLSVersion(c, "transport.tls.min_version", tlsCfg.MinVersion)
	checkTLSVersion(c, "transport.tls.max_version", tlsCfg.MaxVersion)

	checkAddress(c, "listen.address.invalid", "listen.address", cfg.Listen.Address)
	if !cfg.Listen.AllowNonLoopback {
		host, _, err := net.SplitHostPort(cfg.Listen.Address)
		if err == nil && !net.ParseIP(host).IsLoopback() {
			c.add("listen.address.loopback_required", "listen.address", cfg.Listen.Address,
				"the local listener must bind a loopback IP unless listen.allow_non_loopback is true",
				"bind a loopback address (e.g. 127.0.0.1) or set listen.allow_non_loopback to true")
		}
	}
	if !strings.EqualFold(cfg.Listen.Protocol, "socks5") {
		c.add("listen.protocol.unsupported", "listen.protocol", cfg.Listen.Protocol,
			"only \"socks5\" is supported",
			"set listen.protocol to \"socks5\" (or omit it: \"socks5\" is the default)")
	}

	pool := cfg.Session.Pool
	if pool.MinSessions < 1 {
		c.add("session.pool.min_sessions.positive", "session.pool.min_sessions", humanInt(pool.MinSessions),
			"must be positive",
			"set session.pool.min_sessions to at least 1 (4 is the default)")
	}
	if pool.MaxSessions < pool.MinSessions {
		c.add("session.pool.sessions_order", "session.pool.max_sessions", humanInt(pool.MaxSessions),
			fmt.Sprintf("must be at least session.pool.min_sessions (%d)", pool.MinSessions),
			"raise session.pool.max_sessions or lower session.pool.min_sessions")
	}
	if pool.MaxSessions > maxPoolSessions {
		c.add("session.pool.max_sessions.range", "session.pool.max_sessions", humanInt(pool.MaxSessions),
			fmt.Sprintf("must not exceed %d", maxPoolSessions),
			"set session.pool.max_sessions within the range")
	}
	if pool.MaxConcurrentStreams < 1 || pool.MaxConcurrentStreams > maxPoolStreams {
		c.add("session.pool.max_concurrent_streams.range", "session.pool.max_concurrent_streams", humanInt(pool.MaxConcurrentStreams),
			fmt.Sprintf("must be between 1 and %d", maxPoolStreams),
			"set session.pool.max_concurrent_streams within the range (64 is the default)")
	}
	checkHeartbeat(c, cfg.Session.Heartbeat)

	checkNetwork(c, cfg.Transport.Network)
	checkNetworkRequired(c, cfg.Transport.Network)
	checkFlow(c, cfg.Flow)
	checkPadding(c, cfg.Transport.Padding, cfg.Flow.MaxFrameBytes)

	return c.result("client")
}

// ---------------------------------------------------------------------------
// Invariant validation for programmatic construction
// (ApplyDefaults). This preserves the acceptance surface of
// the former ApplyV2Defaults: the shared data-path invariants
// (flow chain, frame chain, padding, stream-limit ranges that
// used to live in the protocol section) are enforced, while
// host-environment requirements (files, addresses, listeners)
// are left to the file validators and the constructors' own
// checks — adapters such as xray's build configurations whose
// listener and key material are hosted elsewhere.
// ---------------------------------------------------------------------------

func validateServerInvariants(cfg *ServerConfig) error {
	c := &collector{}
	checkDeploymentID(c, cfg.Identity.DeploymentID)
	s := cfg.Session
	if s.MaxSessions < 1 || s.MaxSessions > maxAllowedSessions {
		c.add("session.max_sessions.range", "session.max_sessions", humanInt(s.MaxSessions),
			fmt.Sprintf("must be between 1 and %d", maxAllowedSessions),
			"set session.max_sessions within the range (128 is the default)")
	}
	if s.MaxConcurrentStreams < 1 || s.MaxConcurrentStreams > maxNegotiatedStreams {
		c.add("session.max_concurrent_streams.range", "session.max_concurrent_streams", humanInt(s.MaxConcurrentStreams),
			fmt.Sprintf("must be between 1 and %d (the upper bound is the negotiation layer's limit)", maxNegotiatedStreams),
			"set session.max_concurrent_streams within the range (64 is the default)")
	}
	if s.MinProtocolVersion < 1 || s.MinProtocolVersion > 2 {
		c.add("session.min_protocol_version.range", "session.min_protocol_version", humanInt(s.MinProtocolVersion),
			"must be 1 or 2 (the supported protocol version range)",
			"set session.min_protocol_version to 1 (the default) or 2")
	}
	checkFlow(c, cfg.Flow)
	checkPadding(c, cfg.Transport.Padding, cfg.Flow.MaxFrameBytes)
	return c.result("server")
}

func validateClientInvariants(cfg *ClientConfig) error {
	c := &collector{}
	checkDeploymentID(c, cfg.Identity.DeploymentID)
	checkFlow(c, cfg.Flow)
	checkPadding(c, cfg.Transport.Padding, cfg.Flow.MaxFrameBytes)
	return c.result("client")
}

// ---------------------------------------------------------------------------
// Exported validators (programmatic API parity with the
// former ValidateServer / ValidateClient): validate a copy
// with defaults applied, leaving the caller's value untouched.
// ---------------------------------------------------------------------------

// ValidateServer validates all server configuration fields.
func ValidateServer(cfg *ServerConfig) error {
	if cfg == nil {
		return fmt.Errorf("server configuration cannot be nil")
	}

	copyCfg := *cfg
	copyCfg.resolveDefaults()
	return validateServer(&copyCfg, nil)
}

// ValidateClient validates all client configuration fields.
func ValidateClient(cfg *ClientConfig) error {
	if cfg == nil {
		return fmt.Errorf("client configuration cannot be nil")
	}

	copyCfg := *cfg
	copyCfg.resolveDefaults()
	return validateClient(&copyCfg, nil)
}
