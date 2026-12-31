// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/v2.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Default values for the configuration schema. Every default
// is defined exactly once, here, and consumed by the loaders,
// the programmatic constructors (session.NewServer /
// NewClient via ApplyDefaults) and the xray adapter. Changing
// a default means changing it here only.
const (
	DefaultRelayBufferSize = 256 << 10

	// Client session-pool defaults.
	DefaultPoolMinSessions          = 4
	DefaultPoolMaxSessions          = 4
	DefaultPoolMaxStreamsPerSession = 64
	DefaultPoolPrewarm              = false

	// Server session defaults. The cumulative stream default
	// and the idle-timeout default are the negotiation layer's
	// own defaults (internal/protocol), referenced — not
	// restated — so the layers cannot drift.
	DefaultMaxSessions          = 128
	DefaultMaxConcurrentStreams = 64
	DefaultMaxTotalStreams      = protocol.DefaultReuseLimit
	DefaultIdleTimeoutSeconds   = protocol.DefaultIdleTimeoutSeconds
	DefaultMinProtocolVersion   = 1

	// Heartbeat defaults: the controller parameters in effect
	// when a heartbeat key is absent (identical on both sides,
	// as before the keys existed).
	DefaultHeartbeatMinIntervalSeconds = 30
	DefaultHeartbeatMaxIntervalSeconds = 90
	DefaultHeartbeatMaxMisses          = 3

	// DefaultTCPKeepaliveSeconds is the keepalive period the
	// dialers apply when transport.network.tcp_keepalive_seconds
	// is absent — the value the dialers used unconditionally
	// before the key was wired.
	DefaultTCPKeepaliveSeconds = 60

	// UDP defaults, applied only when UDP is enabled.
	DefaultUDPMaxDatagramBytes   = 65507
	DefaultUDPIdleTimeoutSeconds = 60
	DefaultUDPMaxAssociations    = 256

	// DefaultListenProtocol is the only local proxy protocol
	// the standalone client serves.
	DefaultListenProtocol = "socks5"

	// Window defaults are sized for high-BDP paths: a single
	// stream is credit-capped at window/RTT, so 256 KiB would
	// throttle a 65 ms path to ~30 Mbps. 2 MiB per stream /
	// 16 MiB per session keeps >100 Mbps reachable at
	// trans-Pacific RTTs; the windows are credit caps, not
	// preallocated buffers (actual buffering stays bounded by
	// the max_buffer settings).
	DefaultStreamWindow  = 8 << 20
	DefaultSessionWindow = 64 << 20

	// Frame quanta: the multi-stream size stays large because
	// every frame pays a fixed cost (header, fair-queue
	// scheduling, TLS record, syscalls); an 8 KiB quantum cost
	// ~30% aggregate throughput on multi-stream uploads in
	// bench A/B tests.
	DefaultDataFrameSize         = 32 << 10
	DefaultMultiStreamFrameSize  = 32 << 10
	DefaultSingleStreamFrameSize = 64 << 10
)

// PaddingConfig contains the traffic-padding parameters. It is
// part of the transport group on both roles.
type PaddingConfig struct {
	Mode               string `json:"mode,omitempty"`
	IdleMinSeconds     int    `json:"idle_min_seconds,omitempty"`
	IdleMaxSeconds     int    `json:"idle_max_seconds,omitempty"`
	ChaffBytes         int    `json:"chaff_bytes,omitempty"`
	MaxOverheadPercent int    `json:"max_overhead_percent,omitempty"`
}

func defaultInt(v *int, d int) {
	if *v == 0 {
		*v = d
	}
}

// defaultTLSVersion fills an absent TLS version with the only
// supported one.
func defaultTLSVersion(v *string) {
	if *v == "" {
		*v = "1.3"
	}
}

// applyCommonDefaults fills the groups both roles share:
// flow, transport.network and transport.padding. Default
// derivation may depend on other (already filled) values —
// the window and frame defaults below are functions of the
// buffer and frame ceilings — but it only ever fills
// absent/zero fields; an explicit value is never rewritten.
func applyCommonDefaults(flow *FlowConfig, network *NetworkConfig, pad *PaddingConfig) {
	defaultInt(&flow.MaxFrameBytes, 1<<20)
	defaultInt(&flow.MaxStreamBufferBytes, 8<<20)
	defaultInt(&flow.MaxSessionBufferBytes, 64<<20)
	if flow.StreamWindowBytes == 0 {
		flow.StreamWindowBytes = min(DefaultStreamWindow, flow.MaxStreamBufferBytes)
	}
	if flow.SessionWindowBytes == 0 {
		flow.SessionWindowBytes = min(DefaultSessionWindow, flow.MaxSessionBufferBytes)
	}
	if flow.DataFrameBytes == 0 {
		flow.DataFrameBytes = min(DefaultDataFrameSize, flow.MaxFrameBytes)
	}
	if flow.MultiStreamFrameBytes == 0 {
		flow.MultiStreamFrameBytes = min(DefaultMultiStreamFrameSize, flow.DataFrameBytes)
	}
	if flow.SingleStreamFrameBytes == 0 {
		flow.SingleStreamFrameBytes = max(flow.DataFrameBytes, min(DefaultSingleStreamFrameSize, flow.MaxFrameBytes))
	}
	defaultInt(&flow.RelayBufferBytes, DefaultRelayBufferSize)

	defaultInt(&network.TCPKeepaliveSeconds, DefaultTCPKeepaliveSeconds)

	if pad.Mode == "" {
		pad.Mode = "sustained"
	}
	defaultInt(&pad.IdleMinSeconds, 8)
	defaultInt(&pad.IdleMaxSeconds, 20)
	defaultInt(&pad.ChaffBytes, 64)
	defaultInt(&pad.MaxOverheadPercent, 25)
}

func applyHeartbeatDefaults(hb *HeartbeatConfig) {
	defaultInt(&hb.MinIntervalSeconds, DefaultHeartbeatMinIntervalSeconds)
	defaultInt(&hb.MaxIntervalSeconds, DefaultHeartbeatMaxIntervalSeconds)
	defaultInt(&hb.MaxMisses, DefaultHeartbeatMaxMisses)
}

// resolveDefaults fills every absent/zero field of a server
// configuration with its default, producing the effective
// configuration the validators then check. It performs no
// validation and reports no errors: illegal explicit values
// survive filling untouched and are rejected by validate.go.
func (c *ServerConfig) resolveDefaults() {
	s := &c.Session
	defaultInt(&s.IdleTimeoutSeconds, DefaultIdleTimeoutSeconds)
	defaultInt(&s.MaxSessions, DefaultMaxSessions)
	defaultInt(&s.MaxConcurrentStreams, DefaultMaxConcurrentStreams)
	defaultInt(&s.MaxTotalStreams, DefaultMaxTotalStreams)
	defaultInt(&s.MinProtocolVersion, DefaultMinProtocolVersion)
	applyHeartbeatDefaults(&s.Heartbeat)
	if s.Open.Mode == "" {
		s.Open.Mode = OpenModeOptimistic
	}

	defaultTLSVersion(&c.Transport.TLS.MinVersion)
	defaultTLSVersion(&c.Transport.TLS.MaxVersion)

	if c.Listen.Fallback.Enabled && c.Listen.Fallback.Address == "" {
		c.Listen.Fallback.Address = DefaultFallbackAddress
	}

	if c.UDP.Enabled {
		defaultInt(&c.UDP.MaxDatagramBytes, DefaultUDPMaxDatagramBytes)
		defaultInt(&c.UDP.IdleTimeoutSeconds, DefaultUDPIdleTimeoutSeconds)
		defaultInt(&c.UDP.MaxAssociations, DefaultUDPMaxAssociations)
	}

	applyCommonDefaults(&c.Flow, &c.Transport.Network, &c.Transport.Padding)
}

// resolveDefaults fills every absent/zero field of a client
// configuration. See the server variant.
func (c *ClientConfig) resolveDefaults() {
	applyHeartbeatDefaults(&c.Session.Heartbeat)

	pool := &c.Session.Pool
	if pool.MaxSessions == 0 {
		pool.MaxSessions = DefaultPoolMaxSessions
	}
	if pool.MinSessions == 0 {
		pool.MinSessions = min(DefaultPoolMinSessions, pool.MaxSessions)
	}
	if pool.MaxConcurrentStreams == 0 {
		pool.MaxConcurrentStreams = DefaultPoolMaxStreamsPerSession
	}

	defaultTLSVersion(&c.Transport.TLS.MinVersion)
	defaultTLSVersion(&c.Transport.TLS.MaxVersion)

	if c.Listen.Protocol == "" {
		c.Listen.Protocol = DefaultListenProtocol
	}

	applyCommonDefaults(&c.Flow, &c.Transport.Network, &c.Transport.Padding)
}

// ApplyDefaults fills defaults and validates the shared
// data-path invariants, for programmatic construction (the
// session constructors and the xray adapter build
// configurations in code rather than loading files). It
// preserves the acceptance surface of the former
// ApplyV2Defaults: defaults plus the invariant checks, while
// the full file validation (required files, addresses,
// listeners) belongs to the loaders and Validate*. Source
// annotation is unavailable on this path — every value is
// programmatic — and diagnostics omit it rather than guess.
func (c *ServerConfig) ApplyDefaults() error {
	c.resolveDefaults()
	return validateServerInvariants(c)
}

// ApplyDefaults is the client counterpart of the server
// method above.
func (c *ClientConfig) ApplyDefaults() error {
	c.resolveDefaults()
	return validateClientInvariants(c)
}
