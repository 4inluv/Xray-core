// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/config.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
)

const (
	maxConfigSize = 1 << 20
)

// DefaultFallbackAddress is the default real-site backend that
// unauthenticated connections are relayed to.
const DefaultFallbackAddress = "127.0.0.1:8443"

// MinDeviceID and MaxDeviceID bound the device IDs a
// configuration may assign. The range is part of the
// configuration contract defined once here: the validators in
// this package enforce it, and adapters in other repositories
// (the xray outbound) enforce the same bounds sourced from
// these constants wherever this package is importable.
const (
	MinDeviceID = 0
	MaxDeviceID = 15
)

// ServerConfig contains all server-side configuration.
type ServerConfig struct {
	// EgressAllow lists explicit exceptions to the server's default deny rules.
	EgressAllow []netip.Prefix `json:"egress_allow,omitempty"`

	DeploymentID     string         `json:"deployment_id,omitempty"`
	RelayBufferSize  int            `json:"relay_buffer_size,omitempty"`
	Padding          PaddingConfig  `json:"padding,omitempty"`
	Listen           string         `json:"listen"`
	TLS              TLSConfig      `json:"tls"`
	MasterSecretFile string         `json:"master_secret_file"`
	Devices          []DeviceConfig `json:"devices"`
	Protocol         ProtocolConfig `json:"protocol"`
	Session          SessionConfig  `json:"session"`
	Network          NetworkConfig  `json:"network"`
	UDP              UDPConfig      `json:"udp"`
	Fallback         FallbackConfig `json:"fallback"`
	Logging          LoggingConfig  `json:"logging"`
}

// ClientConfig contains all client-side configuration.
type ClientConfig struct {
	DeploymentID     string              `json:"deployment_id,omitempty"`
	RelayBufferSize  int                 `json:"relay_buffer_size,omitempty"`
	Padding          PaddingConfig       `json:"padding,omitempty"`
	Protocol         ProtocolConfig      `json:"protocol,omitempty"`
	Server           string              `json:"server"`
	TLS              TLSConfig           `json:"tls"`
	Device           ClientDeviceConfig  `json:"device"`
	MasterSecretFile string              `json:"master_secret_file"`
	Local            LocalConfig         `json:"local"`
	SessionPool      SessionPoolConfig   `json:"session_pool"`
	Session          ClientSessionConfig `json:"session,omitempty"`
	Network          NetworkConfig       `json:"network"`
	Logging          LoggingConfig       `json:"logging"`
}

// TLSConfig contains TLS configuration shared by client and server.
type TLSConfig struct {
	Enabled            bool   `json:"enabled"`
	ServerName         string `json:"server_name"`
	CertFile           string `json:"cert_file"`
	KeyFile            string `json:"key_file"`
	MinVersion         string `json:"min_version"`
	MaxVersion         string `json:"max_version"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	RootCAFile         string `json:"root_ca_file"`

	// Fingerprint selects the client TLS stack shape: "chrome"
	// (the default, and the only meaningful value on clients)
	// presents a current Chrome ClientHello via uTLS; "go" uses
	// the standard library stack. Servers ignore it.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ClientHello fingerprint modes for TLSConfig.Fingerprint.
const (
	FingerprintChrome = "chrome"
	FingerprintGo     = "go"
)

// DeviceConfig represents a device registered on the server.
type DeviceConfig struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	PublicKeyFile string `json:"public_key_file"`
	Enabled       bool   `json:"enabled"`
}

// ClientDeviceConfig represents the client's device identity.
type ClientDeviceConfig struct {
	ID             int    `json:"id"`
	PrivateKeyFile string `json:"private_key_file"`
}

// ProtocolConfig contains protocol resource limits.
type ProtocolConfig struct {
	InitialStreamWindow   int `json:"initial_stream_window,omitempty"`
	InitialSessionWindow  int `json:"initial_session_window,omitempty"`
	DataFrameSize         int `json:"data_frame_size,omitempty"`
	MultiStreamFrameSize  int `json:"multi_stream_frame_size,omitempty"`
	SingleStreamFrameSize int `json:"single_stream_frame_size,omitempty"`
	MinVersion            int `json:"min_version"`
	MaxFrameSize          int `json:"max_frame_size"`
	MaxStreamsPerSession  int `json:"max_streams_per_session"`
	MaxSessions           int `json:"max_sessions"`
	MaxBufferPerStream    int `json:"max_buffer_per_stream"`
	MaxBufferPerSession   int `json:"max_buffer_per_session"`

	// AsyncOpen and OptimisticOpen are the server-side
	// capability switches for two-phase stream establishment
	// and local optimistic open. They are tri-state pointers
	// so an absent field keeps the deployed default (enabled,
	// matching the behavior before the switches existed)
	// while an explicit false closes the capability at
	// negotiation time — the deployment/rollback gate for the
	// async-open machinery (rework round 2). The two are
	// independent: async may stay on with optimistic off.
	// OptimisticOpen has no effect while AsyncOpen is off
	// (negotiation never confirms it without async open).
	AsyncOpen      *bool `json:"async_open,omitempty"`
	OptimisticOpen *bool `json:"optimistic_open,omitempty"`
}

// AsyncOpenEnabled reports whether the server offers
// two-phase stream establishment. Absent means enabled.
func (c ProtocolConfig) AsyncOpenEnabled() bool {
	return c.AsyncOpen == nil || *c.AsyncOpen
}

// OptimisticOpenEnabled reports whether the server confirms
// local optimistic open. Absent means enabled; negotiation
// still requires AsyncOpenEnabled as well.
func (c ProtocolConfig) OptimisticOpenEnabled() bool {
	return c.OptimisticOpen == nil || *c.OptimisticOpen
}

// SessionConfig contains server-side session parameters.
type SessionConfig struct {
	IdleTimeoutSeconds  int `json:"idle_timeout_seconds"`
	MaxLifetimeSeconds  int `json:"max_lifetime_seconds"`
	ReuseLimit          int `json:"reuse_limit"`
	HeartbeatMinSeconds int `json:"heartbeat_min_seconds"`
	HeartbeatMaxSeconds int `json:"heartbeat_max_seconds"`

	// HeartbeatMissLimit is the number of consecutive heartbeat
	// response timeouts tolerated before a session is torn
	// down. Zero (or absent) selects the default of 3.
	HeartbeatMissLimit int `json:"heartbeat_miss_limit,omitempty"`
}

// ClientSessionConfig contains the client-side session
// parameters that are local to the client (heartbeat is not
// negotiated: each side's controller follows its own
// configuration). All fields are optional; a zero field keeps
// the compiled default (30s/90s interval, miss limit 3), which
// preserves the behavior from before these keys existed.
type ClientSessionConfig struct {
	HeartbeatMinSeconds int `json:"heartbeat_min_seconds,omitempty"`
	HeartbeatMaxSeconds int `json:"heartbeat_max_seconds,omitempty"`

	// HeartbeatMissLimit is the number of consecutive heartbeat
	// response timeouts tolerated before a session is torn
	// down. Zero (or absent) selects the default of 3.
	HeartbeatMissLimit int `json:"heartbeat_miss_limit,omitempty"`
}

// SessionPoolConfig contains client-side session pool parameters.
//
// The defaults for the zero value are defined once in v2.go
// (DefaultPoolMinSessions and companions) and consumed by every
// client face: this package's defaults filler, the session
// pool's own default configuration, and the xray adapter.
type SessionPoolConfig struct {
	// MinSessions is the pool's warm floor: the level the pool
	// keeps available for reuse and the threshold below which
	// idle sessions are not reclaimed as excess.
	//
	// It is NOT a promise that sessions exist: with Prewarm
	// false the pool starts empty, sessions are dialed on
	// demand, and a drained pool is not topped back up to
	// MinSessions in the background. The value bounds
	// idle-session reclamation, and — only with Prewarm true —
	// how many sessions are dialed at startup.
	MinSessions int `json:"min_sessions"`

	// MaxSessions bounds the sessions the pool may hold or
	// have in creation at once.
	MaxSessions int `json:"max_sessions"`

	// MaxStreamsPerSession is the pool-local scheduling cap
	// on concurrent streams per session; the negotiated
	// server-advertised limit still applies on top.
	MaxStreamsPerSession int `json:"max_streams_per_session"`

	// Prewarm dials MinSessions sessions at pool startup
	// instead of letting the pool fill on demand.
	Prewarm bool `json:"prewarm"`
}

// NetworkConfig contains network timeout and keepalive parameters.
type NetworkConfig struct {
	DialTimeoutSeconds      int `json:"dial_timeout_seconds"`
	HandshakeTimeoutSeconds int `json:"handshake_timeout_seconds"`
	ReadTimeoutSeconds      int `json:"read_timeout_seconds"`
	WriteTimeoutSeconds     int `json:"write_timeout_seconds"`
	TCPKeepaliveSeconds     int `json:"tcp_keepalive_seconds"`
}

// UDPConfig contains UDP forwarding limits.
type UDPConfig struct {
	Enabled            bool `json:"enabled"`
	MaxDatagramSize    int  `json:"max_datagram_size"`
	IdleTimeoutSeconds int  `json:"idle_timeout_seconds"`
	MaxAssociations    int  `json:"max_associations"`
}

// FallbackConfig contains the real-site fallback relay parameters.
// When enabled, connections that fail authentication are relayed
// to Address (a TLS backend serving the genuine website) without
// any protocol bytes of our own.
type FallbackConfig struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
}

// LocalConfig contains local proxy listener parameters.
type LocalConfig struct {
	AllowNonLoopbackListen bool   `json:"allow_non_loopback_listen,omitempty"`
	Listen                 string `json:"listen"`
	Protocol               string `json:"protocol"`
}

// LoggingConfig contains logging parameters.
type LoggingConfig struct {
	Level        string `json:"level"`
	CountersOnly bool   `json:"counters_only"`

	// SummaryIntervalSeconds controls the periodic metrics
	// summary emitted by the server. Zero (or absent) disables
	// the summary, preserving full log silence.
	SummaryIntervalSeconds int `json:"summary_interval_seconds,omitempty"`
}

// loadJSON loads a JSON configuration with strict field checking.
func loadJSON[T any](path string) (T, error) {
	var result T

	file, err := os.Open(path)
	if err != nil {
		return result, fmt.Errorf("open configuration %q: %w", path, err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil {
		return result, fmt.Errorf("read configuration %q: %w", path, err)
	}

	if len(data) > maxConfigSize {
		return result, fmt.Errorf(

			"configuration exceeds maximum size of %d bytes",
			maxConfigSize,
		)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&result); err != nil {
		return result, fmt.Errorf("decode configuration %q: %w", path, err)
	}

	// Reject trailing JSON values and other unexpected content.
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return result, fmt.Errorf(
				"configuration %q contains multiple JSON values",
				path,
			)
		}

		return result, fmt.Errorf(
			"invalid trailing content in configuration %q: %w",
			path,
			err,
		)
	}

	return result, nil
}

// resolvePath resolves a relative path against the configuration directory.
func resolvePath(baseDir, value string) (string, error) {
	if value == "" {
		return "", nil
	}

	if filepath.IsAbs(value) {
		return filepath.Clean(value), nil
	}

	resolved := filepath.Join(baseDir, value)

	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", value, err)
	}

	return filepath.Clean(absolute), nil
}

// resolveServerPaths resolves all server-side file paths.
func resolveServerPaths(cfg *ServerConfig, baseDir string) error {
	var err error

	if cfg.TLS.CertFile, err = resolvePath(
		baseDir,
		cfg.TLS.CertFile,
	); err != nil {
		return err
	}

	if cfg.TLS.KeyFile, err = resolvePath(
		baseDir,
		cfg.TLS.KeyFile,
	); err != nil {
		return err
	}

	if cfg.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.MasterSecretFile,
	); err != nil {

		return err
	}

	for i := range cfg.Devices {
		cfg.Devices[i].PublicKeyFile, err = resolvePath(
			baseDir,
			cfg.Devices[i].PublicKeyFile,
		)
		if err != nil {
			return fmt.Errorf(
				"device %d public key: %w",
				cfg.Devices[i].ID,
				err,
			)
		}
	}

	return nil
}

// resolveClientPaths resolves all client-side file paths.
func resolveClientPaths(cfg *ClientConfig, baseDir string) error {
	var err error

	if cfg.Device.PrivateKeyFile, err = resolvePath(
		baseDir,
		cfg.Device.PrivateKeyFile,
	); err != nil {
		return err
	}

	if cfg.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.MasterSecretFile,
	); err != nil {
		return err
	}

	if cfg.TLS.RootCAFile, err = resolvePath(
		baseDir,
		cfg.TLS.RootCAFile,
	); err != nil {
		return err
	}

	if cfg.TLS.CertFile, err = resolvePath(
		baseDir,
		cfg.TLS.CertFile,
	); err != nil {
		return err
	}

	if cfg.TLS.KeyFile, err = resolvePath(
		baseDir,
		cfg.TLS.KeyFile,
	); err != nil {
		return err
	}

	return nil
}

// LoadServer loads and validates server configuration.
func LoadServer(path string) (*ServerConfig, error) {
	cfg, err := loadJSON[ServerConfig](path)
	if err != nil {
		return nil, err
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path: %w", err)
	}

	baseDir := filepath.Dir(absolutePath)

	if err := resolveServerPaths(&cfg, baseDir); err != nil {
		return nil, fmt.Errorf("resolve server paths: %w", err)
	}

	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if err := ValidateServer(&cfg); err != nil {
		return nil, fmt.Errorf("invalid server configuration: %w", err)
	}

	return &cfg, nil
}

// LoadClient loads and validates client configuration.
func LoadClient(path string) (*ClientConfig, error) {
	cfg, err := loadJSON[ClientConfig](path)
	if err != nil {
		return nil, err
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path: %w", err)
	}

	baseDir := filepath.Dir(absolutePath)

	if err := resolveClientPaths(&cfg, baseDir); err != nil {
		return nil, fmt.Errorf("resolve client paths: %w", err)
	}

	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if err := ValidateClient(&cfg); err != nil {
		return nil, fmt.Errorf("invalid client configuration: %w", err)
	}

	return &cfg, nil
}
