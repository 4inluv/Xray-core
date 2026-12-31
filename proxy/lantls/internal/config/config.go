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
	"strconv"
	"strings"
)

const (
	maxConfigSize = 1 << 20
)

// CurrentConfigVersion is the only configuration schema
// version this build reads. It is a property of the file
// format (the top-level config_version key), independent of
// the wire protocol version, and it does not participate in
// negotiation. The loaders reject any other value — including
// an absent key, which is how pre-schema (legacy) files are
// recognised and refused.
const CurrentConfigVersion = 1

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

// ---------------------------------------------------------------------------
// Server schema (config_version 1)
//
// Keys are grouped by intent, not by the code module that
// consumes them: listen / identity / transport / session /
// flow / udp / egress / observability. The client schema uses
// the same vocabulary for the groups it shares.
// ---------------------------------------------------------------------------

// ServerConfig contains all server-side configuration.
type ServerConfig struct {
	ConfigVersion int                 `json:"config_version"`
	Listen        ServerListenConfig  `json:"listen"`
	Identity      ServerIdentity      `json:"identity"`
	Transport     ServerTransport     `json:"transport"`
	Session       ServerSessionConfig `json:"session"`
	Flow          FlowConfig          `json:"flow"`
	UDP           UDPConfig           `json:"udp,omitempty"`
	Egress        EgressConfig        `json:"egress,omitempty"`
	Observability ObservabilityConfig `json:"observability,omitempty"`
}

// ServerListenConfig is the server's listener group.
type ServerListenConfig struct {
	Address  string         `json:"address"`
	Fallback FallbackConfig `json:"fallback,omitempty"`
}

// FallbackConfig contains the real-site fallback relay
// parameters. When enabled, connections that fail
// authentication are relayed to Address (a TLS backend serving
// the genuine website) without any protocol bytes of our own.
type FallbackConfig struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address,omitempty"`
}

// ServerIdentity is the server's deployment identity: the
// deployment label, the master secret and the device table.
type ServerIdentity struct {
	DeploymentID     string         `json:"deployment_id,omitempty"`
	MasterSecretFile string         `json:"master_secret_file"`
	Devices          []DeviceConfig `json:"devices"`
}

// DeviceConfig represents a device registered on the server.
type DeviceConfig struct {
	ID int `json:"id"`

	// Name is a human-readable label only; nothing at runtime
	// consumes it. It exists so a device table stays auditable
	// by the operator reading the file.
	Name          string `json:"name"`
	PublicKeyFile string `json:"public_key_file"`
	Enabled       bool   `json:"enabled"`
}

// ServerTransport groups the server's TLS, network and padding
// parameters.
type ServerTransport struct {
	TLS     ServerTLSConfig `json:"tls"`
	Network NetworkConfig   `json:"network"`
	Padding PaddingConfig   `json:"padding,omitempty"`
}

// ServerTLSConfig is the server side of the TLS group. It
// deliberately has no client-only keys (server_name, root_ca,
// fingerprint, enabled): the schema is split by role so a key
// that cannot take effect for a role does not exist for it.
type ServerTLSConfig struct {
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	MinVersion string `json:"min_version,omitempty"`
	MaxVersion string `json:"max_version,omitempty"`
}

// ServerSessionConfig contains server-side session parameters:
// lifecycle, admission limits, heartbeat and stream opening.
type ServerSessionConfig struct {
	IdleTimeoutSeconds int `json:"idle_timeout_seconds,omitempty"`
	MaxLifetimeSeconds int `json:"max_lifetime_seconds,omitempty"`

	// MaxSessions bounds the sessions the server holds at
	// once (local admission; not negotiated).
	MaxSessions int `json:"max_sessions,omitempty"`

	// MaxConcurrentStreams is the per-session concurrency
	// admission limit advertised in negotiation.
	MaxConcurrentStreams int `json:"max_concurrent_streams,omitempty"`

	// MaxTotalStreams is the cumulative stream limit over a
	// session's whole life (the former session.reuse_limit),
	// named to sit unambiguously beside MaxConcurrentStreams.
	MaxTotalStreams int `json:"max_total_streams,omitempty"`

	// MinProtocolVersion is the lowest wire protocol version
	// the server accepts from a client.
	MinProtocolVersion int `json:"min_protocol_version,omitempty"`

	Heartbeat HeartbeatConfig `json:"heartbeat,omitempty"`
	Open      OpenConfig      `json:"open,omitempty"`
}

// HeartbeatConfig is shared verbatim by both roles: heartbeat
// is not negotiated, each side's controller follows its own
// configuration.
type HeartbeatConfig struct {
	MinIntervalSeconds int `json:"min_interval_seconds,omitempty"`
	MaxIntervalSeconds int `json:"max_interval_seconds,omitempty"`

	// MaxMisses is the number of consecutive heartbeat
	// response timeouts tolerated before a session is torn
	// down. Zero (or absent) selects the default of 3.
	MaxMisses int `json:"max_misses,omitempty"`
}

// Open modes for OpenConfig.Mode.
const (
	OpenModeSync       = "sync"
	OpenModeAsync      = "async"
	OpenModeOptimistic = "optimistic"
)

// OpenConfig selects how streams are established. It replaces
// the former pair of tri-state booleans (async_open /
// optimistic_open) with one enum, so the dependent combination
// "optimistic without async" — silently void under the old
// keys — is unrepresentable.
//
// The mode expresses the highest capability the server
// offers; the behaviour of any given session still goes
// through protocol negotiation, and the three-level fallback
// is unchanged.
type OpenConfig struct {
	// Mode is one of sync / async / optimistic. Absent means
	// optimistic, preserving the deployed default behaviour
	// of the old switches.
	Mode string `json:"mode,omitempty"`

	// MaxPendingStreams caps how many two-phase (Accepted,
	// not yet Connected) streams may be pending per session
	// on the accepting side; further SYNs fall back to the
	// synchronous path. Absent selects
	// min(DefaultOpenMaxPendingStreams, max_concurrent_streams).
	// It is a local admission budget of the accepting side.
	// Configuring it under mode sync is an error: the key
	// would be dead there.
	MaxPendingStreams *int `json:"max_pending_streams,omitempty"`
}

// EffectiveMode returns the configured mode with the absent
// value resolved to the default (optimistic).
func (o OpenConfig) EffectiveMode() string {
	if o.Mode == "" {
		return OpenModeOptimistic
	}
	return o.Mode
}

// AsyncEnabled reports whether two-phase stream establishment
// is offered (mode async or optimistic).
func (o OpenConfig) AsyncEnabled() bool {
	return o.EffectiveMode() != OpenModeSync
}

// OptimisticEnabled reports whether local optimistic open is
// offered (mode optimistic). Optimistic open implies async
// open by construction.
func (o OpenConfig) OptimisticEnabled() bool {
	return o.EffectiveMode() == OpenModeOptimistic
}

// ResolvedMaxPendingStreams returns the effective pending
// stream budget: the explicit value when configured, else
// min(DefaultOpenMaxPendingStreams, maxConcurrentStreams).
func (o OpenConfig) ResolvedMaxPendingStreams(maxConcurrentStreams int) int {
	if o.MaxPendingStreams != nil {
		return *o.MaxPendingStreams
	}
	return min(DefaultOpenMaxPendingStreams, maxConcurrentStreams)
}

// ---------------------------------------------------------------------------
// Client schema (config_version 1)
// ---------------------------------------------------------------------------

// ClientConfig contains all client-side configuration.
type ClientConfig struct {
	ConfigVersion int                 `json:"config_version"`
	Server        ServerTargetConfig  `json:"server"`
	Identity      ClientIdentity      `json:"identity"`
	Transport     ClientTransport     `json:"transport"`
	Session       ClientSessionConfig `json:"session,omitempty"`
	Flow          FlowConfig          `json:"flow,omitempty"`
	Listen        ClientListenConfig  `json:"listen"`
}

// ServerTargetConfig is the client's view of the server it
// connects to.
type ServerTargetConfig struct {
	Address string `json:"address"`
}

// ClientIdentity is the client's deployment identity.
type ClientIdentity struct {
	DeploymentID     string             `json:"deployment_id,omitempty"`
	MasterSecretFile string             `json:"master_secret_file"`
	Device           ClientDeviceConfig `json:"device"`
}

// ClientDeviceConfig represents the client's device identity.
type ClientDeviceConfig struct {
	ID             int    `json:"id"`
	PrivateKeyFile string `json:"private_key_file"`
}

// ClientTransport groups the client's TLS, network and
// padding parameters.
type ClientTransport struct {
	TLS     ClientTLSConfig `json:"tls"`
	Network NetworkConfig   `json:"network"`
	Padding PaddingConfig   `json:"padding,omitempty"`
}

// ClientTLSConfig is the client side of the TLS group. It has
// no server-only keys (cert_file / key_file): the client never
// presents a certificate in this design.
type ClientTLSConfig struct {
	// Enabled must be true: TLS is not optional on a client.
	// The key exists as a tripwire — an explicit false is
	// rejected loudly instead of being silently overridden.
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
	RootCAFile string `json:"root_ca_file,omitempty"`
	MinVersion string `json:"min_version,omitempty"`
	MaxVersion string `json:"max_version,omitempty"`

	// InsecureSkipVerify must be false; certificate
	// verification is always on. Like Enabled, the key is a
	// tripwire: setting it is a configuration error, never a
	// behaviour change.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`

	// Fingerprint selects the client TLS stack shape: "chrome"
	// (the default) presents a current Chrome ClientHello via
	// uTLS; "go" uses the standard library stack.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ClientHello fingerprint modes for ClientTLSConfig.Fingerprint.
const (
	FingerprintChrome = "chrome"
	FingerprintGo     = "go"
)

// ClientSessionConfig contains the client-side session
// parameters: heartbeat (local to the client) and the session
// pool.
type ClientSessionConfig struct {
	Heartbeat HeartbeatConfig `json:"heartbeat,omitempty"`
	Pool      PoolConfig      `json:"pool,omitempty"`
}

// PoolConfig contains client-side session pool parameters.
//
// The defaults for the zero value are defined once in
// defaults.go (DefaultPoolMinSessions and companions) and
// consumed by every client face: this package's defaults
// filler, the session pool's own default configuration, and
// the xray adapter.
type PoolConfig struct {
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
	MinSessions int `json:"min_sessions,omitempty"`

	// MaxSessions bounds the sessions the pool may hold or
	// have in creation at once.
	MaxSessions int `json:"max_sessions,omitempty"`

	// MaxConcurrentStreams is the pool-local scheduling cap
	// on concurrent streams per session; the negotiated
	// server-advertised limit still applies on top.
	MaxConcurrentStreams int `json:"max_concurrent_streams,omitempty"`

	// Prewarm dials MinSessions sessions at pool startup
	// instead of letting the pool fill on demand.
	Prewarm bool `json:"prewarm,omitempty"`
}

// ClientListenConfig contains the client's local proxy
// listener parameters.
type ClientListenConfig struct {
	Address          string `json:"address"`
	Protocol         string `json:"protocol,omitempty"`
	AllowNonLoopback bool   `json:"allow_non_loopback,omitempty"`
}

// ---------------------------------------------------------------------------
// Shared groups
// ---------------------------------------------------------------------------

// NetworkConfig contains network timeout and keepalive
// parameters. Every key here is wired to a consumer: the dial
// timeout bounds connection establishment, the handshake
// timeout bounds the post-connect negotiation, and the TCP
// keepalive period is applied to the dialers that originate
// connections. (Per-read/per-write deadlines do not exist as
// keys: session liveness is the heartbeat's job, and a
// configured-but-inert key is worse than no key.)
type NetworkConfig struct {
	DialTimeoutSeconds      int `json:"dial_timeout_seconds,omitempty"`
	HandshakeTimeoutSeconds int `json:"handshake_timeout_seconds,omitempty"`
	TCPKeepaliveSeconds     int `json:"tcp_keepalive_seconds,omitempty"`
}

// FlowConfig contains the credit-window, buffer and frame
// parameters of the data path, shared by both roles. Windows
// and buffers are independent absolute values on purpose:
// production expresses e.g. an 8MiB stream window against a
// 16MiB session window and an 8MiB per-stream buffer, which a
// ratio-derived scheme could not state. The cross-key chain
// among them is validated diagnostically (see validate.go).
type FlowConfig struct {
	StreamWindowBytes      int `json:"stream_window_bytes,omitempty"`
	SessionWindowBytes     int `json:"session_window_bytes,omitempty"`
	MaxStreamBufferBytes   int `json:"max_stream_buffer_bytes,omitempty"`
	MaxSessionBufferBytes  int `json:"max_session_buffer_bytes,omitempty"`
	MaxFrameBytes          int `json:"max_frame_bytes,omitempty"`
	DataFrameBytes         int `json:"data_frame_bytes,omitempty"`
	MultiStreamFrameBytes  int `json:"multi_stream_frame_bytes,omitempty"`
	SingleStreamFrameBytes int `json:"single_stream_frame_bytes,omitempty"`

	// RelayBufferBytes sizes the copy buffer of the relay
	// loops that move stream payload.
	RelayBufferBytes int `json:"relay_buffer_bytes,omitempty"`
}

// UDPConfig contains UDP forwarding limits (server only).
type UDPConfig struct {
	Enabled            bool `json:"enabled"`
	MaxDatagramBytes   int  `json:"max_datagram_bytes,omitempty"`
	IdleTimeoutSeconds int  `json:"idle_timeout_seconds,omitempty"`
	MaxAssociations    int  `json:"max_associations,omitempty"`
}

// EgressConfig contains the server's egress policy group.
type EgressConfig struct {
	// Allow lists explicit exceptions to the server's default
	// deny rules, as canonical CIDR prefixes.
	Allow []netip.Prefix `json:"allow,omitempty"`
}

// ObservabilityConfig contains the server's logging/metrics
// parameters. There is deliberately no level or counters-only
// key: the binaries log through the standard library without
// a level mechanism, and a key nothing consumes is not
// carried into the new schema.
type ObservabilityConfig struct {
	// SummaryIntervalSeconds controls the periodic metrics
	// summary emitted by the server. Zero (or absent) disables
	// the summary, preserving full log silence.
	SummaryIntervalSeconds int `json:"summary_interval_seconds,omitempty"`
}

// ---------------------------------------------------------------------------
// Loading pipeline
//
// Every file entry point runs the same pipeline: read →
// strict decode (unknown keys, duplicate handling and types
// are the decoder's) → schema-version gate → resolve relative
// paths against the configuration directory → fill defaults →
// single-key validation → cross-key and negotiation
// validation → the returned, effective configuration.
// Explicit illegal values are errors; nothing is silently
// clipped (default derivation is the only transformation, and
// it only ever fills absent/zero fields).
// ---------------------------------------------------------------------------

// loadRaw reads a configuration file with the size cap.
func loadRaw(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open configuration %q: %w", path, err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("read configuration %q: %w", path, err)
	}

	if len(data) > maxConfigSize {
		return nil, fmt.Errorf(
			"configuration exceeds maximum size of %d bytes",
			maxConfigSize,
		)
	}

	return data, nil
}

// decodeStrict decodes one JSON value with unknown-field
// rejection and trailing-content rejection.
func decodeStrict[T any](path string, data []byte) (T, error) {
	var result T

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&result); err != nil {
		return result, fmt.Errorf("decode configuration %q: %w", path, err)
	}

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

// explicitPaths walks decoded JSON and returns the set of leaf
// (and intermediate) key paths present in the document, in the
// dotted form validation reports use ("session.heartbeat.
// min_interval_seconds", "identity.devices[0].id"). It powers
// the explicit-vs-default source annotation on diagnostics:
// a value whose path is present was written by the operator; a
// value whose path is absent came from the defaults filler.
func explicitPaths(data []byte) map[string]bool {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil
	}

	paths := make(map[string]bool)
	var walk func(path string, value any)
	walk = func(path string, value any) {
		if path != "" {
			paths[path] = true
		}
		switch v := value.(type) {
		case map[string]any:
			for key, child := range v {
				childPath := key
				if path != "" {
					childPath = path + "." + key
				}
				walk(childPath, child)
			}
		case []any:
			for i, child := range v {
				walk(path+"["+strconv.Itoa(i)+"]", child)
			}
		}
	}
	walk("", root)

	return paths
}

// versionProbe extracts only config_version from a document.
// The version gate runs before the strict decode: a legacy
// file violates both the gate and (with its old keys) the
// strict decoder, and the useful diagnostic is the version
// one — "this is a file of the wrong schema generation" —
// not a list of unknown fields.
func versionProbe(data []byte) int {
	var probe struct {
		ConfigVersion int `json:"config_version"`
	}
	_ = json.Unmarshal(data, &probe)
	return probe.ConfigVersion
}

// checkVersion enforces the schema-version gate. It runs
// before the strict decode and before defaults, so an absent
// key (every legacy file) reports as version 0.
func checkVersion(role string, version int, present map[string]bool) error {
	if version == CurrentConfigVersion {
		return nil
	}

	src := sourceDefault
	if present["config_version"] {
		src = sourceExplicit
	}

	return &ValidationError{
		Role: role,
		Errors: []FieldError{{
			ID:         "config_version.unsupported",
			Path:       "config_version",
			Value:      strconv.Itoa(version),
			Source:     src,
			Constraint: fmt.Sprintf("config_version must be %d; this build reads schema version %d only", CurrentConfigVersion, CurrentConfigVersion),
			Fix:        "rewrite the file in the schema version 1 layout (grouped keys; see the P2 key mapping)",
		}},
	}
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

	if cfg.Transport.TLS.CertFile, err = resolvePath(
		baseDir,
		cfg.Transport.TLS.CertFile,
	); err != nil {
		return err
	}

	if cfg.Transport.TLS.KeyFile, err = resolvePath(
		baseDir,
		cfg.Transport.TLS.KeyFile,
	); err != nil {
		return err
	}

	if cfg.Identity.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.Identity.MasterSecretFile,
	); err != nil {
		return err
	}

	for i := range cfg.Identity.Devices {
		cfg.Identity.Devices[i].PublicKeyFile, err = resolvePath(
			baseDir,
			cfg.Identity.Devices[i].PublicKeyFile,
		)
		if err != nil {
			return fmt.Errorf(
				"device %d public key: %w",
				cfg.Identity.Devices[i].ID,
				err,
			)
		}
	}

	return nil
}

// resolveClientPaths resolves all client-side file paths.
func resolveClientPaths(cfg *ClientConfig, baseDir string) error {
	var err error

	if cfg.Identity.Device.PrivateKeyFile, err = resolvePath(
		baseDir,
		cfg.Identity.Device.PrivateKeyFile,
	); err != nil {
		return err
	}

	if cfg.Identity.MasterSecretFile, err = resolvePath(
		baseDir,
		cfg.Identity.MasterSecretFile,
	); err != nil {
		return err
	}

	if cfg.Transport.TLS.RootCAFile, err = resolvePath(
		baseDir,
		cfg.Transport.TLS.RootCAFile,
	); err != nil {
		return err
	}

	return nil
}

// LoadServer loads and validates server configuration.
func LoadServer(path string) (*ServerConfig, error) {
	data, err := loadRaw(path)
	if err != nil {
		return nil, err
	}

	present := explicitPaths(data)

	if err := checkVersion("server", versionProbe(data), present); err != nil {
		return nil, err
	}

	cfg, err := decodeStrict[ServerConfig](path, data)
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

	cfg.resolveDefaults()

	if err := validateServer(&cfg, present); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// LoadClient loads and validates client configuration.
func LoadClient(path string) (*ClientConfig, error) {
	data, err := loadRaw(path)
	if err != nil {
		return nil, err
	}

	present := explicitPaths(data)

	if err := checkVersion("client", versionProbe(data), present); err != nil {
		return nil, err
	}

	cfg, err := decodeStrict[ClientConfig](path, data)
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

	cfg.resolveDefaults()

	if err := validateClient(&cfg, present); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// ---------------------------------------------------------------------------
// Diagnostic validation errors
// ---------------------------------------------------------------------------

// Source annotations for FieldError.Source.
const (
	sourceExplicit = "explicit"
	sourceDefault  = "default"
)

// FieldError is one configuration problem, reported
// diagnostically: a stable rule ID, the full configuration
// path, the current value in human units, whether the value
// was written explicitly or filled from defaults, the
// constraint that was violated, and a change that would
// satisfy it. Sensitive values are never echoed (identity file
// paths and key material do not appear in Value).
type FieldError struct {
	ID         string
	Path       string
	Value      string
	Source     string // sourceExplicit, sourceDefault, or "" when unknown (programmatic construction)
	Constraint string
	Fix        string
}

func (e FieldError) Error() string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(e.ID)
	b.WriteString("] ")
	b.WriteString(e.Path)
	if e.Value != "" {
		b.WriteString(" = ")
		b.WriteString(e.Value)
	}
	if e.Source != "" {
		b.WriteString(" (")
		b.WriteString(e.Source)
		b.WriteString(")")
	}
	b.WriteString(": ")
	b.WriteString(e.Constraint)
	if e.Fix != "" {
		b.WriteString("; fix: ")
		b.WriteString(e.Fix)
	}
	return b.String()
}

// ValidationError aggregates every independent configuration
// problem found in one pass, so an operator can fix a file in
// one round instead of discovering errors one at a time.
type ValidationError struct {
	Role   string // "server" or "client"
	Errors []FieldError
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "invalid %s configuration: %d problem(s)", e.Role, len(e.Errors))
	for _, fe := range e.Errors {
		b.WriteString("\n  - ")
		b.WriteString(fe.Error())
	}
	return b.String()
}

// collector accumulates FieldErrors with source annotation
// derived from the explicit-path set (nil for programmatic
// construction, where explicitness is unknowable and the
// annotation is omitted rather than guessed).
type collector struct {
	present map[string]bool
	errs    []FieldError
}

func (c *collector) add(id, path, value, constraint, fix string) {
	src := ""
	if c.present != nil {
		if c.present[path] {
			src = sourceExplicit
		} else {
			src = sourceDefault
		}
	}
	c.errs = append(c.errs, FieldError{
		ID: id, Path: path, Value: value, Source: src,
		Constraint: constraint, Fix: fix,
	})
}

func (c *collector) result(role string) error {
	if len(c.errs) == 0 {
		return nil
	}
	return &ValidationError{Role: role, Errors: c.errs}
}

// humanBytes renders a byte count with a binary unit when the
// value is an exact multiple, always with the raw count so the
// number can be compared against the file.
func humanBytes(n int) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%dMiB (%d bytes)", n>>20, n)
	}
	if n >= 1<<10 && n%(1<<10) == 0 {
		return fmt.Sprintf("%dKiB (%d bytes)", n>>10, n)
	}
	return fmt.Sprintf("%d bytes", n)
}

func humanSeconds(n int) string {
	return fmt.Sprintf("%ds", n)
}

func humanInt(n int) string {
	return strconv.Itoa(n)
}
