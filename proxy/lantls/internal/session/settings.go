// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/session/settings.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

const (
	// The negotiation defaults below are defined once in the
	// protocol package and aliased here; do not restate the
	// values in this package.
	DefaultIdleTimeoutSeconds uint32 = protocol.DefaultIdleTimeoutSeconds
	DefaultMaxStreams         uint32 = protocol.DefaultMaxStreams
	DefaultReuseLimit         uint32 = protocol.DefaultReuseLimit

	MaxIdleTimeoutSeconds uint32 = 86400
	MaxNegotiatedStreams  uint32 = 4096
	MaxReuseLimit         uint32 = 1_000_000

	MaxClientNameLength = 64
	MaxSettingsPayload  = 4096

	// Provisional flow-control windows for a cold-start
	// optimistic session (no negotiation cache): deliberately
	// far below what any real server advertises, so the first
	// flight (a SYN and the first application bytes, ~KB) fits
	// easily while the client can never overrun the server's
	// true receive credit before the correction arrives. The
	// correction replaces them by delta, like a cached value.
	provisionalStreamWindow  = 64 << 10
	provisionalSessionWindow = 256 << 10

	MinimumProtocolVersion byte = 1
	legacySettingsVersion  byte = 2
	// Version 3 offers UDP_CLOSE + ACK in the existing max_version field.
	// The two-step compatibility path deliberately advertises version 2.
	udpCloseVersion byte = 3

	// optimisticOpenVersion is the first protocol version
	// whose clients may send stream data before any server
	// acknowledgement, and only when the server confirms the
	// separate optimistic_open capability (see ServerSettings).
	// Version 4's async_open alone does NOT imply it: a v4 peer
	// accepts data only after its Accepted reply.
	optimisticOpenVersion byte = 5
	// Version 4 offers two-phase (async) stream establishment in
	// the same max_version field: the server may answer a SYN
	// with SYNACK Accepted and confirm the destination
	// connection later with CmdStreamConnected.
	asyncOpenVersion       byte = 4
	CurrentProtocolVersion byte = optimisticOpenVersion
)

var (
	ErrInvalidSettings = errors.New(
		"invalid session settings",
	)

	ErrInvalidClientSettings = errors.New(
		"invalid client settings",
	)

	ErrInvalidServerSettings = errors.New(
		"invalid server settings",
	)

	ErrUnsupportedProtocolVersion = errors.New(
		"unsupported protocol version",
	)

	ErrInvalidSettingsFrame = errors.New(
		"invalid settings frame",
	)
)

// ClientSettings represents the client session declaration.
//
// It is sent using CmdSettings.
type ClientSettings struct {
	ClientName string `json:"client_name"`

	MaxVersion byte `json:"max_version"`

	V2 *V2Settings `json:"v2,omitempty"`
}

// ServerSettings represents negotiated server-side session limits.
//
// It is sent using CmdServerSettings.
type ServerSettings struct {
	IdleTimeoutSeconds uint32 `json:"idle_timeout_seconds"`

	MaxStreams uint32 `json:"max_streams"`

	ReuseLimit uint32 `json:"reuse_limit"`

	UDPClose bool `json:"udp_close,omitempty"`

	// AsyncOpen confirms two-phase stream establishment for
	// this session. Like UDPClose it is only ever set when the
	// client offered the corresponding protocol version (and
	// V2 parameters) in its initial Settings; false is omitted
	// from the wire, so older clients never see the field.
	AsyncOpen bool `json:"async_open,omitempty"`

	// OptimisticOpen confirms that the accepting side
	// tolerates stream data arriving before its first
	// acknowledgement (local optimistic open). It is an
	// independent capability from AsyncOpen: two-phase replies
	// alone do not imply the peer built receive state early
	// enough — or safely enough (rejected-stream trailing
	// data) — for pre-acknowledgement data. Only ever set when
	// AsyncOpen is also confirmed, the client offered version
	// 5, and V2 parameters were exchanged; false is omitted
	// from the wire.
	OptimisticOpen bool `json:"optimistic_open,omitempty"`

	V2 *V2Settings `json:"v2,omitempty"`
}

// DefaultServerSettings returns the protocol defaults.
func DefaultServerSettings() ServerSettings {
	return ServerSettings{
		IdleTimeoutSeconds: DefaultIdleTimeoutSeconds,
		MaxStreams:         DefaultMaxStreams,
		ReuseLimit:         DefaultReuseLimit,
	}
}

// Validate validates client settings.
func (s ClientSettings) Validate() error {
	if s.V2 != nil {
		if s.MaxVersion < 2 {
			return ErrInvalidClientSettings
		}
		if err := s.V2.Validate(); err != nil {
			return err
		}
	}
	if len(s.ClientName) == 0 ||
		len(s.ClientName) > MaxClientNameLength {
		return fmt.Errorf(
			"%w: client name length must be between 1 and %d",
			ErrInvalidClientSettings,
			MaxClientNameLength,
		)
	}

	if !utf8.ValidString(s.ClientName) {
		return fmt.Errorf(
			"%w: client name is not valid UTF-8",
			ErrInvalidClientSettings,
		)
	}

	if strings.TrimSpace(s.ClientName) == "" {
		return fmt.Errorf(
			"%w: client name cannot be blank",

			ErrInvalidClientSettings,
		)
	}

	if s.MaxVersion < MinimumProtocolVersion {
		return fmt.Errorf(
			"%w: maximum version is below minimum supported version",
			ErrInvalidClientSettings,
		)
	}

	return nil
}

// Validate validates server settings.
func (s ServerSettings) Validate() error {
	if s.UDPClose && s.V2 == nil {
		return fmt.Errorf("%w: UDP_CLOSE requires v2 settings", ErrInvalidServerSettings)
	}
	if s.AsyncOpen && s.V2 == nil {
		return fmt.Errorf("%w: async open requires v2 settings", ErrInvalidServerSettings)
	}
	if s.OptimisticOpen && !s.AsyncOpen {
		return fmt.Errorf("%w: optimistic open requires async open", ErrInvalidServerSettings)
	}
	if s.V2 != nil {
		if err := s.V2.Validate(); err != nil {
			return err
		}
	}
	if s.IdleTimeoutSeconds == 0 ||
		s.IdleTimeoutSeconds > MaxIdleTimeoutSeconds {
		return fmt.Errorf(
			"%w: idle timeout must be between 1 and %d seconds",
			ErrInvalidServerSettings,
			MaxIdleTimeoutSeconds,
		)
	}

	if s.MaxStreams == 0 ||
		s.MaxStreams > MaxNegotiatedStreams {
		return fmt.Errorf(
			"%w: max streams must be between 1 and %d",
			ErrInvalidServerSettings,
			MaxNegotiatedStreams,
		)
	}

	if s.ReuseLimit == 0 ||
		s.ReuseLimit > MaxReuseLimit {
		return fmt.Errorf(

			"%w: reuse limit must be between 1 and %d",
			ErrInvalidServerSettings,
			MaxReuseLimit,
		)
	}

	if s.ReuseLimit < s.MaxStreams {
		return fmt.Errorf(
			"%w: reuse limit cannot be smaller than max streams",
			ErrInvalidServerSettings,
		)
	}

	return nil
}

// NegotiateProtocolVersion selects the highest mutually supported
// version without permitting downgrade below the server minimum.
func NegotiateProtocolVersion(
	clientMax byte,
	serverMin byte,
	serverMax byte,
) (byte, error) {
	if serverMin == 0 ||
		serverMax < serverMin ||
		clientMax == 0 {
		return 0, ErrUnsupportedProtocolVersion
	}

	if clientMax < serverMin {
		return 0, fmt.Errorf(
			"%w: client=%d server_min=%d",
			ErrUnsupportedProtocolVersion,
			clientMax,
			serverMin,
		)
	}

	version := clientMax

	if version > serverMax {
		version = serverMax
	}

	if version < serverMin {
		return 0, ErrUnsupportedProtocolVersion
	}

	return version, nil
}

// MarshalClientSettings serializes client settings.
func MarshalClientSettings(
	settings ClientSettings,
) ([]byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(settings)
	if err != nil {
		return nil, fmt.Errorf(
			"marshal client settings: %w",
			err,
		)
	}

	if len(payload) > MaxSettingsPayload {
		return nil, ErrInvalidSettings
	}

	return payload, nil
}

// ParseClientSettings deserializes and validates client settings.
func ParseClientSettings(
	payload []byte,
) (ClientSettings, error) {
	var settings ClientSettings

	if len(payload) == 0 ||
		len(payload) > MaxSettingsPayload {
		return settings, ErrInvalidSettings
	}

	decoder := json.NewDecoder(
		bytes.NewReader(payload),
	)

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf(
			"decode client settings: %w",
			err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return settings, ErrInvalidSettings
	}

	if err := settings.Validate(); err != nil {
		return settings, err
	}

	return settings, nil
}

// MarshalServerSettings serializes server settings.
func MarshalServerSettings(
	settings ServerSettings,
) ([]byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(settings)
	if err != nil {
		return nil, fmt.Errorf(
			"marshal server settings: %w",
			err,
		)
	}

	if len(payload) > MaxSettingsPayload {
		return nil, ErrInvalidSettings
	}

	return payload, nil
}

// ParseServerSettings deserializes and validates server settings.
func ParseServerSettings(
	payload []byte,
) (ServerSettings, error) {
	var settings ServerSettings

	if len(payload) == 0 ||
		len(payload) > MaxSettingsPayload {
		return settings, ErrInvalidSettings
	}

	decoder := json.NewDecoder(
		bytes.NewReader(payload),
	)

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf(
			"decode server settings: %w",
			err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return settings, ErrInvalidSettings
	}

	if err := settings.Validate(); err != nil {
		return settings, err
	}

	return settings, nil
}

// NewClientSettingsFrame creates a client SETTINGS frame.
func NewClientSettingsFrame(
	settings ClientSettings,
) (*protocol.Frame, error) {
	payload, err := MarshalClientSettings(settings)
	if err != nil {
		return nil, err
	}

	return &protocol.Frame{
		Command:  protocol.CmdSettings,
		StreamID: protocol.ControlStreamID,
		Payload:  payload,
	}, nil

}

// NewServerSettingsFrame creates a server SETTINGS frame.
func NewServerSettingsFrame(
	settings ServerSettings,
) (*protocol.Frame, error) {
	payload, err := MarshalServerSettings(settings)
	if err != nil {
		return nil, err
	}

	return &protocol.Frame{
		Command:  protocol.CmdServerSettings,
		StreamID: protocol.ControlStreamID,
		Payload:  payload,
	}, nil
}

// ParseClientSettingsFrame parses a client SETTINGS frame.
func ParseClientSettingsFrame(
	frame *protocol.Frame,
) (ClientSettings, error) {
	var zero ClientSettings

	if frame == nil ||
		frame.Command != protocol.CmdSettings ||
		frame.StreamID != protocol.ControlStreamID {
		return zero, ErrInvalidSettingsFrame
	}

	return ParseClientSettings(frame.Payload)
}

// ParseServerSettingsFrame parses a server SETTINGS frame.
func ParseServerSettingsFrame(
	frame *protocol.Frame,
) (ServerSettings, error) {

	var zero ServerSettings

	if frame == nil ||
		frame.Command != protocol.CmdServerSettings ||
		frame.StreamID != protocol.ControlStreamID {
		return zero, ErrInvalidSettingsFrame
	}

	return ParseServerSettings(frame.Payload)
}

// NegotiateServerSettings constructs the settings that the server
// will apply to a newly authenticated session.
//
// The server's local limits always take precedence.
func NegotiateServerSettings(
	configured ServerSettings,
	client ClientSettings,
) (ServerSettings, error) {
	if err := configured.Validate(); err != nil {
		return ServerSettings{}, err
	}

	if err := client.Validate(); err != nil {
		return ServerSettings{}, err
	}

	if _, err := NegotiateProtocolVersion(
		client.MaxVersion,
		MinimumProtocolVersion,
		CurrentProtocolVersion,
	); err != nil {
		return ServerSettings{}, err
	}

	// Both legacy schemas disallow unknown JSON fields. Only a client
	// explicitly offering version 3 in its initial V2 exchange may see
	// the new confirmation field. False is omitted from the wire.
	configured.UDPClose = configured.UDPClose && client.MaxVersion >= udpCloseVersion &&
		client.V2 != nil && configured.V2 != nil
	// Async open follows the same rule at version 4: the client's
	// max_version is the offer (no new client field exists), and
	// the capability additionally requires the V2 flow-control
	// exchange, because early data is bounded by its credit.
	configured.AsyncOpen = configured.AsyncOpen && client.MaxVersion >= asyncOpenVersion &&
		client.V2 != nil && configured.V2 != nil
	// Local optimistic open is a separate capability on top of
	// async open (version 5): the client may put data on the
	// wire before any acknowledgement, so the server must
	// explicitly confirm it built the rejected-stream trailing
	// data handling that makes that safe.
	configured.OptimisticOpen = configured.OptimisticOpen && configured.AsyncOpen &&
		client.MaxVersion >= optimisticOpenVersion
	if client.MaxVersion < 2 {
		configured.V2 = nil
	}
	return configured, nil
}
