package session

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/cryptox"
	"github.com/xtls/xray-core/proxy/lantls/internal/egress"
	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	"github.com/xtls/xray-core/proxy/lantls/internal/relay"
	"github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

const (
	maxPrivateKeyFileSize = 16 * 1024
	maxPublicKeyFileSize  = 16 * 1024
)

var (
	ErrUnknownDevice       = errors.New("unknown device")
	ErrDeviceDisabled      = errors.New("device disabled")
	ErrAuthentication      = errors.New("authentication failed")
	ErrSessionLimitReached = errors.New("maximum session count reached")
	ErrInvalidPrivateKey   = errors.New("invalid Ed25519 private key")
	ErrInvalidPublicKey    = errors.New("invalid Ed25519 public key")
	ErrServerClosed        = errors.New("server is closed")
)

// Server represents the Lantls server.
type Server struct {
	cfg       *config.ServerConfig
	tlsConfig *tls.Config

	counters *metrics.Counters

	masterSecret []byte

	deviceKeys map[byte]ed25519.PublicKey

	nonceCache *cryptox.NonceCache

	streamHandler IncomingStreamHandler

	sessionSlots chan struct{}

	mu     sync.RWMutex
	closed bool

	closeOnce sync.Once
}

// Client represents the Lantls client.
type Client struct {
	cfg       *config.ClientConfig
	tlsConfig *tls.Config

	dialer   *transport.ClientDialer
	dialFunc transport.DialFunc

	masterSecret []byte
	privateKey   ed25519.PrivateKey

	pool *SessionPool

	mu        sync.Mutex
	runCancel context.CancelFunc
	closed    bool

	closeOnce sync.Once

	// Settings negotiation state (design v3): the authoritative
	// settings of the most recent successful negotiation are
	// cached so pool redials can open sessions optimistically,
	// and a server that predates single-flight negotiation is
	// remembered so later dials use the legacy two-step directly.
	negoMu     sync.Mutex
	negoCache  *ServerSettings
	negoLegacy bool
	// negoColdFailed remembers that an optimistic dial — a
	// provisional (cache-less) one, or a cached one whose
	// cache is dropped at the same moment — died before the
	// server's correction arrived. The next dial then
	// negotiates synchronously, which authoritatively records
	// either the real settings or the legacy mark (both clear
	// this flag), instead of retrying the optimistic start in
	// a loop against a server that rejects it (rework round 2,
	// P0-6).
	negoColdFailed bool
}

// loadPrivateKey loads an Ed25519 private key from PKCS#8 PEM.
func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"read device private key: %w",
			err,
		)
	}

	if len(data) > maxPrivateKeyFileSize {
		clear(data)

		return nil, errors.New(
			"device private key file exceeds maximum size",
		)
	}

	defer clear(data)

	block, rest := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPrivateKey
	}

	if block.Type != "PRIVATE KEY" {
		return nil, ErrInvalidPrivateKey
	}

	for _, b := range rest {
		if b != ' ' && b != '\t' &&
			b != '\r' && b != '\n' {
			return nil, ErrInvalidPrivateKey
		}
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf(
			"parse PKCS#8 private key: %w",
			err,
		)
	}

	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrInvalidPrivateKey
	}

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}

	return append(ed25519.PrivateKey(nil), privateKey...), nil

}

// loadPublicKey loads an Ed25519 public key from PKIX PEM.
func loadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"read device public key: %w",
			err,
		)
	}

	if len(data) > maxPublicKeyFileSize {
		clear(data)

		return nil, errors.New(
			"device public key file exceeds maximum size",
		)
	}

	defer clear(data)

	block, rest := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPublicKey
	}

	if block.Type != "PUBLIC KEY" {
		return nil, ErrInvalidPublicKey
	}

	for _, b := range rest {
		if b != ' ' && b != '\t' &&
			b != '\r' && b != '\n' {
			return nil, ErrInvalidPublicKey
		}
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf(
			"parse PKIX public key: %w",
			err,
		)
	}

	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidPublicKey
	}

	if len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	return append(ed25519.PublicKey(nil), publicKey...), nil
}

// NewServer creates and initializes a server instance.
func NewServer(
	cfg *config.ServerConfig,
	tlsConfig *tls.Config,
) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("server configuration cannot be nil")
	}
	cfgCopy := *cfg
	cfg = &cfgCopy
	if err := cfg.ApplyDefaults(); err != nil {
		return nil, err
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	masterSecret, err := cryptox.LoadMasterSecret(
		cfg.Identity.MasterSecretFile,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"load deployment master secret: %w",
			err,
		)
	}

	effective, err := protocol.DeploymentWireSecret(masterSecret, cfg.Identity.DeploymentID)
	clear(masterSecret)
	if err != nil {
		return nil, fmt.Errorf("derive deployment wire secret: %w", err)
	}
	masterSecret = effective

	deviceKeys := make(
		map[byte]ed25519.PublicKey,
		len(cfg.Identity.Devices),
	)

	for _, device := range cfg.Identity.Devices {
		if !device.Enabled {
			continue
		}

		publicKey, err := loadPublicKey(
			device.PublicKeyFile,
		)
		if err != nil {
			clear(masterSecret)

			return nil, fmt.Errorf(
				"load public key for device %d: %w",
				device.ID,
				err,
			)
		}

		deviceKeys[byte(device.ID)] = publicKey
	}

	if len(deviceKeys) == 0 {
		clear(masterSecret)

		return nil, errors.New(

			"no enabled devices configured",
		)
	}

	nonceCache, err := cryptox.NewNonceCache(
		cryptox.DefaultNonceCacheCapacity,
		2*time.Minute,
	)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"initialize nonce cache: %w",
			err,
		)
	}

	tlsClone, err := transport.CloneTLSConfig(tlsConfig)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"clone TLS configuration: %w",
			err,
		)
	}

	return &Server{
		cfg:          cfg,
		tlsConfig:    tlsClone,
		counters:     &metrics.Counters{},
		masterSecret: masterSecret,
		deviceKeys:   deviceKeys,
		nonceCache:   nonceCache,
		sessionSlots: make(
			chan struct{},
			cfg.Session.MaxSessions,
		),
	}, nil
}

// Counters returns the server's process-wide metrics counters.
//
// The returned value must not be copied. A nil server returns nil.
func (s *Server) Counters() *metrics.Counters {
	if s == nil {
		return nil
	}

	return s.counters
}

// Serve starts the TLS server.
func (s *Server) Serve(
	ctx context.Context,
	listener net.Listener,
) error {
	if s == nil {
		return errors.New("server is nil")
	}

	if ctx == nil {
		return errors.New("server context cannot be nil")
	}

	if listener == nil {
		return errors.New("server listener cannot be nil")
	}

	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()

	if closed {
		_ = listener.Close()
		return ErrServerClosed
	}

	handshakeTimeout := time.Duration(
		s.cfg.Transport.Network.HandshakeTimeoutSeconds,
	) * time.Second

	tlsListener, err := transport.NewTLSListener(
		listener,
		s.tlsConfig,
		handshakeTimeout,
	)
	if err != nil {
		_ = listener.Close()

		return fmt.Errorf(
			"create TLS listener: %w",
			err,
		)
	}

	return transport.ServeTLS(
		ctx,
		tlsListener,
		func(ctx context.Context, conn *tls.Conn) {
			s.handleConnection(ctx, conn)
		},
	)
}

// handleConnection authenticates one established TLS connection.
func (s *Server) handleConnection(
	ctx context.Context,
	conn *tls.Conn,
) {
	if conn == nil {
		return
	}

	defer conn.Close()

	s.counters.IncAcceptedConnections()
	s.counters.AddActiveConnections(1)
	defer s.counters.AddActiveConnections(-1)

	select {
	case s.sessionSlots <- struct{}{}:
		defer func() {
			<-s.sessionSlots
		}()
	default:
		// The server is at its configured capacity.
		// No application-level response is sent.
		s.counters.IncRejectedConnections()
		return
	}

	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()

	if closed {
		return
	}

	timeout := time.Duration(
		s.cfg.Transport.Network.HandshakeTimeoutSeconds,
	) * time.Second

	if timeout > 0 {
		if err := conn.SetDeadline(
			time.Now().Add(timeout),
		); err != nil {
			return
		}
	}

	buffered, authErr := s.authenticateConnection(conn)

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	if authErr != nil {
		// Authentication failed. Send nothing of our own: relay
		// the connection to the real-site fallback backend so
		// the peer observes only genuine website behavior
		// (design v0.4 sections 2 and 3).
		s.counters.IncAuthenticationFailures()

		if s.cfg.Listen.Fallback.Enabled {
			s.counters.IncFallbackConnections()
		}

		s.runFallback(ctx, conn, buffered)

		return
	}

	s.counters.IncAuthenticationSuccesses()

	if err := runServerSession(
		ctx,
		s,
		conn,
	); err != nil {
		return
	}
}

// SetStreamHandler installs the handler for incoming TCP streams.
// It must be called before Serve.
func (s *Server) SetStreamHandler(
	handler IncomingStreamHandler,
) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.streamHandler = handler
}

// authenticateConnection reads and validates the fixed-size
// authentication block.
//
// It returns the raw bytes consumed from the connection so the
// caller can replay them to the fallback backend when
// authentication fails.
func (s *Server) authenticateConnection(
	conn *tls.Conn,
) ([]byte, error) {
	if conn == nil {
		return nil, errors.New("TLS connection is nil")
	}

	exporter, err := transport.Exporter(conn)
	if err != nil {
		return nil, fmt.Errorf(
			"obtain TLS exporter: %w",
			err,
		)
	}

	defer clear(exporter)

	magic, err := cryptox.DeriveWireMagic(s.masterSecret)
	if err != nil {
		return nil, fmt.Errorf(
			"derive wire magic: %w",
			err,
		)
	}

	authData := make(
		[]byte,
		cryptox.AuthBlockSize,
	)

	// Fast path for fallback traffic: peek at the two magic
	// bytes first. Genuine web traffic (an HTTP request, a TLS
	// ClientHello, ...) essentially never starts with the
	// deployment's derived magic, so it can be handed to the
	// fallback backend immediately instead of waiting for a
	// full auth block that will never arrive. A real client's
	// auth block also arrives in a single flight, so the peek
	// costs it nothing.
	n, err := io.ReadFull(conn, authData[:2])

	buffered := authData[:n]

	if err != nil {
		return buffered, fmt.Errorf(
			"read authentication block: %w",
			err,
		)
	}

	if err := cryptox.ValidateWireMagic(buffered, magic); err != nil {
		return buffered, err
	}

	n, err = io.ReadFull(conn, authData[2:])

	buffered = authData[:2+n]

	if err != nil {
		return buffered, fmt.Errorf(
			"read authentication block: %w",
			err,
		)
	}

	block, err := cryptox.ParseAuthBlock(authData, magic)
	if err != nil {
		return buffered, fmt.Errorf(
			"parse authentication block: %w",
			err,
		)
	}

	publicKey, exists := s.deviceKeys[block.DeviceID]
	if !exists {
		return buffered, ErrUnknownDevice
	}

	if err := cryptox.VerifyAuthBlock(
		block,
		publicKey,
		exporter,
		time.Now(),
		cryptox.DefaultAuthWindow,
	); err != nil {
		return buffered, fmt.Errorf(
			"%w: %v",
			ErrAuthentication,
			err,
		)
	}

	// Record the nonce only after the signature is verified.
	// This prevents invalid signatures from consuming cache entries.
	if err := s.nonceCache.CheckAndStore(
		block.DeviceID,
		block.Nonce,
		time.Now(),
	); err != nil {
		if errors.Is(err, cryptox.ErrNonceReplay) {
			s.counters.IncNonceReplays()
		}

		return buffered, fmt.Errorf(
			"nonce validation: %w",
			err,
		)
	}

	return buffered, nil
}

// fallbackBackendTLSConfig builds the TLS config for the
// fallback hop to the real-site backend. The config is built
// outside the transport constructors, so it must pin the
// production curve preferences explicitly: since Go 1.27.5 the
// stdlib default key shares drifted (a P-384 share alongside the
// X25519MLKEM768 hybrid), and an unpinned config would make this
// hop's ClientHello diverge from the behaviour the peer-facing
// side has always presented.
func fallbackBackendTLSConfig(serverName string) *tls.Config {
	backendTLS := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}

	transport.PinCurvePreferences(backendTLS)

	if serverName == "" {
		// The peer sent no SNI, so the loopback hop to our own
		// site backend cannot be name-verified. The peer-facing
		// side remains a fully verified wildcard-cert session.
		backendTLS.InsecureSkipVerify = true
	}

	return backendTLS
}

// runFallback relays an unauthenticated connection to the real-site
// backend (design v0.4 sections 2 and 3).
//
// No protocol bytes are generated by us: any bytes already read from
// the client are replayed to the backend first, and the two
// directions are then piped transparently. The peer observes a
// genuine website served over the valid TLS session it established.
func (s *Server) runFallback(
	ctx context.Context,
	conn *tls.Conn,
	buffered []byte,
) {
	if !s.cfg.Listen.Fallback.Enabled {
		return
	}

	address := s.cfg.Listen.Fallback.Address
	if address == "" {
		address = config.DefaultFallbackAddress
	}

	dialTimeout := time.Duration(
		s.cfg.Transport.Network.DialTimeoutSeconds,
	) * time.Second

	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: time.Duration(s.cfg.Transport.Network.TCPKeepaliveSeconds) * time.Second,
	}

	rawBackend, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return
	}

	serverName := conn.ConnectionState().ServerName

	backend := tls.Client(rawBackend, fallbackBackendTLSConfig(serverName))

	if err := backend.HandshakeContext(ctx); err != nil {
		rawBackend.Close()

		return
	}

	defer backend.Close()

	if len(buffered) > 0 {
		if _, err := backend.Write(buffered); err != nil {
			return
		}
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close(); _ = backend.Close() })
	defer stop()
	results := make(chan error, 2)
	copyDirection := func(dst, src *tls.Conn) {
		_, err := relay.Copy(dst, src, s.cfg.Flow.RelayBufferBytes)
		if err == nil {
			err = dst.CloseWrite()
		}
		results <- err
	}
	go copyDirection(backend, conn)
	go copyDirection(conn, backend)
	if err := <-results; err != nil {
		_ = conn.Close()
		_ = backend.Close()
	}
	<-results
}

// runServerSession runs one authenticated server-side session:
// Settings negotiation first, then the multiplexed session until
// it ends.
func runServerSession(
	ctx context.Context,
	s *Server,
	conn *tls.Conn,
) error {
	codec, err := protocol.DeriveCommandCodec(s.masterSecret)
	if err != nil {
		return fmt.Errorf(
			"derive command codec: %w",
			err,
		)
	}

	maxFrame := s.cfg.Flow.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = protocol.DefaultMaxFrameSize
	}

	// Settings negotiation happens before the session takes over.
	timeout := time.Duration(s.cfg.Transport.Network.HandshakeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	frame, err := codec.ReadFrame(conn, maxFrame)
	if err != nil {
		return fmt.Errorf(
			"read client settings: %w",
			err,
		)
	}

	clientSettings, err := ParseClientSettingsFrame(frame)
	if err != nil {
		return fmt.Errorf(
			"parse client settings: %w",
			err,
		)
	}

	if clientSettings.V2 != nil && clientSettings.MaxVersion < 2 {
		return fmt.Errorf("v2 settings from protocol v1 client")
	}
	if clientSettings.MaxVersion < byte(s.cfg.Session.MinProtocolVersion) {
		return ErrUnsupportedProtocolVersion
	}

	configured := ServerSettings{
		UDPClose: s.cfg.UDP.Enabled,
		// The capability switches come from the server
		// configuration (protocol.async_open /
		// protocol.optimistic_open, both defaulting to
		// enabled when absent); they were previously
		// hardcoded on, which left deployment and rollback
		// without a configuration gate (rework round 2).
		AsyncOpen: s.cfg.Session.Open.AsyncEnabled(),
		// Normalized at construction: optimistic open is
		// meaningless (and a validation error) without async
		// open beneath it, so an optimistic_open=true /
		// async_open=false configuration must not fail every
		// negotiation — it simply offers async off, both off.
		OptimisticOpen: s.cfg.Session.Open.OptimisticEnabled(),
		V2:             advertiseV2(s.cfg.Flow, s.cfg.Transport.Padding),
		IdleTimeoutSeconds: uint32(
			s.cfg.Session.IdleTimeoutSeconds,
		),
		MaxStreams: uint32(
			s.cfg.Session.MaxConcurrentStreams,
		),
		ReuseLimit: uint32(
			s.cfg.Session.MaxTotalStreams,
		),
	}

	if configured.IdleTimeoutSeconds == 0 {
		configured.IdleTimeoutSeconds = protocol.DefaultIdleTimeoutSeconds
	}

	if configured.MaxStreams == 0 {
		configured.MaxStreams = protocol.DefaultMaxStreams
	}

	if configured.ReuseLimit == 0 {
		configured.ReuseLimit = protocol.DefaultReuseLimit
	}

	negotiated, err := NegotiateServerSettings(
		configured,
		clientSettings,
	)
	if err != nil {
		return fmt.Errorf(
			"negotiate settings: %w",
			err,
		)
	}

	response, err := NewServerSettingsFrame(negotiated)
	if err != nil {
		return fmt.Errorf(
			"build server settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, response, maxFrame); err != nil {
		return fmt.Errorf(
			"write server settings: %w",
			err,
		)
	}

	var peer *V2Settings
	if negotiated.V2 != nil {
		if clientSettings.V2 != nil {
			// Single-flight negotiation (design v3): the
			// client's V2 parameters arrived with the initial
			// Settings, so no confirmation frame follows. The
			// server settings written above reach a pipelining
			// client as a correction, applied by its session
			// before any SYNACK is processed.
			peer = clientSettings.V2
			maxFrame = min(maxFrame, peer.MaxFrameSize)
		} else {
			ack, err := codec.ReadFrame(conn, maxFrame)
			if err != nil {
				return fmt.Errorf("read v2 client settings: %w", err)
			}
			extended, err := ParseClientSettingsFrame(ack)
			if err != nil {
				return err
			}
			if extended.V2 == nil || extended.ClientName != clientSettings.ClientName || extended.MaxVersion != clientSettings.MaxVersion {
				return fmt.Errorf("invalid v2 settings confirmation")
			}
			peer = extended.V2
			maxFrame = min(maxFrame, peer.MaxFrameSize)
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	options := makeSessionOptions(s.cfg.Flow, s.cfg.Transport.Padding, s.cfg.Flow.RelayBufferBytes,
		s.cfg.Session.Open.ResolvedMaxPendingStreams(int(negotiated.MaxStreams)), negotiated.V2, peer)

	lifetime := time.Duration(
		s.cfg.Session.MaxLifetimeSeconds,
	) * time.Second

	if lifetime <= 0 {
		lifetime = time.Duration(
			protocol.DefaultMaxLifetimeSeconds,
		) * time.Second
	}

	sess, err := newConfiguredSession(conn, codec, maxFrame, int(negotiated.MaxStreams),
		lifetime, int(negotiated.ReuseLimit), options)
	if err != nil {
		return fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	defer sess.Close()

	if negotiated.UDPClose {
		sess.udpCloseRole.Store(uint32(udpRoleServer))
	}
	sess.asyncOpen.Store(negotiated.AsyncOpen)
	sess.optimisticOpen.Store(negotiated.OptimisticOpen)
	sess.SetCounters(s.counters)
	sess.ctx = egress.WithPolicy(sess.ctx, s.cfg.Egress.Allow, s.counters)

	s.mu.RLock()
	handler := s.streamHandler
	s.mu.RUnlock()

	if handler != nil {
		if err := sess.SetIncomingStreamHandler(handler); err != nil {
			return fmt.Errorf(
				"set stream handler: %w",
				err,
			)
		}
	}

	attachSessionControllers(sess, serverHeartbeatParams(s.cfg.Session.Heartbeat))

	if s.cfg.UDP.Enabled {
		idle := time.Duration(
			s.cfg.UDP.IdleTimeoutSeconds,
		) * time.Second

		if idle <= 0 {
			idle = time.Minute
		}

		if mgr, err := NewUDPServerManager(sess, idle); err == nil {
			// The constructor attaches mgr. Install limits before launch.
			mgr.maxAssociations = s.cfg.UDP.MaxAssociations
			mgr.maxDatagramSize = s.cfg.UDP.MaxDatagramBytes

			defer mgr.Close()

			go udpSweepLoop(sess.ctx, mgr)
		}
	}

	sess.launch()
	select {
	case <-ctx.Done():
	case <-sess.Done():
	}

	return nil
}

// udpSweepLoop periodically expires idle UDP associations.
func udpSweepLoop(ctx context.Context, m *UDPManager) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.SweepIdle()
		}
	}
}

// heartbeatParams carries the heartbeat controller settings
// resolved from one side's configuration. Heartbeat is not
// negotiated: each side's controller follows its own
// configuration. A zero field selects the compiled default at
// attach time, so an unconfigured side behaves exactly as it
// did before the settings were plumbed through.
type heartbeatParams struct {
	minInterval time.Duration
	maxInterval time.Duration
	timeout     time.Duration
	missLimit   int
}

// resolve fills any zero field with the compiled default.
func (p heartbeatParams) resolve() heartbeatParams {
	if p.minInterval <= 0 {
		p.minInterval = DefaultHeartbeatMin
	}

	if p.maxInterval <= 0 {
		p.maxInterval = DefaultHeartbeatMax
	}

	if p.timeout <= 0 {
		p.timeout = DefaultHeartbeatTimeout
	}

	return p
}

// serverHeartbeatParams converts the server session
// configuration into heartbeat controller settings. The
// response timeout has no configuration key (it is a fixed
// mechanism parameter) and stays at the compiled default.
func serverHeartbeatParams(cfg config.HeartbeatConfig) heartbeatParams {
	return heartbeatParams{
		minInterval: time.Duration(cfg.MinIntervalSeconds) * time.Second,
		maxInterval: time.Duration(cfg.MaxIntervalSeconds) * time.Second,
		missLimit:   cfg.MaxMisses,
	}
}

// clientHeartbeatParams converts the client session
// configuration into heartbeat controller settings.
func clientHeartbeatParams(cfg config.HeartbeatConfig) heartbeatParams {
	return heartbeatParams{
		minInterval: time.Duration(cfg.MinIntervalSeconds) * time.Second,
		maxInterval: time.Duration(cfg.MaxIntervalSeconds) * time.Second,
		missLimit:   cfg.MaxMisses,
	}
}

// attachSessionControllers wires the per-session controllers:
// padding shaping (with update support) and heartbeat keepalive.
//
// The heartbeat controller is built from params (already
// resolved from the owning side's configuration); the miss
// limit is the number of consecutive heartbeat response
// timeouts tolerated before the session is torn down, and a
// value below 1 leaves the controller at its default.
func attachSessionControllers(sess *Session, params heartbeatParams) {
	if scheme, err := DefaultPaddingSchemeConfig(); err == nil {
		if state, err := NewPaddingState(scheme); err == nil {
			sess.SetPaddingState(state)

			if controller, err := NewPaddingUpdateController(
				state,
				1,
			); err == nil {
				sess.SetPaddingUpdateController(controller)
			}
		}
	}

	params = params.resolve()

	hb, err := NewHeartbeatController(
		params.minInterval,
		params.maxInterval,
		params.timeout,
	)
	if err == nil {
		if params.missLimit > 0 {
			_ = hb.SetMissLimit(params.missLimit)
		}

		hb.SetCounters(sess.counters)

		sess.SetHeartbeatController(hb)

		go func() {
			if err := hb.Run(
				sess.ctx,
				func(f *protocol.Frame) error {
					return sess.sendFrame(sess.ctx, f)
				},
			); err != nil {
				// Record the heartbeat error as the session's
				// terminal reason before tearing down, so the
				// session-closed log line names it.
				sess.fail(err)

				_ = sess.Close()
			}
		}()
	}
}

// Close releases server-side sensitive material.
//
// Close should be called only after Serve has stopped and all
// active sessions have been terminated.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}

	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true

		clear(s.masterSecret)
		s.masterSecret = nil

		for id, key := range s.deviceKeys {
			clear(key)
			delete(s.deviceKeys, id)
		}

		s.mu.Unlock()

		if s.nonceCache != nil {
			s.nonceCache.Reset()
		}
	})

	return nil
}

// NewClient creates and initializes a client instance.
func NewClient(
	cfg *config.ClientConfig,
	tlsConfig *tls.Config,
) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("client configuration cannot be nil")
	}
	cfgCopy := *cfg
	cfg = &cfgCopy
	if err := cfg.ApplyDefaults(); err != nil {
		return nil, err
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	masterSecret, err := cryptox.LoadMasterSecret(
		cfg.Identity.MasterSecretFile,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"load deployment master secret: %w",
			err,
		)
	}

	effective, err := protocol.DeploymentWireSecret(masterSecret, cfg.Identity.DeploymentID)
	clear(masterSecret)
	if err != nil {
		return nil, fmt.Errorf("derive deployment wire secret: %w", err)
	}
	masterSecret = effective

	privateKey, err := loadPrivateKey(
		cfg.Identity.Device.PrivateKeyFile,
	)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"load device private key: %w",
			err,
		)
	}

	tlsClone, err := transport.CloneTLSConfig(tlsConfig)
	if err != nil {
		clear(masterSecret)
		clear(privateKey)

		return nil, fmt.Errorf(
			"clone TLS configuration: %w",
			err,
		)
	}

	dialer := transport.NewClientDialer()
	dialer.SetKeepAlive(time.Duration(cfg.Transport.Network.TCPKeepaliveSeconds) * time.Second)

	return &Client{
		cfg:          cfg,
		tlsConfig:    tlsClone,
		dialer:       dialer,
		masterSecret: masterSecret,
		privateKey:   privateKey,
	}, nil
}

// SetDialFunc overrides how the underlying TCP connection is
// established (used by embeddings that route the dial, and by
// tests). It must be called before the pool starts dialing.
func (c *Client) SetDialFunc(dial transport.DialFunc) {
	c.dialFunc = dial
}

// Close stops the client and releases sensitive material.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}

	c.closeOnce.Do(func() {
		c.mu.Lock()

		c.closed = true

		if c.runCancel != nil {
			c.runCancel()
			c.runCancel = nil
		}

		pool := c.pool

		clear(c.masterSecret)
		c.masterSecret = nil

		clear(c.privateKey)
		c.privateKey = nil

		c.mu.Unlock()

		if pool != nil {
			_ = pool.Close()
		}
	})

	return nil
}

// StartPool creates the client session pool and, when configured,
// pre-warms the minimum number of authenticated sessions.
//
// The returned pool is owned by the Client and is closed by Close.
func (c *Client) StartPool(
	ctx context.Context,
) (*SessionPool, error) {
	if c == nil {
		return nil, errors.New("client is nil")
	}

	if ctx == nil {
		return nil, errors.New("client context cannot be nil")
	}

	c.mu.Lock()

	if c.closed {
		c.mu.Unlock()

		return nil, ErrSessionClosed
	}

	if c.pool != nil {
		pool := c.pool
		c.mu.Unlock()

		return pool, nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	c.runCancel = cancel
	master := append([]byte(nil), c.masterSecret...)

	c.mu.Unlock()
	defer clear(master)

	codec, err := protocol.DeriveCommandCodec(master)
	if err != nil {
		cancel()

		return nil, fmt.Errorf(
			"derive command codec: %w",
			err,
		)
	}

	maxFrame := c.cfg.Flow.MaxFrameBytes

	factory := func(
		fctx context.Context,
	) (*Session, error) {
		return c.dialSession(fctx, codec, maxFrame)
	}

	poolCfg := DefaultSessionPoolConfig()

	if c.cfg.Session.Pool.MinSessions > 0 {
		poolCfg.MinWarmSessions = c.cfg.Session.Pool.MinSessions
	}

	if c.cfg.Session.Pool.MaxSessions > 0 {
		poolCfg.MaxSessions = c.cfg.Session.Pool.MaxSessions
	}

	if c.cfg.Session.Pool.MaxConcurrentStreams > 0 {
		poolCfg.MaxStreamsPerSession = c.cfg.Session.Pool.MaxConcurrentStreams
	}

	pool, err := NewSessionPool(runCtx, factory, poolCfg)
	if err != nil {
		cancel()

		return nil, fmt.Errorf(
			"create session pool: %w",
			err,
		)
	}

	c.mu.Lock()
	c.pool = pool
	c.mu.Unlock()

	if c.cfg.Session.Pool.Prewarm {
		if err := pool.Warmup(runCtx); err != nil {
			return nil, fmt.Errorf(
				"warm up session pool: %w",
				err,
			)
		}
	}

	return pool, nil
}

// negotiationSnapshot returns the cached authoritative server
// settings and whether the server is known to require the legacy
// two-step Settings exchange.
func (c *Client) negotiationSnapshot() (*ServerSettings, bool) {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	var cached *ServerSettings
	if c.negoCache != nil {
		settings := *c.negoCache
		cached = &settings
	}

	return cached, c.negoLegacy
}

// recordNegotiation stores the authoritative settings of a
// successful negotiation and clears the legacy-server mark: the
// server demonstrably speaks the current protocol.
func (c *Client) recordNegotiation(settings ServerSettings) {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	stored := settings
	c.negoCache = &stored
	c.negoLegacy = false
	c.negoColdFailed = false
}

// recordLegacyServer remembers that the server rejected (or
// could not complete) single-flight Settings negotiation, so
// subsequent dials use the legacy two-step directly. It may only
// be called on evidence gathered by the synchronous negotiation
// path, which waits for the server's reply: a failure during
// that Settings exchange is how a pre-v3 server manifests.
func (c *Client) recordLegacyServer() {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	c.negoLegacy = true
	c.negoColdFailed = false
}

// coldOptimisticFailed reports whether the previous
// provisional dial died before its correction arrived.
func (c *Client) coldOptimisticFailed() bool {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	return c.negoColdFailed
}

// markColdOptimisticFailed records the pre-correction death
// of a provisional session (see negoColdFailed).
func (c *Client) markColdOptimisticFailed() {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	c.negoColdFailed = true
}

// provisionalServerSettings builds the conservative stand-in
// for the server's authoritative settings used by a cold-start
// optimistic dial: protocol defaults for the session limits,
// and flow-control windows far below any real advertisement
// (see the constants in settings.go). Capabilities that must
// be confirmed by the correction (UDP_CLOSE, async open) are
// never inherited from the provisional values.
func provisionalServerSettings(cfg *config.ClientConfig) ServerSettings {
	local := advertiseV2(cfg.Flow, cfg.Transport.Padding)

	return ServerSettings{
		IdleTimeoutSeconds: DefaultIdleTimeoutSeconds,
		MaxStreams:         DefaultMaxStreams,
		ReuseLimit:         DefaultReuseLimit,
		V2: &V2Settings{
			StreamWindow:  provisionalStreamWindow,
			SessionWindow: provisionalSessionWindow,
			MaxFrameSize:  protocol.DefaultMaxFrameSize,
			PaddingMode:   local.PaddingMode,
		},
	}
}

// invalidateNegotiationCache drops the cached authoritative
// settings without marking the server legacy. It is used when
// an optimistic session ends before the server's correction
// frame is applied: that proves nothing about the server (a
// short-lived client may simply close first). The caller (the
// unconfirmed-death hook) also marks the cold-optimistic
// failure, so the next dial falls back to the synchronous
// single-flight probe — not to another optimistic dial —
// which can authoritatively tell a current server from a
// legacy one.
func (c *Client) invalidateNegotiationCache() {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	c.negoCache = nil
}

// dialSession performs the complete client-side connection
// procedure: TLS handshake, authentication, Settings negotiation
// and session initialization. It is the SessionFactory used by
// the client pool.
//
// Negotiation strategy (design v3, replacing the v2 two-step):
//
//   - With cached settings from an earlier negotiation, the
//     session is created optimistically: the client advertises
//     its V2 parameters in the first Settings, builds the
//     session from the cached server parameters and returns it
//     immediately, so the pool can pipeline stream SYNs in the
//     same flight. The server's authoritative settings arrive
//     as a correction frame and are applied by the session
//     before any SYNACK can be processed.
//   - Without a cache, the session is created optimistically
//     from conservative provisional settings (see
//     provisionalServerSettings), so the first Settings and
//     the first SYN still share one flight and cold start
//     pays no synchronous negotiation round trip. If that
//     provisional session dies before the correction arrives,
//     the next dial negotiates synchronously (which detects
//     a legacy server authoritatively), so a server that
//     rejects the optimistic first flight costs one failed
//     dial per process, not a loop. The same applies when a
//     CACHED session dies unconfirmed: the cache is dropped
//     and the cold-optimistic failure marked, so the next
//     dial is the synchronous probe, never another optimistic
//     dial (rework round 2, P0-6).
//   - The synchronous single-flight path remains as the
//     fallback detector: it waits for the server's reply, and
//     a rejection there (a pre-v3 server drops the connection
//     instead of replying) is retried once with the legacy
//     two-step.
//   - A server known to be legacy is dialed with the two-step
//     directly.
func (c *Client) dialSession(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
) (*Session, error) {
	cached, legacy := c.negotiationSnapshot()

	if !legacy && cached != nil && cached.V2 != nil {
		return c.dialSessionOptimistic(ctx, codec, maxFrame, *cached, false)
	}

	if !legacy && cached == nil && !c.coldOptimisticFailed() {
		return c.dialSessionOptimistic(ctx, codec, maxFrame, provisionalServerSettings(c.cfg), true)
	}

	if !legacy {
		sess, rejected, err := c.dialSessionSync(ctx, codec, maxFrame, true)
		if err == nil {
			return sess, nil
		}

		if !rejected {
			return nil, err
		}

		// The server predates single-flight negotiation.
		c.recordLegacyServer()
	}

	return c.dialSessionSyncLegacy(ctx, codec, maxFrame)
}

// dialSessionSyncLegacy is the pre-v3 two-step negotiation, kept
// verbatim for servers that reject V2 parameters in the initial
// Settings.
func (c *Client) dialSessionSyncLegacy(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
) (*Session, error) {
	sess, _, err := c.dialSessionSync(ctx, codec, maxFrame, false)
	return sess, err
}

// connectAuthenticated dials the server and completes TLS and
// lantls authentication, returning the connection with the
// negotiation deadline still armed. The caller owns the
// connection and must clear the deadline before handing it to a
// session.
func (c *Client) connectAuthenticated(
	ctx context.Context,
	codec *protocol.CommandCodec,
) (transport.ClientConnection, func() bool, error) {
	dialTimeout := time.Duration(
		c.cfg.Transport.Network.DialTimeoutSeconds,
	) * time.Second

	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	conn, err := c.dialer.Dial(
		ctx,
		c.cfg.Server.Address,
		c.tlsConfig,
		dialTimeout,
		c.cfg.Transport.TLS.Fingerprint,
		c.dialFunc,
	)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"dial server: %w",
			err,
		)
	}

	// Keep authentication + Settings bounded and cancelable.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })

	timeout := time.Duration(c.cfg.Transport.Network.HandshakeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		stop()
		return nil, nil, err
	}
	if err := c.authenticateTLS(conn); err != nil {
		conn.Close()
		stop()

		return nil, nil, err
	}

	return conn, stop, nil
}

// finishDial clears the negotiation deadline and checks for
// cancellation, mirroring the pre-v3 dial sequence.
func finishDial(
	ctx context.Context,
	conn transport.ClientConnection,
	stop func() bool,
) error {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return err
	}
	if !stop() && ctx.Err() != nil {
		_ = conn.Close()
		return ctx.Err()
	}
	return nil
}

// dialSessionSync negotiates synchronously: it writes the first
// Settings (carrying the client's V2 parameters when singleFlight
// is set, without them otherwise) and waits for the server's
// reply before creating the session.
//
// The rejected result reports whether the failure happened
// during the Settings exchange itself, which is how a pre-v3
// server manifests (it drops the connection instead of
// replying); dial and authentication failures are not rejections.
func (c *Client) dialSessionSync(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
	singleFlight bool,
) (sess *Session, rejected bool, err error) {
	conn, stop, err := c.connectAuthenticated(ctx, codec)
	if err != nil {
		return nil, false, err
	}

	local := advertiseV2(c.cfg.Flow, c.cfg.Transport.Padding)

	first := ClientSettings{
		ClientName: "lantls-client",
		MaxVersion: CurrentProtocolVersion,
	}
	if singleFlight {
		first.V2 = local
	} else {
		first.MaxVersion = legacySettingsVersion
	}

	settingsFrame, err := NewClientSettingsFrame(first)
	if err != nil {
		conn.Close()
		stop()

		return nil, false, fmt.Errorf(
			"build client settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, settingsFrame, maxFrame); err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"write client settings: %w",
			err,
		)
	}

	response, err := codec.ReadFrame(conn, maxFrame)
	if err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"read server settings: %w",
			err,
		)
	}

	serverSettings, err := ParseServerSettingsFrame(response)
	if err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"parse server settings: %w",
			err,
		)
	}

	if serverSettings.UDPClose && first.MaxVersion < udpCloseVersion {
		_ = conn.Close()
		stop()
		return nil, false, fmt.Errorf("%w: unsolicited UDP_CLOSE", ErrInvalidServerSettings)
	}
	if serverSettings.AsyncOpen && first.MaxVersion < asyncOpenVersion {
		_ = conn.Close()
		stop()
		return nil, false, fmt.Errorf("%w: unsolicited async open", ErrInvalidServerSettings)
	}
	if serverSettings.AsyncOpen && serverSettings.V2 == nil {
		_ = conn.Close()
		stop()
		return nil, false, fmt.Errorf("%w: async open without v2 settings", ErrInvalidServerSettings)
	}
	if serverSettings.OptimisticOpen && first.MaxVersion < optimisticOpenVersion {
		_ = conn.Close()
		stop()
		return nil, false, fmt.Errorf("%w: unsolicited optimistic open", ErrInvalidServerSettings)
	}
	if serverSettings.OptimisticOpen && (!serverSettings.AsyncOpen || serverSettings.V2 == nil) {
		_ = conn.Close()
		stop()
		return nil, false, fmt.Errorf("%w: optimistic open without async open or v2 settings", ErrInvalidServerSettings)
	}
	if !singleFlight {
		// Legacy two-step: the server's reply carried its V2
		// parameters; confirm ours in a second Settings before
		// the session starts.
		if serverSettings.V2 != nil {
			ack, err := NewClientSettingsFrame(ClientSettings{ClientName: "lantls-client", MaxVersion: first.MaxVersion, V2: local})
			if err != nil {
				_ = conn.Close()
				stop()
				return nil, false, err
			}
			if err := codec.WriteFrame(conn, ack, min(maxFrame, serverSettings.V2.MaxFrameSize)); err != nil {
				_ = conn.Close()
				stop()
				return nil, false, fmt.Errorf("write v2 client settings: %w", err)
			}
			maxFrame = min(maxFrame, serverSettings.V2.MaxFrameSize)
		} else {
			local = nil
		}
	} else if serverSettings.V2 != nil {
		maxFrame = min(maxFrame, serverSettings.V2.MaxFrameSize)
	} else {
		// The server ignored the V2 advertisement entirely;
		// run this session as a v1 session, as a pre-v3 client
		// would have.
		local = nil
	}

	if err := finishDial(ctx, conn, stop); err != nil {
		return nil, false, err
	}

	options := makeSessionOptions(c.cfg.Flow, c.cfg.Transport.Padding, c.cfg.Flow.RelayBufferBytes, 0, local, serverSettings.V2)

	lifetime := time.Duration(
		protocol.DefaultMaxLifetimeSeconds,
	) * time.Second

	sess, err = newConfiguredSession(conn, codec, maxFrame, int(serverSettings.MaxStreams),
		lifetime, int(serverSettings.ReuseLimit), options)
	if err != nil {
		conn.Close()

		return nil, false, fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	if serverSettings.UDPClose {
		sess.udpCloseRole.Store(uint32(udpRoleClient))
	}
	sess.asyncOpen.Store(serverSettings.AsyncOpen)
	sess.optimisticOpen.Store(serverSettings.OptimisticOpen)
	c.recordNegotiation(serverSettings)

	attachSessionControllers(sess, clientHeartbeatParams(c.cfg.Session.Heartbeat))
	sess.launch()

	return sess, false, nil
}

// dialSessionOptimistic creates a session from the cached server
// settings without waiting for the server's reply: the first
// Settings carries the client's V2 parameters, the session is
// built from the cache and returned immediately so the pool can
// pipeline stream SYNs in the same flight. The server's
// authoritative settings arrive as a CmdServerSettings frame and
// are applied by the session's correction path (see
// Session.applyServerSettings) before any SYNACK is processed.
//
// If the session dies before the correction arrives, the cached
// settings are dropped (see the onNegoUnconfirmedDeath hook
// installed below): the next dial then negotiates synchronously,
// which can authoritatively detect a server that predates
// single-flight negotiation. The early close alone is not
// evidence of that — a short-lived client may simply close
// first (Fix B).
func (c *Client) dialSessionOptimistic(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
	cached ServerSettings,
	provisional bool,
) (*Session, error) {
	conn, stop, err := c.connectAuthenticated(ctx, codec)
	if err != nil {
		return nil, err
	}

	local := advertiseV2(c.cfg.Flow, c.cfg.Transport.Padding)

	settingsFrame, err := NewClientSettingsFrame(ClientSettings{
		ClientName: "lantls-client",
		MaxVersion: CurrentProtocolVersion,
		V2:         local,
	})
	if err != nil {
		conn.Close()
		stop()

		return nil, fmt.Errorf(
			"build client settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, settingsFrame, maxFrame); err != nil {
		conn.Close()
		stop()

		return nil, fmt.Errorf(
			"write client settings: %w",
			err,
		)
	}

	if err := finishDial(ctx, conn, stop); err != nil {
		return nil, err
	}

	options := makeSessionOptions(c.cfg.Flow, c.cfg.Transport.Padding, c.cfg.Flow.RelayBufferBytes, 0, local, cached.V2)

	lifetime := time.Duration(
		protocol.DefaultMaxLifetimeSeconds,
	) * time.Second

	sess, err := newConfiguredSession(conn, codec, min(maxFrame, cached.V2.MaxFrameSize), int(cached.MaxStreams),
		lifetime, int(cached.ReuseLimit), options)
	if err != nil {
		conn.Close()

		return nil, fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	// Never inherit UDP_CLOSE from the cache. This transport must
	// independently confirm the offer before the first UDP allocation.
	sess.udpCloseOffered = true
	// Async open may be inherited from a real negotiation
	// cache: the peer re-negotiates per session and only ever
	// answers Accepted when it enabled the capability for
	// this session, so acting on it pre-correction is safe.
	// The provisional settings never carry it. Note the cache
	// itself stores the FULL authoritative ServerSettings
	// (see recordNegotiation); what is inherited is decided
	// here, at consumption time, field by field — the cache
	// does not store "only AsyncOpen" (rework round 2
	// documentation correction).
	sess.asyncOpen.Store(cached.AsyncOpen)
	// Local optimistic open is NEVER inherited, not even from
	// a real cache: sending data before any acknowledgement
	// waits for this session's own authoritative correction.
	sess.localFrameCeiling = maxFrame
	sess.provisionalSettings = provisional
	sess.settingsConfirm = make(chan struct{})
	sess.onServerSettings = func(settings ServerSettings) {
		c.recordNegotiation(settings)
	}
	// If the session dies before its correction arrives, the
	// fallback state must be recorded before any redial can
	// observe the death. The hook runs synchronously inside
	// the session's teardown, ahead of Done closing (the
	// previous watcher goroutine could lose that race and let
	// a redial go optimistic against a server that had just
	// rejected the optimistic flight). A provisional session
	// has no cache to invalidate; instead the next dial is
	// forced onto the synchronous path so a server that
	// rejects the optimistic cold start is detected
	// authoritatively instead of being retried optimistically
	// forever. A cached session drops its cache AND marks the
	// cold-optimistic failure, so the next dial goes straight
	// to the synchronous probe (not to another provisional
	// optimistic dial), which can authoritatively detect a
	// server that predates single-flight negotiation. The
	// server is NOT marked legacy either way: an early close
	// is not evidence of rejection — a short-lived client may
	// simply close first (Fix B). Only the synchronous path
	// may record the legacy mark.
	sess.onNegoUnconfirmedDeath = func() {
		if provisional {
			c.markColdOptimisticFailed()
		} else {
			c.invalidateNegotiationCache()
			// A cached session that dies unconfirmed must
			// ALSO mark the cold-optimistic failure: dropping
			// the cache alone routes the next dial to the
			// provisional optimistic path (no cache + no
			// failure mark), and the one after that to
			// another provisional — the pool's redial budget
			// is spent re-entering optimistic dials, and
			// against an endpoint that refuses the
			// single-flight flight outright the first request
			// then fails outright instead of being rescued
			// by the synchronous probe (rework round 2,
			// P0-6; 小C's downgrade matrix reproduced the
			// first-request failure 10/10). With both marks,
			// the next dial goes straight to the synchronous
			// probe, which is also the only path allowed to
			// record the legacy mark.
			c.markColdOptimisticFailed()
		}
	}

	attachSessionControllers(sess, clientHeartbeatParams(c.cfg.Session.Heartbeat))
	sess.launch()

	return sess, nil
}
