package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
)

// defaultKeepAlive is the TCP keepalive period applied by the
// dial helpers when the caller does not specify one: the
// configuration package's default for
// transport.network.tcp_keepalive_seconds, which is where the
// value is defined.
const defaultKeepAlive = config.DefaultTCPKeepaliveSeconds * time.Second

var (
	ErrInvalidDialTimeout = errors.New("invalid dial timeout")
	ErrTLSHandshake       = errors.New("TLS handshake failed")
)

// DialTLS establishes a TCP connection and performs a TLS 1.3 handshake.
//
// The supplied TLS configuration is cloned before use to avoid
// concurrent modification of shared configuration.
func DialTLS(

	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
) (*tls.Conn, error) {
	return DialTLSWithKeepAlive(ctx, address, tlsConfig, timeout, defaultKeepAlive)
}

// DialTLSWithKeepAlive is DialTLS with the TCP keepalive
// period of the underlying connection set explicitly (the
// transport.network.tcp_keepalive_seconds configuration key,
// plumbed through by the client dialer). A non-positive
// keepAlive selects the default.
func DialTLSWithKeepAlive(

	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
	keepAlive time.Duration,
) (*tls.Conn, error) {
	if ctx == nil {
		return nil, errors.New("dial context cannot be nil")
	}

	if address == "" {
		return nil, errors.New("server address cannot be empty")
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	if timeout <= 0 {
		return nil, ErrInvalidDialTimeout
	}

	cfg, err := CloneTLSConfig(tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("clone TLS configuration: %w", err)
	}

	PinCurvePreferences(cfg)

	if cfg.InsecureSkipVerify {
		return nil, errors.New("insecure TLS verification is forbidden")
	}

	if keepAlive <= 0 {
		keepAlive = defaultKeepAlive
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control:   dialControl,
	}

	tlsDialer := &tls.Dialer{
		NetDialer: dialer,

		Config: cfg,
	}

	rawConn, err := tlsDialer.DialContext(
		ctx,
		"tcp",
		address,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"establish TLS connection: %w",
			err,
		)
	}

	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()

		return nil, errors.New(
			"TLS dialer returned an unexpected connection type",
		)
	}

	state := conn.ConnectionState()

	if !state.HandshakeComplete {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"%w: handshake incomplete",
			ErrTLSHandshake,
		)
	}

	if state.Version != tls.VersionTLS13 {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"%w: expected TLS 1.3, negotiated 0x%04x",
			ErrTLSHandshake,
			state.Version,
		)
	}

	return conn, nil
}

// DialTLSWithDialFunc is DialTLS with the raw TCP connection
// provided by dial instead of a plain net.Dialer.
func DialTLSWithDialFunc(
	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
	dial DialFunc,
) (*tls.Conn, error) {
	if ctx == nil {
		return nil, errors.New("dial context cannot be nil")
	}

	if address == "" {
		return nil, errors.New("server address cannot be empty")
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	if dial == nil {
		return nil, errors.New("dial function cannot be nil")
	}

	if timeout <= 0 {
		return nil, ErrInvalidDialTimeout
	}

	cfg, err := CloneTLSConfig(tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("clone TLS configuration: %w", err)
	}

	PinCurvePreferences(cfg)

	if cfg.InsecureSkipVerify {
		return nil, errors.New("insecure TLS verification is forbidden")
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dial(dialCtx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("establish TCP connection: %w", err)
	}

	pinReceiveBuffer(rawConn)

	conn := tls.Client(rawConn, cfg)

	if err := conn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()

		return nil, fmt.Errorf("establish TLS connection: %w", err)
	}

	state := conn.ConnectionState()

	if !state.HandshakeComplete {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"%w: handshake incomplete",
			ErrTLSHandshake,
		)
	}

	if state.Version != tls.VersionTLS13 {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"%w: expected TLS 1.3, negotiated 0x%04x",
			ErrTLSHandshake,
			state.Version,
		)
	}

	return conn, nil
}

// DialTLSWithHandshakeTimeout establishes a TLS connection using
// a dedicated timeout for the complete connection and handshake.
//
// The parent context can cancel the operation at any time.
func DialTLSWithHandshakeTimeout(
	parent context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
) (*tls.Conn, error) {
	if parent == nil {
		return nil, errors.New("parent context cannot be nil")
	}

	if timeout <= 0 {
		return nil, ErrInvalidDialTimeout
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	return DialTLS(
		ctx,
		address,
		tlsConfig,
		timeout,
	)
}
