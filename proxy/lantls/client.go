package lantls

import (
	"context"
	"crypto/ed25519"
	stdnet "net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"

	lconfig "github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/cryptox"
	lprotocol "github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	lsession "github.com/xtls/xray-core/proxy/lantls/internal/session"
	ltransport "github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

// udpManagerWarmupTimeout bounds the on-demand pool warmup
// triggered when the first UDP flow finds a cold pool. Warmup
// dials up to the configured minimum session count; the bound
// only caps how long the first UDP flow waits for that, and a
// partial warmup is still useful.
const udpManagerWarmupTimeout = 10 * time.Second

// Client is the lantls outbound handler. It owns one lantls
// client (session pool) built from the outbound configuration;
// every Process call opens streams or UDP associations on that
// shared pool, exactly like the standalone client's SOCKS5 front
// did, with Xray's dispatcher in place of the SOCKS5 server.
type Client struct {
	ctx           context.Context
	policyManager policy.Manager
	server        string // host:port of the lantls server
	inner         *lsession.Client

	poolOnce sync.Once
	pool     *lsession.SessionPool
	poolErr  error

	// dialer holds the most recent internet.Dialer handed to
	// Process. The lantls session factory dials the server
	// through it (via the client's DialFunc hook) so the server
	// connection keeps Xray's socket protections instead of
	// being a bare net.Dial. Before the first Process call there
	// is no Xray dialer yet; the pool is started lazily by
	// Process precisely so a dialer is always available.
	dialer atomic.Value // internet.Dialer

	udpMu      sync.Mutex
	udpManager *lsession.UDPManager
	// udpSession is the pool session udpManager is bound to. A
	// UDPManager multiplexes over exactly one session, and
	// sessions age out (Session.Healthy turns false at
	// maxLifetime or on close), so the cached manager must be
	// rebuilt once its session is no longer healthy; caching it
	// for the life of the Client would break all UDP traffic
	// after the first session rotation.
	udpSession *lsession.Session
}

// NewClient creates a new lantls outbound handler.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Address == "" {
		return nil, errors.New("lantls server address is not set")
	}
	if config.Port == 0 {
		return nil, errors.New("lantls server port is not set")
	}
	if config.DeviceId <= 0 {
		return nil, errors.New("lantls device_id is not set")
	}

	serverName := config.ServerName
	if serverName == "" {
		serverName = config.Address
	}

	fingerprint := config.Fingerprint
	if fingerprint == "" {
		fingerprint = lconfig.FingerprintChrome
	}
	if fingerprint != lconfig.FingerprintChrome && fingerprint != lconfig.FingerprintGo {
		return nil, errors.New("lantls fingerprint must be \"chrome\" or \"go\"")
	}

	server := stdnet.JoinHostPort(config.Address, strconv.Itoa(int(config.Port)))

	lcfg := &lconfig.ClientConfig{
		DeploymentID: config.DeploymentId,
		Server:       server,
		TLS: lconfig.TLSConfig{
			Enabled:     true,
			ServerName:  serverName,
			MinVersion:  "1.3",
			MaxVersion:  "1.3",
			Fingerprint: fingerprint,
		},
		Device: lconfig.ClientDeviceConfig{
			ID: int(config.DeviceId),
		},
		SessionPool: lconfig.SessionPoolConfig{
			MinSessions:          4,
			MaxSessions:          4,
			MaxStreamsPerSession: 64,
			Prewarm:              false,
		},
		Network: lconfig.NetworkConfig{
			DialTimeoutSeconds:      10,
			HandshakeTimeoutSeconds: 10,
			TCPKeepaliveSeconds:     60,
		},
		Logging: lconfig.LoggingConfig{
			Level:        "info",
			CountersOnly: true,
		},
	}

	tlsConfig, err := ltransport.NewClientTLSConfig(lcfg.TLS)
	if err != nil {
		return nil, errors.New("failed to build lantls TLS config").Base(err)
	}

	c := &Client{
		ctx:           ctx,
		policyManager: core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager),
		server:        server,
	}

	inlineKey := config.DevicePrivateKey != ""
	inlineSecret := config.MasterSecret != ""
	fileKey := config.DevicePrivateKeyFile != ""
	fileSecret := config.MasterSecretFile != ""

	switch {
	case inlineKey && inlineSecret && !fileKey && !fileSecret:
		rawSecret, err := cryptox.DecodeMasterSecret([]byte(config.MasterSecret))
		if err != nil {
			return nil, errors.New("failed to decode lantls master_secret").Base(err)
		}
		defer clear(rawSecret)

		priv, err := lsession.ParseDevicePrivateKey([]byte(config.DevicePrivateKey))
		if err != nil {
			return nil, errors.New("failed to parse lantls device_private_key").Base(err)
		}
		defer clear(priv)

		inner, err := lsession.NewClientWithMaterial(lcfg, tlsConfig, rawSecret, ed25519.PrivateKey(priv))
		if err != nil {
			return nil, errors.New("failed to create lantls client").Base(err)
		}
		c.inner = inner
	case fileKey && fileSecret && !inlineKey && !inlineSecret:
		lcfg.MasterSecretFile = config.MasterSecretFile
		lcfg.Device.PrivateKeyFile = config.DevicePrivateKeyFile

		inner, err := lsession.NewClient(lcfg, tlsConfig)
		if err != nil {
			return nil, errors.New("failed to create lantls client").Base(err)
		}
		c.inner = inner
	default:
		return nil, errors.New("lantls key material must be given either fully inline (device_private_key + master_secret) or fully by file (device_private_key_file + master_secret_file)")
	}

	// Route the server dial through Xray's internet.Dialer
	// whenever Process has supplied one; fall back to a plain
	// dial only if the pool ever dials before the first Process
	// (it is started lazily by Process, so this is a belt-and-
	// braces path, e.g. for maintenance redials after close).
	c.inner.SetDialFunc(func(dctx context.Context, network string, address string) (stdnet.Conn, error) {
		if d, ok := c.dialer.Load().(internet.Dialer); ok && d != nil {
			host, portStr, err := stdnet.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := net.PortFromString(portStr)
			if err != nil {
				return nil, err
			}
			dest := net.Destination{
				Network: net.Network_TCP,
				Address: net.ParseAddress(host),
				Port:    port,
			}
			return d.Dial(dctx, dest)
		}
		var nd stdnet.Dialer
		return nd.DialContext(dctx, network, address)
	})

	return c, nil
}

func (c *Client) ensurePool() (*lsession.SessionPool, error) {
	c.poolOnce.Do(func() {
		c.pool, c.poolErr = c.inner.StartPool(c.ctx)
	})
	return c.pool, c.poolErr
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	c.dialer.Store(dialer)

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "lantls"
	destination := ob.Target

	pool, err := c.ensurePool()
	if err != nil {
		return errors.New("failed to start lantls session pool").Base(err)
	}

	target := lprotocol.Address{
		Host: destination.Address.String(),
		Port: uint16(destination.Port),
	}

	sessionPolicy := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, sessionPolicy.Timeouts.ConnectionIdle)

	if destination.Network == net.Network_UDP {
		return c.processUDP(ctx, link, pool, target, timer, sessionPolicy.Timeouts)
	}
	return c.processTCP(ctx, link, pool, target, timer, sessionPolicy.Timeouts)
}

func (c *Client) processTCP(ctx context.Context, link *transport.Link, pool *lsession.SessionPool, target lprotocol.Address, timer *signal.ActivityTimer, timeouts policy.Timeout) error {
	stream, err := pool.OpenStream(ctx, target)
	if err != nil {
		return errors.New("failed to open lantls stream").Base(err)
	}
	defer stream.Close()

	errors.LogInfo(ctx, "tunneling request to ", target.String(), " via lantls ", c.server)

	postRequest := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		if err := buf.Copy(link.Reader, buf.NewWriter(stream), buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}
		_ = stream.CloseWrite()
		return nil
	}

	getResponse := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		if err := buf.Copy(buf.NewReader(stream), link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer response payload").Base(err)
		}
		return nil
	}

	responseDoneAndCloseWriter := task.OnSuccess(getResponse, task.Close(link.Writer))
	if err := task.Run(ctx, postRequest, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

func (c *Client) processUDP(ctx context.Context, link *transport.Link, pool *lsession.SessionPool, target lprotocol.Address, timer *signal.ActivityTimer, timeouts policy.Timeout) error {
	manager, err := c.udpMgr(pool)
	if err != nil {
		return errors.New("failed to create lantls UDP manager").Base(err)
	}

	assoc, err := manager.OpenClient(ctx, target)
	if err != nil {
		return errors.New("failed to open lantls UDP association").Base(err)
	}
	defer assoc.Close()

	errors.LogInfo(ctx, "tunneling UDP request to ", target.String(), " via lantls ", c.server)

	postRequest := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				return nil
			}
			for _, b := range mb {
				if err := assoc.Send(ctx, b.Bytes()); err != nil {
					buf.ReleaseMulti(mb)
					return errors.New("failed to send lantls UDP datagram").Base(err)
				}
				timer.Update()
			}
			buf.ReleaseMulti(mb)
		}
	}

	getResponse := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		for {
			data, err := assoc.Receive(ctx)
			if err != nil {
				return nil
			}
			mb := buf.MergeBytes(nil, data)
			if err := link.Writer.WriteMultiBuffer(mb); err != nil {
				return errors.New("failed to write UDP response").Base(err)
			}
			timer.Update()
		}
	}

	responseDoneAndCloseWriter := task.OnSuccess(getResponse, task.Close(link.Writer))
	if err := task.Run(ctx, postRequest, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

func (c *Client) udpMgr(pool *lsession.SessionPool) (*lsession.UDPManager, error) {
	c.udpMu.Lock()
	defer c.udpMu.Unlock()

	if c.udpManager != nil && c.udpSession != nil && c.udpSession.Healthy() {
		return c.udpManager, nil
	}

	// The cached manager's session rotated out or closed (or
	// there is no manager yet). Its associations are bound to
	// that session and can no longer carry traffic, so retire
	// the manager and bind a fresh one to a healthy session.
	if c.udpManager != nil {
		_ = c.udpManager.Close()
		c.udpManager = nil
		c.udpSession = nil
	}

	sess, err := pool.SelectSession()
	if err != nil {
		// SelectSession is a non-reserving snapshot: it never
		// dials. With prewarm disabled the pool starts empty,
		// so a UDP-first client would fail here with
		// ErrPoolNoSession and drop every datagram until
		// unrelated TCP traffic happened to create a session.
		// Warm the pool on demand through the same creation
		// path TCP acquire uses, bounded so an unreachable
		// server cannot stall the first-packet path for long;
		// a partial warmup still leaves usable sessions
		// behind, so retry the selection either way and
		// surface its result.
		warmCtx, cancel := context.WithTimeout(c.ctx, udpManagerWarmupTimeout)
		_ = pool.Warmup(warmCtx)
		cancel()

		sess, err = pool.SelectSession()
		if err != nil {
			return nil, err
		}
	}

	manager, err := lsession.NewUDPClientManager(sess, 60*time.Second)
	if err != nil {
		return nil, err
	}

	c.udpManager = manager
	c.udpSession = sess
	return manager, nil
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
