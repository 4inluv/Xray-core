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

// udpAssociationIdleTimeout is the idle timeout each UDP
// association is opened with. Associations are opened per flow
// through the session pool (see processUDP), whose UDP-aware
// placement keeps them off sessions loaded with bulk TCP
// traffic.
const udpAssociationIdleTimeout = 60 * time.Second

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
}

// NewClient creates a new lantls outbound handler.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Address == "" {
		return nil, errors.New("lantls server address is not set")
	}
	if config.Port == 0 {
		return nil, errors.New("lantls server port is not set")
	}
	// The device ID range is the configuration contract
	// defined once in the mirrored config package
	// (MinDeviceID..MaxDeviceID, 0..15); device 0 is a valid
	// device, matching the standalone client's validation.
	if config.DeviceId < lconfig.MinDeviceID || config.DeviceId > lconfig.MaxDeviceID {
		return nil, errors.New("lantls device_id must be between 0 and 15")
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
		Server: lconfig.ServerTargetConfig{Address: server},
		Identity: lconfig.ClientIdentity{
			DeploymentID: config.DeploymentId,
			Device: lconfig.ClientDeviceConfig{
				ID: int(config.DeviceId),
			},
		},
		Transport: lconfig.ClientTransport{
			TLS: lconfig.ClientTLSConfig{
				Enabled:     true,
				ServerName:  serverName,
				MinVersion:  "1.3",
				MaxVersion:  "1.3",
				Fingerprint: fingerprint,
			},
			Network: lconfig.NetworkConfig{
				DialTimeoutSeconds:      10,
				HandshakeTimeoutSeconds: 10,
				TCPKeepaliveSeconds:     60,
			},
		},
		Session: lconfig.ClientSessionConfig{
			// Pool sizes come from the config package's
			// single default definition, not literals, so
			// this adapter cannot drift from the standalone
			// client again.
			Pool: lconfig.PoolConfig{
				MinSessions:          lconfig.DefaultPoolMinSessions,
				MaxSessions:          lconfig.DefaultPoolMaxSessions,
				MaxConcurrentStreams: lconfig.DefaultPoolMaxStreamsPerSession,
				Prewarm:              lconfig.DefaultPoolPrewarm,
			},
		},
	}

	tlsConfig, err := ltransport.NewClientTLSConfig(lcfg.Transport.TLS)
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
		lcfg.Identity.MasterSecretFile = config.MasterSecretFile
		lcfg.Identity.Device.PrivateKeyFile = config.DevicePrivateKeyFile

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
	// Note on success semantics (kept separate from the
	// native client's SOCKS server on purpose): Xray's inbound
	// has already replied SOCKS success to the application
	// before this outbound dials, so two-phase and optimistic
	// opening do not change any reply timing here — their
	// gain on this side is that request data starts flowing
	// toward the target earlier. OpenStream's return tiers
	// still apply to failure presentation: with local
	// optimistic open, admission/policy/target failures
	// surface as a reset of this stream during the copies
	// below, not as an error from this call.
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
	assoc, err := c.openUDPAssociation(ctx, pool, target)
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

// openUDPAssociation opens one UDP association for a flow
// through the session pool. The pool's UDP-aware placement
// (acquireSlot with udp=true) scores sessions by stream load
// plus unacknowledged bytes and dials a fresh session when
// none fits, so a UDP flow no longer queues behind whatever
// bulk TCP stream happens to share a cached manager's single
// session — the failure mode of the previous design, which
// bound one UDPManager to one session for its whole life.
// On a cold pool the same acquire path creates the first
// session on demand, so a UDP-first client still gets its
// first datagram through (the behaviour cf10a9c6 added via an
// explicit Warmup in the old manager path). When the pool
// holds a single session with capacity, the association
// shares it rather than dropping traffic.
func (c *Client) openUDPAssociation(ctx context.Context, pool *lsession.SessionPool, target lprotocol.Address) (*lsession.UDPAssociation, error) {
	return pool.OpenUDP(ctx, target, udpAssociationIdleTimeout)
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
