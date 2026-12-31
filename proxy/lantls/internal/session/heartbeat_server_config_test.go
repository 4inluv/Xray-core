package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/cryptox"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	"github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

// heartbeatFixture is a negotiation fixture variant that takes
// the server session configuration from the caller and returns
// the server itself, so tests can observe the server-side
// counters. It mirrors newNegotiationFixtureWithUDP with UDP
// disabled.
type heartbeatFixture struct {
	server     *Server
	clientCfg  *config.ClientConfig
	clientTLS  *tls.Config
	serverAddr string
}

func newHeartbeatFixture(t *testing.T, serverSession config.SessionConfig) *heartbeatFixture {
	t.Helper()

	dir := t.TempDir()

	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}

	encoded, err := cryptox.EncodeMasterSecret(master)
	if err != nil {
		t.Fatal(err)
	}

	masterPath := writeTestFile(t, dir, "master.b64", encoded)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPath := writeTestFile(t, dir, "device_priv.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))

	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestFile(t, dir, "device_pub.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	certPath := writeTestFile(t, dir, "server.crt", certPEM)

	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeTestFile(t, dir, "server.key",
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}))

	protocolCfg := config.ProtocolConfig{
		InitialStreamWindow:   262144,
		InitialSessionWindow:  4194304,
		DataFrameSize:         16384,
		MultiStreamFrameSize:  8192,
		SingleStreamFrameSize: 65536,
		MinVersion:            1,
		MaxFrameSize:          1048576,
		MaxStreamsPerSession:  64,
		MaxSessions:           128,
		MaxBufferPerStream:    1048576,
		MaxBufferPerSession:   16777216,
	}
	paddingCfg := config.PaddingConfig{Mode: "sustained", ChaffSize: 64, IdleMinSeconds: 8, IdleMaxSeconds: 20, MaxOverheadPercent: 25}
	networkCfg := config.NetworkConfig{DialTimeoutSeconds: 5, HandshakeTimeoutSeconds: 5, TCPKeepaliveSeconds: 60}

	serverCfg := &config.ServerConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		MasterSecretFile: masterPath,
		Devices: []config.DeviceConfig{
			{ID: 1, Name: "pc", Enabled: true, PublicKeyFile: pubPath},
		},
		Protocol: protocolCfg,
		Session:  serverSession,
		Network:  networkCfg,
		TLS: config.TLSConfig{
			CertFile:   certPath,
			KeyFile:    keyPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
	}

	serverTLS, err := transport.NewServerTLSConfig(serverCfg.TLS)
	if err != nil {
		t.Fatalf("server TLS: %v", err)
	}

	srv, err := NewServer(serverCfg, serverTLS)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	srv.SetStreamHandler(func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		go func() {
			defer stream.Close()

			buf := make([]byte, 4096)
			for {
				n, err := stream.Read(buf)
				if n > 0 {
					if _, werr := stream.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()

	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})

	clientCfg := &config.ClientConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		Protocol:         protocolCfg,
		Server:           ln.Addr().String(),
		MasterSecretFile: masterPath,
		Network:          networkCfg,
		TLS: config.TLSConfig{
			Enabled:    true,
			ServerName: "localhost",
			RootCAFile: certPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
	}
	clientCfg.Device.ID = 1
	clientCfg.Device.PrivateKeyFile = privPath
	clientCfg.SessionPool = config.SessionPoolConfig{MinSessions: 1, MaxSessions: 2, MaxStreamsPerSession: 64, Prewarm: true}

	clientTLS, err := transport.NewClientTLSConfig(clientCfg.TLS)
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}

	return &heartbeatFixture{
		server:     srv,
		clientCfg:  clientCfg,
		clientTLS:  clientTLS,
		serverAddr: ln.Addr().String(),
	}
}

// TestServerHeartbeatConfigDrivesController verifies that the
// server session heartbeat configuration reaches the heartbeat
// controller of a live session: with heartbeat_min_seconds and
// heartbeat_max_seconds both 1, the server must emit heartbeats
// at roughly a one-second cadence, visible in the server
// counters. Before the configuration was plumbed through, the
// controller always ran with the compiled 30-90s interval and
// no heartbeat was sent within this window at all.
//
// The client is left unconfigured (compiled defaults), so any
// heartbeat the server receives in the window would come from a
// 30-90s cadence and the sent count is attributable to the
// server controller alone.
func TestServerHeartbeatConfigDrivesController(t *testing.T) {
	fx := newHeartbeatFixture(t, config.SessionConfig{
		IdleTimeoutSeconds:  300,
		MaxLifetimeSeconds:  21600,
		ReuseLimit:          512,
		HeartbeatMinSeconds: 1,
		HeartbeatMaxSeconds: 1,
		HeartbeatMissLimit:  2,
	})

	client, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := client.StartPool(ctx)
	if err != nil {
		t.Fatalf("start pool: %v", err)
	}

	echoRoundTrip(t, pool)

	deadline := time.Now().Add(8 * time.Second)
	for {
		snap := fx.server.Counters().Snapshot()
		if snap.HeartbeatsSent >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"server heartbeats sent = %d after 8s, want >= 2 with a configured 1s interval",
				snap.HeartbeatsSent,
			)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if got := fx.server.Counters().Snapshot().HeartbeatFailures; got != 0 {
		t.Fatalf("server heartbeat failures = %d, want 0 (the client answers)", got)
	}
}
