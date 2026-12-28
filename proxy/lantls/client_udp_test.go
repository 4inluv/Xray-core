package lantls

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	lconfig "github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/cryptox"
	lprotocol "github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	lsession "github.com/xtls/xray-core/proxy/lantls/internal/session"
	ltransport "github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

func writeUDPTestFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestUDPAssociationColdPool covers the UDP-first bootstrap:
// with prewarm disabled the pool starts empty, and the first
// UDP flow must still open an association — the pool's acquire
// path dials a session on demand. (The pre-isolation client
// failed here with ErrPoolNoSession because its cached-manager
// path selected from a non-dialing snapshot; cf10a9c6 patched
// that with an explicit Warmup, and the pool path provides
// the same behaviour natively.)
func TestUDPAssociationColdPool(t *testing.T) {
	dir := t.TempDir()

	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	encoded, err := cryptox.EncodeMasterSecret(master)
	if err != nil {
		t.Fatal(err)
	}
	masterPath := writeUDPTestFile(t, dir, "master.b64", encoded)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPath := writeUDPTestFile(t, dir, "device_priv.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeUDPTestFile(t, dir, "device_pub.pem",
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
	certPath := writeUDPTestFile(t, dir, "server.crt",
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeUDPTestFile(t, dir, "server.key",
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}))

	protocolCfg := lconfig.ProtocolConfig{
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
	paddingCfg := lconfig.PaddingConfig{Mode: "sustained", ChaffSize: 64, IdleMinSeconds: 8, IdleMaxSeconds: 20, MaxOverheadPercent: 25}
	networkCfg := lconfig.NetworkConfig{DialTimeoutSeconds: 5, HandshakeTimeoutSeconds: 5, TCPKeepaliveSeconds: 60}

	serverCfg := &lconfig.ServerConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		MasterSecretFile: masterPath,
		Devices: []lconfig.DeviceConfig{
			{ID: 1, Name: "pc", Enabled: true, PublicKeyFile: pubPath},
		},
		Protocol: protocolCfg,
		Session: lconfig.SessionConfig{
			IdleTimeoutSeconds:  300,
			MaxLifetimeSeconds:  21600,
			ReuseLimit:          512,
			HeartbeatMinSeconds: 30,
			HeartbeatMaxSeconds: 90,
		},
		Network: networkCfg,
		TLS: lconfig.TLSConfig{
			CertFile:   certPath,
			KeyFile:    keyPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
	}
	serverTLS, err := ltransport.NewServerTLSConfig(serverCfg.TLS)
	if err != nil {
		t.Fatalf("server TLS: %v", err)
	}
	srv, err := lsession.NewServer(serverCfg, serverTLS)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, serveCancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(serveCtx, ln) }()
	t.Cleanup(func() {
		serveCancel()
		_ = srv.Close()
	})

	clientCfg := &lconfig.ClientConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		Protocol:         protocolCfg,
		Server:           ln.Addr().String(),
		MasterSecretFile: masterPath,
		Network:          networkCfg,
		TLS: lconfig.TLSConfig{
			Enabled:    true,
			ServerName: "localhost",
			RootCAFile: certPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
		// Mirror the production outbound: prewarm disabled, so
		// the pool starts cold and sessions only appear on
		// demand.
		SessionPool: lconfig.SessionPoolConfig{
			MinSessions:          4,
			MaxSessions:          4,
			MaxStreamsPerSession: 64,
			Prewarm:              false,
		},
	}
	clientCfg.Device.ID = 1
	clientCfg.Device.PrivateKeyFile = privPath

	clientTLS, err := ltransport.NewClientTLSConfig(clientCfg.TLS)
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	inner, err := lsession.NewClient(clientCfg, clientTLS)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &Client{ctx: ctx, inner: inner}

	pool, err := c.ensurePool()
	if err != nil {
		t.Fatalf("start pool: %v", err)
	}
	t.Cleanup(func() { _ = pool.Close() })

	if got := pool.Count(); got != 0 {
		t.Fatalf("pool sessions = %d, want 0 (cold pool, prewarm disabled)", got)
	}

	target := lprotocol.Address{Host: "127.0.0.1", Port: 53}
	assoc, err := c.openUDPAssociation(ctx, pool, target)
	if err != nil {
		t.Fatalf("open UDP association on cold pool: %v", err)
	}
	if assoc == nil {
		t.Fatal("UDP association is nil")
	}
	defer assoc.Close()
	if got := pool.Count(); got == 0 {
		t.Fatal("pool still empty after opening a UDP association; no session was established on demand")
	}

	// A second flow to a different target opens independently
	// through the same pool path.
	assoc2, err := c.openUDPAssociation(ctx, pool, lprotocol.Address{Host: "127.0.0.1", Port: 5353})
	if err != nil {
		t.Fatalf("open second UDP association: %v", err)
	}
	if assoc2 == nil {
		t.Fatal("second UDP association is nil")
	}
	defer assoc2.Close()
}
