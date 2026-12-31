package session

// Embedding adapters for the Xray-core port. These two helpers are
// maintained only in this tree (the upstream lantls client loads its
// material from files); they are kept in a separate file so the rest
// of the session package can be synced from upstream unchanged.

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/cryptox"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	"github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

// ParseDevicePrivateKey parses an Ed25519 private key from
// PKCS#8 PEM data held in memory.
func ParseDevicePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	if len(data) > maxPrivateKeyFileSize {
		return nil, errors.New(
			"device private key file exceeds maximum size",
		)
	}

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

// NewClientWithMaterial is NewClient for embeddings that hold
// the deployment master secret (raw 32 bytes, as decoded from
// its base64 form) and the device private key in memory instead
// of in files. The caller retains ownership of the arguments;
// they are copied before use.
func NewClientWithMaterial(
	cfg *config.ClientConfig,
	tlsConfig *tls.Config,
	masterSecret []byte,
	privateKey ed25519.PrivateKey,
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

	if len(masterSecret) != cryptox.MasterSecretSize {
		return nil, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			cryptox.ErrInvalidMasterSecret,
			cryptox.MasterSecretSize,
			len(masterSecret),
		)
	}

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}

	effective, err := protocol.DeploymentWireSecret(
		append([]byte(nil), masterSecret...),
		cfg.Identity.DeploymentID,
	)
	if err != nil {
		return nil, fmt.Errorf("derive deployment wire secret: %w", err)
	}

	tlsClone, err := transport.CloneTLSConfig(tlsConfig)
	if err != nil {
		clear(effective)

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
		masterSecret: effective,
		privateKey:   append(ed25519.PrivateKey(nil), privateKey...),
	}, nil
}
