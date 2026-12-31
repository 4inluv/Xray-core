package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/lantls"
	"google.golang.org/protobuf/proto"
)

// LantlsClientConfig is the JSON configuration of the lantls
// outbound. Field names follow the standalone lantls client's
// option names (and the sing-box outbound's), in camelCase as is
// customary in Xray JSON configs.
//
// Key material may be inline (devicePrivateKey as PKCS#8 PEM,
// masterSecret as base64) or by file path; exactly one complete
// form must be present.
type LantlsClientConfig struct {
	Address              *Address `json:"address"`
	Port                 uint16   `json:"port"`
	ServerName           string   `json:"serverName"`
	DeploymentID         string   `json:"deploymentId"`
	DeviceID             int32    `json:"deviceId"`
	DevicePrivateKey     string   `json:"devicePrivateKey"`
	DevicePrivateKeyFile string   `json:"devicePrivateKeyFile"`
	MasterSecret         string   `json:"masterSecret"`
	MasterSecretFile     string   `json:"masterSecretFile"`
	Fingerprint          string   `json:"fingerprint"`
}

// Build implements Buildable.
func (c *LantlsClientConfig) Build() (proto.Message, error) {
	if c.Address == nil {
		return nil, errors.New("lantls server address is not set")
	}
	if c.Port == 0 {
		return nil, errors.New("lantls server port is not set")
	}
	// Device IDs span 0..15 per the lantls configuration
	// contract (config.MinDeviceID/MaxDeviceID in the
	// mirrored config package, which this package cannot
	// import); device 0 is valid, as in the standalone
	// client's validation.
	if c.DeviceID < 0 || c.DeviceID > 15 {
		return nil, errors.New("lantls deviceId must be between 0 and 15")
	}

	inline := c.DevicePrivateKey != "" || c.MasterSecret != ""
	files := c.DevicePrivateKeyFile != "" || c.MasterSecretFile != ""
	if inline == files {
		return nil, errors.New("lantls key material must be given either inline (devicePrivateKey + masterSecret) or by file (devicePrivateKeyFile + masterSecretFile)")
	}
	if inline && (c.DevicePrivateKey == "" || c.MasterSecret == "") {
		return nil, errors.New("lantls inline key material is incomplete: devicePrivateKey and masterSecret are both required")
	}
	if files && (c.DevicePrivateKeyFile == "" || c.MasterSecretFile == "") {
		return nil, errors.New("lantls file key material is incomplete: devicePrivateKeyFile and masterSecretFile are both required")
	}
	if c.Fingerprint != "" && c.Fingerprint != "chrome" && c.Fingerprint != "go" {
		return nil, errors.New(`lantls fingerprint must be "chrome" or "go"`)
	}

	config := &lantls.ClientConfig{
		Address:              c.Address.String(),
		Port:                 uint32(c.Port),
		ServerName:           c.ServerName,
		DeploymentId:         c.DeploymentID,
		DeviceId:             c.DeviceID,
		DevicePrivateKey:     c.DevicePrivateKey,
		DevicePrivateKeyFile: c.DevicePrivateKeyFile,
		MasterSecret:         c.MasterSecret,
		MasterSecretFile:     c.MasterSecretFile,
		Fingerprint:          c.Fingerprint,
	}

	return config, nil
}
