package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"syscall"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
	"github.com/xtls/xray-core/proxy/lantls/internal/transport"
)

// LogReason returns only fixed labels. Neither Error() text nor dynamic
// fields of wrapped errors are safe to emit, including on startup.
func LogReason(err error) string {
	var op *net.OpError
	var dns *net.DNSError
	var timeout net.Error
	var cert *tls.CertificateVerificationError
	var host x509.HostnameError
	var ca x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var syntax *json.SyntaxError
	var field *json.UnmarshalTypeError
	switch {
	case err == nil, errors.Is(err, ErrSessionClosed), errors.Is(err, ErrPoolClosed), errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "closed"
	case errors.Is(err, ErrSessionExpired):
		return "expired"
	case errors.Is(err, ErrHeartbeatTimeout):
		return "heartbeat_timeout"
	case errors.Is(err, ErrHeartbeatInvalid), errors.Is(err, ErrHeartbeatMismatch), errors.Is(err, ErrHeartbeatDuplicate):
		return "heartbeat_invalid"
	case errors.Is(err, ErrAuthentication), errors.Is(err, ErrDeviceDisabled), errors.Is(err, ErrUnknownDevice):
		return "authentication"
	case errors.Is(err, ErrSessionLimitReached), errors.Is(err, ErrSessionCapacity), errors.Is(err, ErrPoolAtCapacity):
		return "capacity"
	case errors.Is(err, ErrInvalidPrivateKey), errors.Is(err, ErrInvalidPublicKey):
		return "invalid_key"
	case errors.Is(err, ErrInvalidServerSettings), errors.Is(err, protocol.ErrInvalidSettings):
		return "settings"
	case errors.Is(err, protocol.ErrInvalidCommand), errors.Is(err, protocol.ErrInvalidFrame), errors.Is(err, protocol.ErrInvalidStreamID), errors.Is(err, protocol.ErrInvalidPayload), errors.Is(err, protocol.ErrFrameTooLarge):
		return "protocol"
	case errors.Is(err, protocol.ErrUnexpectedEOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.EPIPE):
		return "broken_pipe"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.EADDRINUSE):
		return "address_in_use"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	case errors.Is(err, fs.ErrNotExist):
		return "file_missing"
	case errors.As(err, &syntax), errors.As(err, &field):
		return "invalid_json"
	case errors.As(err, &cert), errors.As(err, &host), errors.As(err, &ca), errors.As(err, &invalid):
		return "certificate"
	case errors.Is(err, transport.ErrInvalidTLS):
		return "tls_config"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &op):
		return "network"
	default:
		return "other"
	}
}
