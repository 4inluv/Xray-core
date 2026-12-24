package session

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

func TestLogReasonAllowlist(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "closed"}, {context.DeadlineExceeded, "timeout"},
		{ErrHeartbeatTimeout, "heartbeat_timeout"}, {ErrSessionExpired, "expired"},
		{protocol.ErrUnexpectedEOF, "truncated"}, {protocol.ErrInvalidCommand, "protocol"},
		{&net.DNSError{Name: "private.invalid"}, "dns"},
		{x509.HostnameError{Host: "private.invalid"}, "certificate"},
		{fmt.Errorf("device=42: %w", ErrAuthentication), "authentication"},
		{errors.New("key=example payload=private\naddress"), "other"},
	} {
		if got := LogReason(tc.err); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

func TestSessionLogRedactsWrappedError(t *testing.T) {
	var out bytes.Buffer
	w, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	defer func() { log.SetOutput(w); log.SetFlags(flags); log.SetPrefix(prefix) }()
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(&out)
	s, peer := guardTestSession(t, nil)
	defer peer.Close()
	err := fmt.Errorf("device=42 domain=private.invalid payload=example key=dummy\nforged: %w", &net.OpError{
		Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234},
		Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}, Err: syscall.ECONNRESET,
	})
	s.fail(err)
	_ = s.Close()
	if !errors.Is(s.terminalErr, syscall.ECONNRESET) {
		t.Fatal("lost internal cause")
	}
	if !regexp.MustCompile("^session closed: reason=connection_reset lifetime=[0-9a-z.]+ streams=0\\n$").MatchString(out.String()) {
		t.Fatalf("unexpected fields in session log: %q", out.String())
	}
}
