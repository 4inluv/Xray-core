package transport

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

// tcpKeepIdle reads the TCP_KEEPIDLE socket option of an
// established client connection: the observable effect of the
// keepalive period the dialer configured.
func tcpKeepIdle(t *testing.T, conn ClientConnection) int {
	t.Helper()

	nc, ok := conn.(interface{ NetConn() net.Conn })
	if !ok {
		t.Fatalf("connection %T does not expose NetConn", conn)
	}
	tcpConn, ok := nc.NetConn().(*net.TCPConn)
	if !ok {
		t.Fatalf("underlying connection is %T, want *net.TCPConn", nc.NetConn())
	}

	raw, err := tcpConn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}

	var idle int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		idle, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	return idle
}

// TestClientDialerKeepAliveIsWired is the behaviour test for
// the transport.network.tcp_keepalive_seconds key: before the
// wiring, the dialers used a hard-coded 60s regardless of
// configuration; now a dialer told 7s must produce connections
// whose TCP_KEEPIDLE is 7, on both fingerprint paths, while
// an uninstructed dialer keeps the 60s default.
func TestClientDialerKeepAliveIsWired(t *testing.T) {
	cert, pool := testServerCert(t)
	addr := startEchoTLSServer(t, cert)

	for _, fp := range []string{"chrome", "go"} {
		t.Run("configured/"+fp, func(t *testing.T) {
			dialer := NewClientDialer()
			dialer.SetKeepAlive(7 * time.Second)

			conn, err := dialer.Dial(context.Background(), addr.String(), testClientConfig(pool), 5*time.Second, fp, nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()

			if got := tcpKeepIdle(t, conn); got != 7 {
				t.Fatalf("TCP_KEEPIDLE = %ds, want 7s from the configured keepalive", got)
			}
		})
	}

	t.Run("default", func(t *testing.T) {
		dialer := NewClientDialer()

		conn, err := dialer.Dial(context.Background(), addr.String(), testClientConfig(pool), 5*time.Second, "go", nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if got := tcpKeepIdle(t, conn); got != 60 {
			t.Fatalf("TCP_KEEPIDLE = %ds, want the 60s default", got)
		}
	})
}
