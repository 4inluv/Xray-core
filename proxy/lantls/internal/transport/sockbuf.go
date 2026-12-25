package transport

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// receiveBufferSize is the SO_RCVBUF value pinned on every outer
// (client <-> server) TCP connection. The kernel doubles the value
// for its internal accounting, so a connection ends up with roughly
// 6 MiB of receive buffer.
//
// Pinning takes the receive window out of TCP receive-buffer
// autotuning, whose per-connection outcome is a lottery: an unlucky
// connection can sit at a ~100 KiB window for its whole life while
// its siblings tune up to megabytes, and a muxed session's
// throughput is capped at window/RTT for as long as it lives. A
// pinned buffer makes the window a constant instead of a coin flip.
const receiveBufferSize = 3 << 20

// pinReceiveBuffer fixes the receive buffer of conn's underlying
// TCP socket. It is best effort: a connection whose socket cannot
// be reached or set keeps its default behaviour.
func pinReceiveBuffer(conn net.Conn) {
	raw, ok := syscallConn(conn)
	if !ok {
		return
	}

	_ = raw.Control(func(fd uintptr) {
		setReceiveBuffer(int(fd))
	})
}

// pinListenerBuffer pins the receive buffer of a listening
// socket. Accepted sockets inherit the buffer, so their receive
// window starts at the pinned size in the SYN-ACK instead of at
// the small default that autotuning may never raise.
func pinListenerBuffer(listener net.Listener) {
	sc, ok := listener.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return
	}

	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}

	_ = raw.Control(func(fd uintptr) {
		setReceiveBuffer(int(fd))
	})
}

// dialControl pins the receive buffer of a socket created by a
// net.Dialer, before the connection is established. It matches the
// net.Dialer Control signature.
func dialControl(_, _ string, raw syscall.RawConn) error {
	_ = raw.Control(func(fd uintptr) {
		setReceiveBuffer(int(fd))
	})

	return nil
}

func setReceiveBuffer(fd int) {
	// SO_RCVBUFFORCE bypasses the net.core.rmem_max clamp that
	// would otherwise cap SO_RCVBUF far below the target on stock
	// systems; it requires CAP_NET_ADMIN, so fall back to the
	// plain option where that is unavailable.
	if err := unix.SetsockoptInt(
		fd,
		unix.SOL_SOCKET,
		unix.SO_RCVBUFFORCE,
		receiveBufferSize,
	); err != nil {
		_ = unix.SetsockoptInt(
			fd,
			unix.SOL_SOCKET,
			unix.SO_RCVBUF,
			receiveBufferSize,
		)
	}
}

// syscallConn unwraps conn to the innermost connection exposing a
// syscall.RawConn: TLS and uTLS wrappers expose the raw connection
// through NetConn, a plain TCP connection exposes it directly.
func syscallConn(conn net.Conn) (syscall.RawConn, bool) {
	for conn != nil {
		if sc, ok := conn.(interface {
			SyscallConn() (syscall.RawConn, error)
		}); ok {
			if raw, err := sc.SyscallConn(); err == nil {
				return raw, true
			}
		}

		nc, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil, false
		}

		conn = nc.NetConn()
	}

	return nil, false
}
