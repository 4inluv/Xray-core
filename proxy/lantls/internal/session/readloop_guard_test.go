package session

import (
	"bytes"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
)

// guardTestSession builds a single launched session over one
// end of a net.Pipe with the given counters installed.
func guardTestSession(
	t *testing.T,
	counters *metrics.Counters,
) (*Session, net.Conn) {
	t.Helper()

	left, right := net.Pipe()

	settings := &V2Settings{
		StreamWindow:  1 << 20,
		SessionWindow: 1 << 20,
		MaxFrameSize:  1 << 20,
		PaddingMode:   "prefix",
	}

	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = settings, settings
	opts.streamBuffer, opts.sessionBuffer = 1<<20, 1<<20

	sess, err := newConfiguredSession(
		left, nil, 1<<20, 16, time.Minute, 64, opts,
	)
	if err != nil {
		t.Fatal(err)
	}

	sess.SetCounters(counters)
	sess.launch()

	return sess, right
}

// TestReadLoopLocalCloseDoesNotCountProtocolError is the
// regression test for the phantom protocol errors: when a
// session is torn down locally, closing the connection wakes
// readLoop with a non-EOF error that must not be counted as a
// peer protocol error. It also pins the session-closed log
// line, which is the only record of why the session ended.
func TestReadLoopLocalCloseDoesNotCountProtocolError(t *testing.T) {
	var logBuf bytes.Buffer

	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	counters := &metrics.Counters{}

	sess, peer := guardTestSession(t, counters)
	defer peer.Close()

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}

	if got := counters.Snapshot().ProtocolErrors; got != 0 {
		t.Fatalf(
			"protocol errors after local close = %d, want 0",
			got,
		)
	}

	if !strings.Contains(logBuf.String(), "session closed: reason=") {
		t.Fatalf(
			"session-closed log line missing, log output: %q",
			logBuf.String(),
		)
	}
}

// TestReadLoopPeerGarbageCountsProtocolError is the positive
// control for the guard: a frame error produced by the peer
// while the session is open is a real protocol error and must
// still be counted.
func TestReadLoopPeerGarbageCountsProtocolError(t *testing.T) {
	counters := &metrics.Counters{}

	sess, peer := guardTestSession(t, counters)
	defer peer.Close()

	t.Cleanup(func() { _ = sess.Close() })

	// 0xFF is not a defined command byte under the identity
	// codec, so the first frame read fails immediately.
	go func() {
		_, _ = peer.Write([]byte{0xFF})
	}()

	deadline := time.Now().Add(10 * time.Second)

	for counters.Snapshot().ProtocolErrors == 0 {
		if time.Now().After(deadline) {
			t.Fatal("peer garbage was not counted as a protocol error")
		}

		time.Sleep(time.Millisecond)
	}
}
