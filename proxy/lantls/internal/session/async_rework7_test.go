package session

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 7 regression tests: the two P1 items left by
// the seventh gate review of the async-open rework
// (d8274d1). P0 is closed; what remains is one product-code
// classification mismatch and one fixture-reliability
// rebuild (the fixture half lives in the test package:
// TestAsyncBidirectionalRotationIntegrity).
//
//   - NEW-P1-6: the read loop classifies session-ending
//     read errors strictly — only an error that IS io.EOF
//     (an EOF arriving between complete frames) is the
//     graceful path; a truncated frame header takes the
//     failure path with an error that WRAPS io.EOF (the
//     codec wraps the varint reader's bare EOF:
//     "read stream ID: %w", wrapped again by the read
//     loop's "read session frame: %w"), and a truncated
//     payload surfaces as protocol.ErrUnexpectedEOF. The
//     preservation predicate's not-yet-drained branch
//     however tested the terminal error with errors.Is, so
//     a header-truncated teardown satisfied it and an
//     outgoing stream with a fully buffered, both-FIN
//     download was preserved exactly as if the peer had
//     retired cleanly (gate review: normal EOF preserved
//     10/10 — correct; header truncation preserved 10/10 —
//     wrong; payload truncation terminated 10/10 —
//     correct). No bytes were ever corrupted; the
//     classification disagreed with the retirement
//     conditions the predicate documents. The branch now
//     uses the read loop's strict equality; the
//     already-drained branch (gracefulDrained), which
//     needs no terminal classification, is untouched.

// TestTeardownEOFClassificationPreservation pins NEW-P1-6 in
// three cells. Each cell stages the round 6 shape — an
// outgoing stream, establishment confirmed, both directions
// FIN-closed, the full 65536-byte download buffered UNREAD
// (the not-yet-drained branch is the one under test) — and
// then ends the client session with the exact terminal
// error chain the read loop produces for that wire shape:
//
//   - normal EOF: io.EOF itself (peer closed between
//     frames) — the download must read back in full;
//   - header truncation: a wrapped io.EOF (peer sent a
//     frame's command byte, then vanished before the
//     stream ID completed) — the session end is abnormal,
//     the prompt abort stands, the delayed read must NOT
//     come back whole;
//   - payload truncation: protocol.ErrUnexpectedEOF (peer
//     vanished mid-payload) — same expectation as header
//     truncation; this cell already behaved correctly and
//     is kept as the control.
//
// On d8274d1 the header-truncation cell preserves like the
// normal-EOF cell and fails; on the fixed code all three
// cells behave as classified.
func TestTeardownEOFClassificationPreservation(t *testing.T) {
	download := bytes.Repeat([]byte("lantls-download!"), 4096) // 65536 bytes
	if len(download) != 65536 {
		t.Fatalf("download = %d bytes, want 65536", len(download))
	}
	request := []byte("lantls download request")

	cells := []struct {
		name      string
		terminal  error
		preserved bool
	}{
		{"normal_eof", io.EOF, true},
		{"header_truncation", fmt.Errorf("read session frame: %w",
			fmt.Errorf("read stream ID: %w", io.EOF)), false},
		{"payload_truncation", fmt.Errorf("read session frame: %w",
			protocol.ErrUnexpectedEOF), false},
	}
	paths := []struct {
		name  string
		async bool
	}{
		{"synchronous", false},
		{"accepted", true},
	}
	for _, cell := range cells {
		for _, path := range paths {
			t.Run(cell.name+"/"+path.name, func(t *testing.T) {
				for i := 0; i < 5; i++ {
					target := startDuplexTarget(t, download)
					gate := newGatedConn(nil)
					close(gate.release)
					client, server := makeHalfClosePair(t, path.async,
						mirrorRelayHandler(target.addr, gate), nil)

					_, portStr, _ := net.SplitHostPort(target.addr)
					port, _ := strconv.Atoi(portStr)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					st, err := client.OpenStream(ctx, protocol.Address{Host: "127.0.0.1", Port: uint16(port)})
					if err != nil {
						cancel()
						t.Fatalf("iteration %d: open stream: %v", i, err)
					}
					if _, err := st.Write(request); err != nil {
						cancel()
						t.Fatalf("iteration %d: write request: %v", i, err)
					}
					if err := st.CloseWrite(); err != nil {
						cancel()
						t.Fatalf("iteration %d: close write: %v", i, err)
					}

					// Stage the provably clean chain and
					// stage the upload at the target, so
					// the only variable left is the
					// terminal error's classification.
					waitClientDownloadStaged(t, st, len(download))
					if up := target.waitReceivedBytes(t, 0, len(request)); !bytes.Equal(up, request) {
						cancel()
						t.Fatalf("iteration %d: target staged %d of %d request bytes", i, len(up), len(request))
					}

					// End the client session with this
					// cell's terminal error — the same
					// chain client.readLoop would hand to
					// fail for the corresponding wire
					// shape.
					client.fail(cell.terminal)
					select {
					case <-client.Done():
					case <-time.After(3 * time.Second):
						cancel()
						t.Fatalf("iteration %d: client session did not end", i)
					}

					got, readErr := io.ReadAll(st)
					if cell.preserved {
						if readErr != nil {
							cancel()
							t.Fatalf("iteration %d: read after normal-EOF retirement: %v", i, readErr)
						}
						if !bytes.Equal(got, download) {
							cancel()
							t.Fatalf("iteration %d: read %d of %d download bytes after normal-EOF retirement (silent truncation)", i, len(got), len(download))
						}
					} else {
						if readErr == nil && bytes.Equal(got, download) {
							cancel()
							t.Fatalf("iteration %d: abnormally terminated download was preserved whole (classification mismatch)", i)
						}
					}

					cancel()
					_ = st.Close()
					_ = server.Close()
				}
			})
		}
	}
}
