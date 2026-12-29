package session

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Rework round 6 regression tests: one orchestrated test per
// counterexample from the sixth gate review of the async-open
// rework (5695bf8). Round 5 tightened the preservation
// predicate to a single "established" premise — but that
// field is the ACCEPTING side's record: only an incoming
// stream's handler ever sets it. An outgoing stream's
// establishment lives in its open phase (openPhaseConnected),
// which the predicate never consulted.
//
//   - NEW-P0-3: on a client session the tightened predicate
//     could therefore never hold. When the server retired
//     its session normally, a client download stream that
//     was confirmed, FIN-closed in both directions, never
//     reset, and still holding its full 65536-byte payload
//     unread in the receive buffer was aborted at teardown
//     and the buffer discarded — the application read 0
//     bytes on all three open paths (gate review: 10/10
//     each), where the pre-round-5 code (396274a) read the
//     payload in full (10/10 each). The lifecycle predicates
//     now take the stream's establishment from its own
//     role's record (establishmentComplete): the accepting
//     side's handler-success flag for incoming streams, the
//     confirmed open phase for outgoing ones. Preservation
//     for an outgoing stream means the stream is not aborted
//     at teardown, so the application drains the buffered
//     download on its own schedule; abnormal termination —
//     a reset, an unconfirmed phase, an incomplete FIN
//     chain — keeps the prompt abort unchanged.

// duplexTarget is a real TCP destination for the download
// fixture: on accept it writes the full download payload,
// closes its write direction (the FIN the client stream's
// chain needs), then reads the upload, recording it
// chunk by chunk as it arrives. The progressive record is
// load-bearing for the staging: the test retires the server
// only once the upload has provably been forwarded to the
// target, because a retirement that lands while the request
// is still queued in the server stream's receive buffer
// legitimately aborts that still-incomplete upload chain —
// the cell under test is the download direction, and the
// upload must not be left to that race.
type duplexTarget struct {
	addr     string
	download []byte

	mu       sync.Mutex
	received [][]byte
}

func startDuplexTarget(t *testing.T, download []byte) *duplexTarget {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tgt := &duplexTarget{addr: ln.Addr().String(), download: download}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tgt.mu.Lock()
			idx := len(tgt.received)
			tgt.received = append(tgt.received, nil)
			tgt.mu.Unlock()
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := conn.Write(tgt.download); err != nil {
					return
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						tgt.mu.Lock()
						tgt.received[idx] = append(tgt.received[idx], buf[:n]...)
						tgt.mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return tgt
}

// waitReceivedBytes polls until the idx-th connection's
// recorded upload holds exactly want bytes and returns them.
func (tgt *duplexTarget) waitReceivedBytes(t *testing.T, idx, want int) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tgt.mu.Lock()
		if len(tgt.received) > idx && len(tgt.received[idx]) >= want {
			data := append([]byte(nil), tgt.received[idx]...)
			tgt.mu.Unlock()
			return data
		}
		tgt.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("target connection %d did not receive %d upload bytes", idx, want)
	return nil
}

// waitClientDownloadStaged polls until the client stream
// provably holds the whole download unread: establishment
// confirmed (Connected), the peer's FIN received, and the
// receive buffer holding exactly the payload. Frames arrive
// in order on the single connection, so the FIN landing
// after the payload frame implies the payload is buffered.
func waitClientDownloadStaged(t *testing.T, st *Stream, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st.mu.Lock()
		buffered := st.recv.Len()
		st.mu.Unlock()
		if st.Connected() && st.RemoteClosed() && buffered == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("download never staged: connected=%v remoteClosed=%v buffered=%d of %d",
				st.Connected(), st.RemoteClosed(), buffered, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestClientDownloadSurvivesServerRetirement pins round 6
// NEW-P0-3 in its gate-review shape: the client requests a
// 65536-byte download, half-closes its own direction, and
// deliberately does NOT read; the download arrives whole and
// the peer FIN lands; then the server retires its session
// normally, which the client session observes as a clean
// transport EOF. The buffered download must survive the
// client session's teardown and read back byte for byte on
// the application's own schedule. On the pre-fix code the
// teardown aborted the stream (its establishment was judged
// by the accepting side's record, which an outgoing stream
// never sets) and the read returned 0 bytes on every path.
func TestClientDownloadSurvivesServerRetirement(t *testing.T) {
	download := bytes.Repeat([]byte("lantls-download!"), 4096) // 65536 bytes
	if len(download) != 65536 {
		t.Fatalf("download = %d bytes, want 65536", len(download))
	}
	request := []byte("lantls download request")

	paths := []struct {
		name       string
		async      bool
		optimistic bool
	}{
		{"synchronous", false, false},
		{"accepted", true, false},
		{"optimistic", true, true},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for i := 0; i < 10; i++ {
				target := startDuplexTarget(t, download)
				gate := newGatedConn(nil)
				close(gate.release) // free-flow relay; the gate only adapts the handler shape
				client, server := makeHalfClosePair(t, path.async,
					mirrorRelayHandler(target.addr, gate), nil)
				if path.optimistic {
					client.optimisticOpen.Store(true)
				}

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

				// The whole download is buffered, unread,
				// both directions FIN-closed, establishment
				// confirmed — the provably clean chain, on
				// the opening side this time. The upload is
				// staged too: it must have reached the
				// target before the retirement, or the
				// retirement would legitimately abort its
				// still-incomplete server-side chain.
				waitClientDownloadStaged(t, st, len(download))
				if up := target.waitReceivedBytes(t, 0, len(request)); !bytes.Equal(up, request) {
					cancel()
					t.Fatalf("iteration %d: target staged %d of %d request bytes", i, len(up), len(request))
				}

				// The server retires its session normally;
				// the client session ends on the resulting
				// clean transport EOF.
				go func() { _ = server.Close() }()
				select {
				case <-client.Done():
				case <-time.After(3 * time.Second):
					cancel()
					t.Fatalf("iteration %d: client session did not end after server retirement", i)
				}

				// Delayed read, on the application's own
				// schedule, after the session is gone: the
				// payload must come back byte for byte.
				got, err := io.ReadAll(st)
				if err != nil {
					cancel()
					t.Fatalf("iteration %d: read after retirement: %v (download silently discarded at teardown)", i, err)
				}
				if !bytes.Equal(got, download) {
					cancel()
					t.Fatalf("iteration %d: read %d of %d download bytes after retirement (silent truncation)", i, len(got), len(download))
				}

				// The upload direction completed intact too
				// (already staged in full before the
				// retirement; the record must not have
				// gained or lost a byte since).
				target.mu.Lock()
				up := append([]byte(nil), target.received[0]...)
				target.mu.Unlock()
				if !bytes.Equal(up, request) {
					cancel()
					t.Fatalf("iteration %d: target received %d of %d request bytes", i, len(up), len(request))
				}

				cancel()
				_ = st.Close()
			}
		})
	}
}

// silentDownloadTarget is the abnormal companion fixture: it
// writes the download payload but never closes its write
// direction, so the client stream's FIN chain stays
// incomplete no matter how much data has arrived.
type silentDownloadTarget struct {
	addr     string
	download []byte
	release  chan struct{}
}

func startSilentDownloadTarget(t *testing.T, download []byte) *silentDownloadTarget {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tgt := &silentDownloadTarget{
		addr:     ln.Addr().String(),
		download: download,
		release:  make(chan struct{}),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := conn.Write(tgt.download); err != nil {
					return
				}
				// No FIN: hold the connection open until the
				// test releases it, then drain to EOF so the
				// goroutine still exits with the test.
				<-tgt.release
				_, _ = io.ReadAll(conn)
			}(conn)
		}
	}()
	return tgt
}

// TestClientDownloadWithoutRemoteFINNotPreserved pins the
// other half of NEW-P0-3: the role-aware predicate must not
// over-preserve. A confirmed outgoing stream whose download
// is fully buffered but whose peer never FIN'd has no
// provably clean chain — the data plane was still live when
// the session ended — so the teardown keeps the prompt
// abort and the delayed read fails instead of draining.
// (Rework round 5's abnormal server-side cell pins the same
// boundary for incoming streams.)
func TestClientDownloadWithoutRemoteFINNotPreserved(t *testing.T) {
	download := bytes.Repeat([]byte("lantls-download!"), 4096) // 65536 bytes
	request := []byte("lantls download request")

	paths := []struct {
		name  string
		async bool
	}{
		{"synchronous", false},
		{"accepted", true},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				target := startSilentDownloadTarget(t, download)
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

				// Stage: confirmed, payload fully buffered,
				// but the peer FIN has NOT landed — the chain
				// is incomplete by construction.
				deadline := time.Now().Add(3 * time.Second)
				for {
					st.mu.Lock()
					buffered := st.recv.Len()
					st.mu.Unlock()
					if st.Connected() && buffered == len(download) && !st.RemoteClosed() {
						break
					}
					if time.Now().After(deadline) {
						cancel()
						t.Fatalf("iteration %d: unFINed download never staged: connected=%v buffered=%d remoteClosed=%v",
							i, st.Connected(), buffered, st.RemoteClosed())
					}
					time.Sleep(2 * time.Millisecond)
				}

				go func() { _ = server.Close() }()
				select {
				case <-client.Done():
				case <-time.After(3 * time.Second):
					cancel()
					t.Fatalf("iteration %d: client session did not end after server retirement", i)
				}

				got, err := io.ReadAll(st)
				if err == nil && len(got) == len(download) {
					cancel()
					t.Fatalf("iteration %d: unFINed download was preserved at teardown (prompt abort regressed)", i)
				}

				close(target.release)
				cancel()
				_ = st.Close()
			}
		})
	}
}
