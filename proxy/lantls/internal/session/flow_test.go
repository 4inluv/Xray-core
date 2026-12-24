package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

type sessionPair struct {
	sender, receiver *Session
	incoming         chan *Stream
}

func makePair(t *testing.T, streamWindow, sessionWindow int) sessionPair {
	t.Helper()
	return makePairWithCounters(t, streamWindow, sessionWindow, nil)
}

func makePairWithCounters(t *testing.T, streamWindow, sessionWindow int, counters *metrics.Counters) sessionPair {
	t.Helper()
	left, right := net.Pipe()
	v := &V2Settings{StreamWindow: streamWindow, SessionWindow: sessionWindow, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = streamWindow, sessionWindow
	a, err := newConfiguredSession(left, nil, 1<<20, 16, time.Minute, 64, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newConfiguredSession(right, nil, 1<<20, 16, time.Minute, 64, opts)
	if err != nil {
		t.Fatal(err)
	}
	incoming := make(chan *Stream, 16)
	if err := b.SetIncomingStreamHandler(func(_ context.Context, st *Stream, _ protocol.Address) error {
		incoming <- st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.SetCounters(counters)
	a.launch()
	b.launch()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return sessionPair{a, b, incoming}
}

func (p sessionPair) open(t *testing.T) (*Stream, *Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := p.sender.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case remote := <-p.incoming:
		return st, remote
	case <-ctx.Done():
		t.Fatal("incoming stream not delivered")
	}
	return nil, nil
}

func writeBytes(t *testing.T, st *Stream, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := st.WriteContext(ctx, bytes.Repeat([]byte{0x7a}, n))
	if err != nil || got != n {
		t.Fatalf("write %d of %d: %v", got, n, err)
	}
}

func readBytes(t *testing.T, st *Stream, n int) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(st, buf)
		if err == nil && !bytes.Equal(buf, bytes.Repeat([]byte{0x7a}, n)) {
			err = errors.New("payload mismatch")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read timed out")
	}
}

func assertBlocked(t *testing.T, st *Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	n, err := st.WriteContext(ctx, []byte{0x7a})
	if n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected credit block, got (%d,%v)", n, err)
	}
}

func TestStreamCreditBlocksAndConsumptionRestores(t *testing.T) {
	p := makePair(t, 1024, 4096)
	out, in := p.open(t)
	writeBytes(t, out, 1024)
	assertBlocked(t, out)
	readBytes(t, in, 255)
	assertBlocked(t, out) // strictly below quarter, no stream credit update
	readBytes(t, in, 1)
	writeBytes(t, out, 256)
	readBytes(t, in, 1024)
}

func TestSessionWindowAcrossStreams(t *testing.T) {
	p := makePair(t, 1024, 2048)
	a, ar := p.open(t)
	b, br := p.open(t)
	c, cr := p.open(t)
	writeBytes(t, a, 1024)
	writeBytes(t, b, 1024)
	if debt := p.sender.UnacknowledgedBytes(); debt != 2048 {
		t.Fatalf("session debt=%d", debt)
	}
	assertBlocked(t, c)
	readBytes(t, ar, 1024)
	writeBytes(t, c, 1024)
	readBytes(t, br, 1024)
	readBytes(t, cr, 1024)
}

func TestResetReturnsDiscardedSessionCredit(t *testing.T) {
	p := makePair(t, 1024, 1024)
	a, ar := p.open(t)
	b, br := p.open(t)
	writeBytes(t, a, 1024)
	deadline := time.Now().Add(2 * time.Second)
	for {
		f := p.receiver.flow
		f.mu.Lock()
		buffered := f.buffered
		f.mu.Unlock()
		if buffered == 1024 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver never buffered data")
		}
		time.Sleep(time.Millisecond)
	}
	assertBlocked(t, b)
	if err := ar.Close(); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, b, 1024)
	readBytes(t, br, 1024)
}

func TestFINDrainsBufferedData(t *testing.T) {
	p := makePair(t, 2048, 4096)
	a, ar := p.open(t)
	writeBytes(t, a, 1024)
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := ar.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readBytes(t, ar, 1024)
	done := make(chan error, 1)
	go func() { _, err := ar.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIN did not reach receiver")
	}
}

func TestWindowUpdateOverflowRejected(t *testing.T) {
	p := makePair(t, 1024, 4096)
	a, ar := p.open(t)
	for _, id := range []uint32{0, a.ID()} {
		f, err := protocol.NewWindowUpdate(id, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.sender.applyWindowUpdate(f); err == nil {
			t.Fatal("unsolicited credit accepted")
		}
	}
	if err := ar.deliver(make([]byte, 1025)); err == nil {
		t.Fatal("receiver accepted excess credit")
	}
}

func TestAdaptiveFrameLimit(t *testing.T) {
	p := makePair(t, 256<<10, 4<<20)
	_, _ = p.open(t)
	if got := p.sender.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("single stream frame=%d", got)
	}
	_, _ = p.open(t)
	if got := p.sender.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("multi-stream frame=%d", got)
	}
}
