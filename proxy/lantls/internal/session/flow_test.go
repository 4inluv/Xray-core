package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// makeUnlaunched builds a flow-enabled session with no read/write
// loops, so tests can drive the write queue deterministically: queued
// frames stay queued until the test pops them.
func makeUnlaunched(t *testing.T, streamWindow, sessionWindow int) *Session {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	v := &V2Settings{StreamWindow: streamWindow, SessionWindow: sessionWindow, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = streamWindow, sessionWindow
	s, err := newConfiguredSession(left, nil, 1<<20, 1024, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addStream(s *Session, id uint32) *Stream {
	st := newStream(s, id)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()
	return st
}

func enqueuePSH(t *testing.T, s *Session, id uint32, payload ...byte) {
	t.Helper()
	f, err := protocol.NewPSH(id, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queue.enqueue(context.Background(), s.done, nil, f); err != nil {
		t.Fatal(err)
	}
}

func TestAdaptiveFrameLimit(t *testing.T) {
	p := makePair(t, 256<<10, 4<<20)
	first, _ := p.open(t)
	// The first stream registers as a writer, as WriteContext does
	// after acquiring the stream's write gate.
	p.sender.queue.beginWrite(first.id)
	defer p.sender.queue.endWrite(first.id)
	if got := p.sender.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("single stream frame=%d", got)
	}
	// Streams that are merely open must not drop the limit: only
	// active senders count, however many idle streams exist.
	second, _ := p.open(t)
	for i := 0; i < 4; i++ {
		_, _ = p.open(t)
	}
	if got := p.sender.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("idle open streams frame=%d", got)
	}
	// Once a second stream is actively sending, the multi limit applies.
	p.sender.queue.beginWrite(second.id)
	if got := p.sender.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("multi-stream frame=%d", got)
	}
	p.sender.queue.endWrite(second.id)
	if got := p.sender.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("back to single frame=%d", got)
	}
}

func TestAdaptiveFrameLimitOwnQueuedPSHNoDoubleCount(t *testing.T) {
	s := makeUnlaunched(t, 256<<10, 4<<20)
	addStream(s, 1)
	s.queue.beginWrite(1)
	enqueuePSH(t, s, 1, 1)
	enqueuePSH(t, s, 1, 2)
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 (writing + own queued PSHs)", got)
	}
	if got := s.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("frame=%d, want single-stream size", got)
	}
	// After the writer returns, its queued PSHs keep it as the sole
	// sender: still the single-stream size, still one sender.
	s.queue.endWrite(1)
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 (queued PSHs)", got)
	}
	if got := s.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("frame=%d, want single-stream size", got)
	}
}

func TestAdaptiveFrameLimitQueuedPSHHoldsMultiAfterWriterExits(t *testing.T) {
	s := makeUnlaunched(t, 256<<10, 4<<20)
	addStream(s, 1)
	addStream(s, 3)
	s.queue.beginWrite(1)
	defer s.queue.endWrite(1)
	// Second writer enqueues a PSH and returns before it drains.
	s.queue.beginWrite(3)
	enqueuePSH(t, s, 3, 1)
	s.queue.endWrite(3)
	if got := s.activeSenders(); got != 2 {
		t.Fatalf("active senders=%d, want 2 (writer + queued PSH)", got)
	}
	if got := s.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("frame=%d, want multi-stream size until drain", got)
	}
	if f, _ := s.queue.pop(); f == nil || f.StreamID != 3 {
		t.Fatalf("pop=%v, want stream 3 PSH", f)
	}
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 after drain", got)
	}
	if got := s.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("frame=%d, want single-stream size after drain", got)
	}
}

func TestAdaptiveFrameLimitRetiredStreamCountsUntilDrained(t *testing.T) {
	s := makeUnlaunched(t, 256<<10, 4<<20)
	addStream(s, 1)
	addStream(s, 5)
	s.queue.beginWrite(1)
	defer s.queue.endWrite(1)
	enqueuePSH(t, s, 5, 1)
	// Retire stream 5 while its PSH is still queued: the accounting
	// lives in the queue, so it keeps counting until the frame drains.
	s.removeStream(5)
	if got := s.activeSenders(); got != 2 {
		t.Fatalf("active senders=%d, want 2 (retired stream still queued)", got)
	}
	if got := s.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("frame=%d, want multi-stream size", got)
	}
	if f, _ := s.queue.pop(); f == nil || f.StreamID != 5 {
		t.Fatalf("pop=%v, want stream 5 PSH", f)
	}
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 after retired frame drains", got)
	}
}

func TestAdaptiveFrameLimitIgnoresUDPAndControl(t *testing.T) {
	s := makeUnlaunched(t, 256<<10, 4<<20)
	addStream(s, 1)
	s.queue.beginWrite(1)
	defer s.queue.endWrite(1)
	udp, err := protocol.NewUDP(7, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queue.enqueue(context.Background(), s.done, nil, udp); err != nil {
		t.Fatal(err)
	}
	fin, err := protocol.NewFIN(3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queue.enqueue(context.Background(), s.done, nil, fin); err != nil {
		t.Fatal(err)
	}
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 (UDP/control do not count)", got)
	}
	if got := s.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("frame=%d, want single-stream size", got)
	}
}

// Two writers on the SAME stream are serialized by the write gate:
// the second cannot register until the first has cleared its mark and
// released the gate, so the stream counts as exactly one sender
// throughout the handoff, and the first writer's exit cannot clear
// the second writer's mark.
func TestSameStreamGateHandoffKeepsSenderCount(t *testing.T) {
	s := makeUnlaunched(t, 256<<10, 4<<20)
	st := addStream(s, 1)

	// runWriter emulates WriteContext's critical section exactly:
	// gate first, register, work, clear mark, release gate.
	runWriter := func(entered chan<- struct{}, release <-chan struct{}, done chan<- struct{}) {
		defer close(done)
		if err := st.lockWrite(context.Background()); err != nil {
			t.Error(err)
			return
		}
		s.queue.beginWrite(st.id)
		close(entered)
		<-release
		s.queue.endWrite(st.id)
		st.unlockWrite()
	}

	enteredA, releaseA, doneA := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go runWriter(enteredA, releaseA, doneA)
	<-enteredA
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 while first writer holds gate", got)
	}

	enteredB, releaseB, doneB := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go runWriter(enteredB, releaseB, doneB)
	// B is blocked on the gate by construction; A still counts alone.
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 while second writer waits", got)
	}
	close(releaseA)
	<-doneA
	<-enteredB
	// After the handoff the count is still exactly one: A's exit did
	// not clear B's freshly registered mark, and the two writers on
	// one stream never double-count.
	if got := s.activeSenders(); got != 1 {
		t.Fatalf("active senders=%d, want 1 after gate handoff", got)
	}
	if got := s.dataFrameLimit(); got != 64<<10 {
		t.Fatalf("frame=%d, want single-stream size for one stream", got)
	}
	close(releaseB)
	<-doneB
	if got := s.activeSenders(); got != 0 {
		t.Fatalf("active senders=%d, want 0 after both writers return", got)
	}
}

// Real concurrent WriteContext calls on one stream (the race-detector
// companion to the gate-handoff test): both complete, the payload
// arrives intact, and no sender accounting leaks afterwards.
func TestConcurrentWritesSameStream(t *testing.T) {
	p := makePair(t, 256<<10, 4<<20)
	out, in := p.open(t)
	const each = 32 << 10
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := out.WriteContext(context.Background(), bytes.Repeat([]byte{0x7a}, each))
			errs <- err
		}()
	}
	readBytes(t, in, 2*each)
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := p.sender.activeSenders(); got != 0 {
		t.Fatalf("active senders=%d, want 0 after writes complete", got)
	}
}

func TestDataFrameLimitFlowDisabledAndClamps(t *testing.T) {
	// Flow disabled: the baseline size applies regardless of sender
	// count — a single writer does not get the enlarged frame.
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	disabled, err := newConfiguredSession(left, nil, 1<<20, 16, time.Minute, 64, defaultSessionOptions(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if disabled.flow.enabled {
		t.Fatal("session unexpectedly flow-enabled")
	}
	disabled.queue.beginWrite(1)
	if got := disabled.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("disabled single frame=%d, want baseline 32KiB", got)
	}
	disabled.queue.beginWrite(3)
	if got := disabled.dataFrameLimit(); got != 32<<10 {
		t.Fatalf("disabled multi frame=%d, want baseline 32KiB", got)
	}
	disabled.queue.endWrite(1)
	disabled.queue.endWrite(3)

	// Session max-frame clamp still applies with flow disabled.
	left2, right2 := net.Pipe()
	t.Cleanup(func() { _ = left2.Close(); _ = right2.Close() })
	clamped, err := newConfiguredSession(left2, nil, 16<<10, 16, time.Minute, 64, defaultSessionOptions(16<<10))
	if err != nil {
		t.Fatal(err)
	}
	if got := clamped.dataFrameLimit(); got != 16<<10 {
		t.Fatalf("clamped frame=%d, want 16KiB", got)
	}

	// Peer max-frame clamp still applies with flow enabled: the
	// single-stream size is cut to the peer's advertised ceiling.
	s := makeUnlaunched(t, 256<<10, 4<<20)
	s.options.peer.MaxFrameSize = 48 << 10
	addStream(s, 1)
	s.queue.beginWrite(1)
	defer s.queue.endWrite(1)
	if got := s.dataFrameLimit(); got != 48<<10 {
		t.Fatalf("peer-clamped frame=%d, want 48KiB", got)
	}
}

func BenchmarkDataFrameLimitIdleStreams(b *testing.B) {
	for _, idle := range []int{0, 100, 1000} {
		b.Run(fmt.Sprintf("idle=%d", idle), func(b *testing.B) {
			left, right := net.Pipe()
			defer func() { _ = left.Close(); _ = right.Close() }()
			v := &V2Settings{StreamWindow: 256 << 10, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
			opts := defaultSessionOptions(1 << 20)
			opts.local, opts.peer = v, v
			s, err := newConfiguredSession(left, nil, 1<<20, idle+16, time.Minute, idle+64, opts)
			if err != nil {
				b.Fatal(err)
			}
			for i := 0; i < idle; i++ {
				addStreamBench(s, uint32(i+2))
			}
			addStreamBench(s, 1)
			s.queue.beginWrite(1)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = s.dataFrameLimit()
			}
		})
	}
}

func addStreamBench(s *Session, id uint32) {
	st := newStream(s, id)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()
}
