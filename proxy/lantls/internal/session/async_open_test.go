package session

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// gatedHandler blocks every invocation on a shared gate, then
// either fails with err or starts an echo relay and returns
// nil, mirroring TCPServerProxy's shape (relay in a goroutine,
// handler returns once forwarding has started).
type gatedHandler struct {
	gate    chan struct{}
	err     error
	started chan protocol.Address
}

func newGatedHandler() *gatedHandler {
	return &gatedHandler{
		gate:    make(chan struct{}),
		started: make(chan protocol.Address, 64),
	}
}

func (h *gatedHandler) handle(ctx context.Context, st *Stream, dst protocol.Address) error {
	h.started <- dst
	select {
	case <-h.gate:
	case <-ctx.Done():
		return ctx.Err()
	}
	if h.err != nil {
		return h.err
	}
	go func() {
		_, _ = io.Copy(st, st)
	}()
	return nil
}

func makeAsyncPair(t *testing.T, serverAsync bool, handler IncomingStreamHandler, configureServer func(*Session)) (client, server *Session) {
	t.Helper()
	left, right := net.Pipe()
	v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = 64<<10, 256<<10
	a, err := newConfiguredSession(left, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newConfiguredSession(right, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	b.asyncOpen.Store(serverAsync)
	// The opener keys its Accepted validation off its own
	// negotiated flag, exactly as a real client session does
	// after negotiation or correction.
	a.asyncOpen.Store(serverAsync)
	if configureServer != nil {
		configureServer(b)
	}
	if handler != nil {
		if err := b.SetIncomingStreamHandler(handler); err != nil {
			t.Fatal(err)
		}
	}
	a.launch()
	b.launch()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

func serverPending(t *testing.T, s *Session) int {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asyncPending
}

func openCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// TestAsyncOpenEarlyDataReachesTargetAfterConnect verifies the
// full two-phase flow: OpenStream returns at Accepted while
// the destination is still being dialed, early data written in
// that window is delivered intact and in order once the
// connection lands, and nothing comes back before Connected.
func TestAsyncOpenEarlyDataReachesTargetAfterConnect(t *testing.T) {
	h := newGatedHandler()
	client, server := makeAsyncPair(t, true, h.handle, nil)

	ctx, cancel := openCtx()
	defer cancel()

	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}

	// The handler has been entered but is still gated: the
	// open returned at Accepted, not at Connected.
	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler was not entered")
	}
	if st.Connected() {
		t.Fatal("stream reports connected before the handler completed")
	}
	if got := serverPending(t, server); got != 1 {
		t.Fatalf("server pending = %d, want 1", got)
	}

	payload := []byte("early data, written before the target connection exists")
	if _, err := st.WriteContext(ctx, payload); err != nil {
		t.Fatalf("early write: %v", err)
	}

	// Nothing may come back before Connected.
	readResult := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		_, err := io.ReadFull(st, buf)
		if err == nil && string(buf) != string(payload) {
			err = errors.New("echo payload mismatch")
		}
		readResult <- err
	}()
	select {
	case err := <-readResult:
		t.Fatalf("data arrived before Connected: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	close(h.gate)

	if err := st.WaitConnected(ctx); err != nil {
		t.Fatalf("wait connected: %v", err)
	}
	if !st.Connected() {
		t.Fatal("stream does not report connected after CONNECTED")
	}

	select {
	case err := <-readResult:
		if err != nil {
			t.Fatalf("echo read: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("echo did not arrive after Connected")
	}

	// The pending slot is released once the stream is confirmed.
	deadline := time.Now().Add(2 * time.Second)
	for serverPending(t, server) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server pending slot was not released")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAsyncOpenFailureAfterAcceptResetsStream verifies that a
// destination failure discovered after Accepted reaches the
// opener as a stream reset (the SYNACK status channel is gone
// by then), and that the pending slot is reclaimed.
func TestAsyncOpenFailureAfterAcceptResetsStream(t *testing.T) {
	h := newGatedHandler()
	h.err = errors.New("dial refused")
	client, server := makeAsyncPair(t, true, h.handle, nil)

	ctx, cancel := openCtx()
	defer cancel()

	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := st.WriteContext(ctx, []byte("doomed early data")); err != nil {
		t.Fatalf("early write: %v", err)
	}

	close(h.gate)

	if err := st.WaitConnected(ctx); err == nil {
		t.Fatal("WaitConnected succeeded for a failed open")
	}

	buf := make([]byte, 1)
	if _, err := st.Read(buf); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("read error = %v, want ErrStreamReset", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for serverPending(t, server) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server pending slot was not reclaimed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSyncOpenStillWaitsForHandler verifies the pre-async
// behavior is untouched when the session did not negotiate
// async open: OpenStream returns only after the handler (and
// with it the destination connection) completes.
func TestSyncOpenStillWaitsForHandler(t *testing.T) {
	h := newGatedHandler()
	client, _ := makeAsyncPair(t, false, h.handle, nil)

	ctx, cancel := openCtx()
	defer cancel()

	type result struct {
		st  *Stream
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		done <- result{st, err}
	}()

	select {
	case <-done:
		t.Fatal("synchronous open returned before the handler completed")
	case <-time.After(150 * time.Millisecond):
	}

	close(h.gate)

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("open stream: %v", r.err)
		}
		if !r.st.Connected() {
			t.Fatal("synchronous open returned without connected state")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("synchronous open did not return after the handler completed")
	}
}

// TestAsyncPendingCapFallsBackToSync verifies the pending
// budget: once it is exhausted, further SYNs take the
// synchronous path instead of being rejected or queued.
func TestAsyncPendingCapFallsBackToSync(t *testing.T) {
	h := newGatedHandler()
	client, server := makeAsyncPair(t, true, h.handle, func(s *Session) {
		s.asyncPendingLimit = 2
	})

	ctx, cancel := openCtx()
	defer cancel()

	for i := 0; i < 2; i++ {
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		if st.Connected() {
			t.Fatalf("stream %d connected before the handler completed", i)
		}
	}
	if got := serverPending(t, server); got != 2 {
		t.Fatalf("server pending = %d, want 2", got)
	}

	type result struct {
		st  *Stream
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		done <- result{st, err}
	}()

	// The third open exceeds the pending budget: it must fall
	// back to waiting for its handler (synchronous semantics).
	select {
	case <-done:
		t.Fatal("over-budget open returned before its handler completed")
	case <-time.After(200 * time.Millisecond):
	}

	close(h.gate)

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("over-budget open: %v", r.err)
		}
		if !r.st.Connected() {
			t.Fatal("over-budget open returned without connected state")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("over-budget open did not complete")
	}
}

// TestAsyncPendingTimeoutResetsStream verifies a hung
// establishment is reclaimed by the pending deadline, the
// opener observes a reset, AND the deadline actually cancels
// the handler's in-flight dial (the handler below can only
// return through its context: if the timeout merely disowned
// the stream without cancelling the handler's stream-scoped
// context, this test would hang instead of passing).
func TestAsyncPendingTimeoutResetsStream(t *testing.T) {
	never := make(chan struct{})
	handlerCancelled := make(chan error, 1)
	handler := func(ctx context.Context, st *Stream, dst protocol.Address) error {
		select {
		case <-never:
			return nil
		case <-ctx.Done():
			handlerCancelled <- ctx.Err()
			return ctx.Err()
		}
	}
	client, server := makeAsyncPair(t, true, handler, func(s *Session) {
		s.asyncPendingTimeout = 150 * time.Millisecond
	})

	ctx, cancel := openCtx()
	defer cancel()

	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}

	if err := st.WaitConnected(ctx); err == nil {
		t.Fatal("WaitConnected succeeded for a hung open")
	}

	select {
	case err := <-handlerCancelled:
		if err == nil {
			t.Fatal("handler context was cancelled with a nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending deadline did not cancel the handler's context")
	}

	deadline := time.Now().Add(2 * time.Second)
	for serverPending(t, server) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("hung pending stream was not reclaimed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestNegotiateAsyncOpenMatrix pins the capability gate: the
// server may only confirm async open for a client that offered
// protocol version 4 and V2 parameters, with V2 present on the
// server side as well.
func TestNegotiateAsyncOpenMatrix(t *testing.T) {
	v2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}
	base := ServerSettings{
		IdleTimeoutSeconds: 300,
		MaxStreams:         64,
		ReuseLimit:         2048,
		AsyncOpen:          true,
		V2:                 v2,
	}

	cases := []struct {
		name       string
		configured ServerSettings
		client     ClientSettings
		want       bool
		wantErr    bool
	}{
		{"v4 client with V2", base, ClientSettings{ClientName: "c", MaxVersion: 4, V2: v2}, true, false},
		{"v3 client", base, ClientSettings{ClientName: "c", MaxVersion: 3, V2: v2}, false, false},
		{"v4 client without V2", base, ClientSettings{ClientName: "c", MaxVersion: 4}, false, false},
		// A configured AsyncOpen without V2 is a
		// misconfiguration, not a downgrade: validation
		// rejects it outright (the capability is meaningless
		// without the flow-control exchange that bounds its
		// early data).
		{"server without V2", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, AsyncOpen: true},
			ClientSettings{ClientName: "c", MaxVersion: 4, V2: v2}, false, true},
		{"server disabled", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: v2},
			ClientSettings{ClientName: "c", MaxVersion: 4, V2: v2}, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NegotiateServerSettings(tc.configured, tc.client)
			if tc.wantErr {
				if err == nil {
					t.Fatal("negotiate succeeded, want a validation error")
				}
				return
			}
			if err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if got.AsyncOpen != tc.want {
				t.Fatalf("AsyncOpen = %v, want %v", got.AsyncOpen, tc.want)
			}
		})
	}
}

// TestAsyncOpenSettingsWireForm verifies the field is omitted
// when false (older clients never see it: their schema rejects
// unknown fields) and round-trips when true.
func TestAsyncOpenSettingsWireForm(t *testing.T) {
	v2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}

	off := ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: v2}
	payload, err := MarshalServerSettings(off)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "async_open") {
		t.Fatalf("async_open leaked into settings with the capability off: %s", payload)
	}

	on := off
	on.AsyncOpen = true
	payload, err = MarshalServerSettings(on)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseServerSettings(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.AsyncOpen {
		t.Fatal("async_open did not round-trip")
	}
}

// TestProvisionalServerSettingsShape pins the cold-start
// provisional values: conservative windows, protocol defaults
// for the limits, and no unconfirmed capabilities.
func TestProvisionalServerSettingsShape(t *testing.T) {
	cfg := &config.ClientConfig{}
	cfg.Transport.Padding.Mode = "sustained"

	got := provisionalServerSettings(cfg)

	if got.AsyncOpen || got.UDPClose || got.OptimisticOpen {
		t.Fatal("provisional settings must not carry unconfirmed capabilities")
	}
	if got.MaxStreams != DefaultMaxStreams || got.ReuseLimit != DefaultReuseLimit {
		t.Fatalf("provisional limits = (%d, %d), want protocol defaults (%d, %d)",
			got.MaxStreams, got.ReuseLimit, DefaultMaxStreams, DefaultReuseLimit)
	}
	if got.V2 == nil {
		t.Fatal("provisional settings must carry V2 parameters")
	}
	if got.V2.StreamWindow != provisionalStreamWindow ||
		got.V2.SessionWindow != provisionalSessionWindow {
		t.Fatalf("provisional windows = (%d, %d), want (%d, %d)",
			got.V2.StreamWindow, got.V2.SessionWindow,
			provisionalStreamWindow, provisionalSessionWindow)
	}
	if got.V2.MaxFrameSize != protocol.DefaultMaxFrameSize {
		t.Fatalf("provisional max frame = %d, want %d", got.V2.MaxFrameSize, protocol.DefaultMaxFrameSize)
	}
	if got.V2.PaddingMode != "sustained" {
		t.Fatalf("provisional padding mode = %q, want the client's own mode", got.V2.PaddingMode)
	}
	if err := got.V2.Validate(); err != nil {
		t.Fatalf("provisional V2 does not validate: %v", err)
	}
}

// TestProvisionalCorrectionWithoutV2FailsSession verifies the
// one session-level fallback of cold-start pipelining: a
// provisional session whose server never advertises V2
// parameters records the authoritative settings, confirms them
// (so the cache survives), and then fails so the next dial
// rebuilds the session through the synchronous path.
func TestProvisionalCorrectionWithoutV2FailsSession(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	provisional := &V2Settings{
		StreamWindow:  provisionalStreamWindow,
		SessionWindow: provisionalSessionWindow,
		MaxFrameSize:  protocol.DefaultMaxFrameSize,
		PaddingMode:   "prefix",
	}
	options := sessionOptions{local: provisional, peer: provisional}

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 64, time.Minute, 2048, options)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	sess.settingsConfirm = make(chan struct{})
	sess.provisionalSettings = true
	recorded := make(chan ServerSettings, 1)
	sess.onServerSettings = func(s ServerSettings) { recorded <- s }
	sess.launch()

	frame, err := NewServerSettingsFrame(ServerSettings{
		IdleTimeoutSeconds: 300,
		MaxStreams:         7,
		ReuseLimit:         99,
	})
	if err != nil {
		t.Fatalf("build server settings frame: %v", err)
	}
	if err := protocol.WriteFrame(peerEnd, frame, 1<<20); err != nil {
		t.Fatalf("write correction frame: %v", err)
	}

	select {
	case got := <-recorded:
		if got.MaxStreams != 7 || got.ReuseLimit != 99 || got.V2 != nil {
			t.Fatalf("recorded settings = %+v, want the authoritative V2-less values", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authoritative settings were not recorded")
	}

	select {
	case <-sess.settingsConfirm:
	case <-time.After(2 * time.Second):
		t.Fatal("settings confirmation did not close; the cache would be dropped")
	}

	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("provisional session did not fail after a V2-less correction")
	}

	if got := sess.negoState.Load(); got != negoFailed {
		t.Fatalf("negotiation state = %d, want failed (%d)", got, negoFailed)
	}
}
