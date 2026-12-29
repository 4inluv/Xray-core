package session

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// This file carries the rework-round tests for the async-open
// gate findings (terminal-claim races, phase-machine defenses,
// negotiation tri-state) and for local optimistic open
// (design §12). The pre-existing two-phase behavior tests live
// in async_open_test.go.

// TestAsyncTerminalRaceTimeoutVsSuccess orchestrates the
// pending deadline and the handler completion arriving at the
// same instant, many times: each establishment must end with
// exactly one terminal outcome — a connected, usable stream
// or a reset — never a stream that was confirmed and then
// killed by a late deadline (P0-1).
func TestAsyncTerminalRaceTimeoutVsSuccess(t *testing.T) {
	const iterations = 40
	outcomes := map[string]int{}

	for i := 0; i < iterations; i++ {
		h := newGatedHandler()
		client, server := makeAsyncPair(t, true, h.handle, func(s *Session) {
			s.asyncPendingTimeout = 30 * time.Millisecond
		})

		ctx, cancel := openCtx()
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			cancel()
			t.Fatalf("iteration %d: open stream: %v", i, err)
		}

		// Release the handler at a jittered offset around the
		// deadline so both orders and the boundary itself are
		// exercised across iterations.
		offset := time.Duration(i%5-2) * 8 * time.Millisecond
		time.Sleep(30*time.Millisecond + offset)
		close(h.gate)

		werr := st.WaitConnected(ctx)
		if werr == nil {
			outcomes["connected"]++
			// A confirmed stream must stay alive and usable:
			// the deadline must not reset it afterwards.
			payload := []byte("post-race echo")
			if _, err := st.WriteContext(ctx, payload); err != nil {
				cancel()
				t.Fatalf("iteration %d: confirmed stream write failed: %v", i, err)
			}
			buf := make([]byte, len(payload))
			readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
			_ = readCtx
			if _, err := io.ReadFull(st, buf); err != nil {
				readCancel()
				cancel()
				t.Fatalf("iteration %d: confirmed stream was reset after CONNECTED: %v", i, err)
			}
			readCancel()
			if string(buf) != string(payload) {
				cancel()
				t.Fatalf("iteration %d: echo mismatch", i)
			}
		} else {
			outcomes["reset"]++
			buf := make([]byte, 1)
			if _, err := st.Read(buf); err == nil {
				cancel()
				t.Fatalf("iteration %d: stream neither connected nor reset", i)
			}
		}
		cancel()

		deadline := time.Now().Add(2 * time.Second)
		for serverPending(t, server) != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: pending slot leaked", i)
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = st.Close()
		_ = client.Close()
		_ = server.Close()
	}

	if outcomes["connected"] == 0 || outcomes["reset"] == 0 {
		t.Fatalf("race did not exercise both outcomes: %v", outcomes)
	}
}

// TestAsyncConnectedSendFailureTerminatesSession verifies the
// deterministic convergence for an undeliverable terminal
// frame (P0-4): with the control queue unable to accept the
// CONNECTED frame, the accepting side fails the whole session
// — the one outcome the opener is guaranteed to observe —
// instead of leaving the opener waiting forever.
func TestAsyncConnectedSendFailureTerminatesSession(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	// The session is deliberately never launched: no writer
	// drains the queue, and a zero control limit makes every
	// control frame enqueue fail at once.
	sess.queue.controlLimit = 0

	stream := newStream(sess, 7)
	stream.acceptPhase.Store(asyncPhasePending)
	sess.mu.Lock()
	sess.streams[7] = stream
	sess.asyncPending = 1
	sess.mu.Unlock()

	handler := func(context.Context, *Stream, protocol.Address) error { return nil }
	sess.completeAsyncOpen(stream, context.Background(), handler, protocol.Address{Host: "example.org", Port: 443})

	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("session did not terminate after the CONNECTED frame could not be queued")
	}
	if got := serverPending(t, sess); got != 0 {
		t.Fatalf("pending slot = %d after terminal-frame failure, want 0", got)
	}
}

// TestIllegalPhaseFramesRejected drives the opener's phase
// machine with frames a broken or hostile peer could send and
// verifies each is refused as a protocol violation (P0-3).
func TestIllegalPhaseFramesRejected(t *testing.T) {
	t.Run("Accepted without negotiated async open", func(t *testing.T) {
		h := newGatedHandler()
		client, _ := makeAsyncPair(t, false, h.handle, nil)

		ctx, cancel := openCtx()
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
			done <- err
		}()
		select {
		case <-h.started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler was not entered")
		}

		frame, err := protocol.NewSYNACK(1, protocol.SYNACKStatusAccepted)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.handleSYNACK(frame); err == nil {
			t.Fatal("Accepted was accepted on a session that never negotiated async open")
		}

		close(h.gate)
		<-done
	})

	t.Run("Connected without Accepted", func(t *testing.T) {
		h := newGatedHandler()
		client, _ := makeAsyncPair(t, false, h.handle, nil)

		ctx, cancel := openCtx()
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
			done <- err
		}()
		select {
		case <-h.started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler was not entered")
		}

		frame, err := protocol.NewStreamConnected(1)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.handleStreamConnected(frame); err == nil {
			t.Fatal("CONNECTED was accepted for a stream that never saw Accepted")
		}

		close(h.gate)
		<-done
	})

	t.Run("duplicate Connected", func(t *testing.T) {
		h := newGatedHandler()
		client, _ := makeAsyncPair(t, true, h.handle, nil)

		ctx, cancel := openCtx()
		defer cancel()
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		close(h.gate)
		if err := st.WaitConnected(ctx); err != nil {
			t.Fatalf("wait connected: %v", err)
		}

		frame, err := protocol.NewStreamConnected(1)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.handleStreamConnected(frame); err == nil {
			t.Fatal("duplicate CONNECTED was silently accepted")
		}
	})

	t.Run("PSH before Connected", func(t *testing.T) {
		h := newGatedHandler()
		client, _ := makeAsyncPair(t, true, h.handle, nil)

		ctx, cancel := openCtx()
		defer cancel()
		st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if st.Connected() {
			t.Fatal("stream connected before the gate was released")
		}

		frame, err := protocol.NewPSH(1, []byte("premature"))
		if err != nil {
			t.Fatal(err)
		}
		if err := client.handlePSH(frame); err == nil {
			t.Fatal("PSH was accepted before CONNECTED")
		}

		close(h.gate)
		_ = st.WaitConnected(ctx)
	})

	t.Run("capability validation", func(t *testing.T) {
		validV2 := &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}
		base := ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048}

		noV2 := base
		noV2.AsyncOpen = true
		if err := noV2.Validate(); err == nil {
			t.Fatal("AsyncOpen without V2 passed validation")
		}

		noAsync := base
		noAsync.V2 = validV2
		noAsync.OptimisticOpen = true
		if err := noAsync.Validate(); err == nil {
			t.Fatal("OptimisticOpen without AsyncOpen passed validation")
		}

		full := base
		full.V2 = validV2
		full.AsyncOpen = true
		full.OptimisticOpen = true
		if err := full.Validate(); err != nil {
			t.Fatalf("full capability set failed validation: %v", err)
		}
	})
}

// TestCorrectionRejectsHalfSetCapabilities verifies the
// correction path refuses capability combinations that must
// never be applied to a live session (P0-3).
func TestCorrectionRejectsHalfSetCapabilities(t *testing.T) {
	cases := []struct {
		name     string
		settings ServerSettings
	}{
		{"async without V2", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, AsyncOpen: true}},
		{"optimistic without async", ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, OptimisticOpen: true,
			V2: &V2Settings{StreamWindow: 1024, SessionWindow: 4096, MaxFrameSize: 16384, PaddingMode: "prefix"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientEnd, peerEnd := net.Pipe()
			defer peerEnd.Close()

			v := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
			opts := defaultSessionOptions(1 << 20)
			opts.local, opts.peer = v, v
			sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 64, time.Minute, 2048, opts)
			if err != nil {
				t.Fatalf("create session: %v", err)
			}
			defer sess.Close()
			sess.settingsConfirm = make(chan struct{})

			// Marshal the payload directly: the frame
			// builder validates, and this test needs the
			// invalid combination to reach the correction
			// path the way a broken peer would send it.
			payload, err := json.Marshal(tc.settings)
			if err != nil {
				t.Fatalf("marshal settings: %v", err)
			}
			frame := &protocol.Frame{Command: protocol.CmdServerSettings, Payload: payload}
			if err := sess.applyServerSettings(frame); err == nil {
				t.Fatal("half-set capability correction was applied")
			}
		})
	}
}

// TestCachedV2CorrectionWithoutV2FailsSession is the P0-5
// companion to the provisional case: a client WITH a V2 cache
// whose server has downgraded to no-V2 must fail the session
// (with the failure state recorded before the confirmation
// closes) instead of keeping flow-control state and stalling
// on WINDOW_UPDATEs that will never arrive.
func TestCachedV2CorrectionWithoutV2FailsSession(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	cached := &V2Settings{
		StreamWindow:  64 << 10,
		SessionWindow: 256 << 10,
		MaxFrameSize:  1 << 20,
		PaddingMode:   "prefix",
	}
	options := sessionOptions{local: cached, peer: cached}

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 64, time.Minute, 2048, options)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	sess.settingsConfirm = make(chan struct{})
	sess.provisionalSettings = false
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
		if got.V2 != nil {
			t.Fatalf("recorded settings carry V2, want the authoritative V2-less values: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authoritative settings were not recorded")
	}

	select {
	case <-sess.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("cached-V2 session did not fail after a V2-less correction")
	}

	if got := sess.negoState.Load(); got != negoFailed {
		t.Fatalf("negotiation state = %d, want failed (%d)", got, negoFailed)
	}
}

// correctionSession builds an optimistic client session ready
// to receive one authoritative correction frame.
func correctionSession(t *testing.T, local, peer *V2Settings, localCeiling int) *Session {
	t.Helper()
	clientEnd, peerEnd := net.Pipe()
	t.Cleanup(func() { peerEnd.Close() })

	opts := defaultSessionOptions(localCeiling)
	opts.local, opts.peer = local, peer
	sess, err := newConfiguredSession(clientEnd, nil, localCeiling, 64, time.Minute, 2048, opts)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	sess.settingsConfirm = make(chan struct{})
	sess.localFrameCeiling = localCeiling
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func applyCorrection(t *testing.T, sess *Session, settings ServerSettings) {
	t.Helper()
	frame, err := NewServerSettingsFrame(settings)
	if err != nil {
		t.Fatalf("build correction frame: %v", err)
	}
	if err := sess.applyServerSettings(frame); err != nil {
		t.Fatalf("apply correction: %v", err)
	}
}

// TestMaxFrameSizeCorrectionBothDirections verifies the
// frame ceiling converges on min(local, authoritative) in
// both directions (P1): a smaller authoritative ceiling
// shrinks it, a larger one does not raise it past the local
// ceiling (the value the synchronous path would compute).
func TestMaxFrameSizeCorrectionBothDirections(t *testing.T) {
	local := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}

	shrinkPeer := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 64 << 10, PaddingMode: "prefix"}
	sess := correctionSession(t, local, local, 1<<20)
	applyCorrection(t, sess, ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: shrinkPeer})
	if got := sess.frameCeilingValue(); got != 64<<10 {
		t.Fatalf("frame ceiling after shrink correction = %d, want %d", got, 64<<10)
	}

	growPeer := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 4 << 20, PaddingMode: "prefix"}
	sess2 := correctionSession(t, local, local, 1<<20)
	applyCorrection(t, sess2, ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: growPeer})
	if got := sess2.frameCeilingValue(); got != 1<<20 {
		t.Fatalf("frame ceiling after grow correction = %d, want the local ceiling %d", got, 1<<20)
	}
}

// TestPaddingCorrectionRebuildsSustained verifies the
// sustained-padding state follows the authoritative padding
// mode in both directions (P1).
func TestPaddingCorrectionRebuildsSustained(t *testing.T) {
	localSustained := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "sustained"}
	peerPrefix := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	peerSustained := &V2Settings{StreamWindow: 64 << 10, SessionWindow: 256 << 10, MaxFrameSize: 1 << 20, PaddingMode: "sustained"}

	// Created prefix (no sustained state); correction to
	// sustained must build it.
	padCfg := config.PaddingConfig{Mode: "sustained", MaxOverheadPercent: 25}
	opts := makeSessionOptions(config.ProtocolConfig{}, padCfg, 4096, localSustained, peerPrefix)
	sess := correctionSessionWithOptions(t, opts)
	if sess.sustainedPad.Load() != nil {
		t.Fatal("sustained state present before correction")
	}
	applyCorrection(t, sess, ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: peerSustained})
	if sess.sustainedPad.Load() == nil {
		t.Fatal("sustained state was not rebuilt after a sustained correction")
	}

	// Created sustained; correction to prefix must clear it.
	opts2 := makeSessionOptions(config.ProtocolConfig{}, padCfg, 4096, localSustained, peerSustained)
	sess2 := correctionSessionWithOptions(t, opts2)
	if sess2.sustainedPad.Load() == nil {
		t.Fatal("sustained state missing at construction")
	}
	applyCorrection(t, sess2, ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 64, ReuseLimit: 2048, V2: peerPrefix})
	if sess2.sustainedPad.Load() != nil {
		t.Fatal("sustained state survived a prefix correction")
	}
}

func correctionSessionWithOptions(t *testing.T, opts sessionOptions) *Session {
	t.Helper()
	clientEnd, peerEnd := net.Pipe()
	t.Cleanup(func() { peerEnd.Close() })
	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 64, time.Minute, 2048, opts)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	sess.settingsConfirm = make(chan struct{})
	sess.localFrameCeiling = 1 << 20
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// TestWaitConnectedConfirmationWinsTie pins the deterministic
// tie-break (P1): a stream whose confirmation and close are
// both observable reports success.
func TestWaitConnectedConfirmationWinsTie(t *testing.T) {
	client, _ := makeAsyncPair(t, true, newGatedHandler().handle, nil)

	st := &Stream{
		session:   client,
		connected: make(chan struct{}),
		done:      make(chan struct{}),
	}
	close(st.connected)
	close(st.done)

	ctx, cancel := openCtx()
	defer cancel()
	if err := st.WaitConnected(ctx); err != nil {
		t.Fatalf("WaitConnected = %v, want nil when confirmation and close coincide", err)
	}
}

// TestRSTBeforeSYNACKWakesOpener verifies a reset that beats
// the SYNACK wakes the blocked opener immediately with the
// reset error instead of leaving it in its context (P1).
func TestRSTBeforeSYNACKWakesOpener(t *testing.T) {
	h := newGatedHandler()
	client, _ := makeAsyncPair(t, false, h.handle, nil)

	ctx, cancel := openCtx()
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
		done <- err
	}()
	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler was not entered")
	}

	frame, err := protocol.NewRST(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.handleRST(frame); err != nil {
		t.Fatalf("handle RST: %v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, ErrStreamReset) {
			t.Fatalf("open error = %v, want ErrStreamReset", err)
		}
	case <-time.After(time.Second):
		t.Fatal("opener was not woken by the pre-SYNACK reset")
	}

	close(h.gate)
}

// TestAcceptedPhaseEarlyDataSubLimit verifies the Accepted
// phase bounds early data at the 256KiB sub-limit even when
// the negotiated windows are much larger, and that the bound
// lifts at Connected (design §4, wording correction 1).
func TestAcceptedPhaseEarlyDataSubLimit(t *testing.T) {
	h := newGatedHandler()
	left, right := net.Pipe()
	v := &V2Settings{StreamWindow: 1 << 20, SessionWindow: 4 << 20, MaxFrameSize: 1 << 20, PaddingMode: "prefix"}
	opts := defaultSessionOptions(1 << 20)
	opts.local, opts.peer = v, v
	opts.streamBuffer, opts.sessionBuffer = 1<<20, 4<<20
	client, err := newConfiguredSession(left, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newConfiguredSession(right, nil, 1<<20, 64, time.Minute, 4096, opts)
	if err != nil {
		t.Fatal(err)
	}
	client.asyncOpen.Store(true)
	server.asyncOpen.Store(true)
	if err := server.SetIncomingStreamHandler(h.handle); err != nil {
		t.Fatal(err)
	}
	client.launch()
	server.launch()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	ctx, cancel := openCtx()
	defer cancel()
	st, err := client.OpenStream(ctx, protocol.Address{Host: "example.org", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if st.Connected() {
		t.Fatal("stream connected before the gate was released")
	}

	payload := make([]byte, defaultMaxAsyncPendingBufferedBytes)
	if _, err := st.WriteContext(ctx, payload); err != nil {
		t.Fatalf("write up to the sub-limit: %v", err)
	}

	blocked := make(chan error, 1)
	go func() {
		_, err := st.WriteContext(ctx, []byte("x"))
		blocked <- err
	}()
	select {
	case err := <-blocked:
		t.Fatalf("write past the sub-limit did not block: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(h.gate)
	if err := st.WaitConnected(ctx); err != nil {
		t.Fatalf("wait connected: %v", err)
	}
	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("blocked write after Connected: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked write did not complete after Connected")
	}
}
