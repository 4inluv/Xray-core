package session

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

var errOptimisticSettingsNoV2 = errors.New(
	"optimistic session: server does not advertise V2 settings",
)

// flowState owns both directional session counters and each Stream's credit
// counters. A Stream.mu may precede flowState.mu; the reverse is forbidden.
// The receiving windows are based on consumed bytes, not bytes merely read
// from TLS. UDP keeps its existing datagram path and does not use PSH credit.
type flowState struct {
	mu                                 sync.Mutex
	changed                            chan struct{}
	enabled                            bool
	sendWindow, sendLeft               int
	recvWindow, recvLeft, recvConsumed int
	buffered                           int
}

func newFlowState(o sessionOptions) *flowState {
	f := &flowState{changed: make(chan struct{})}
	if o.local != nil && o.peer != nil {
		f.enabled = true
		f.sendWindow = o.peer.SessionWindow
		f.sendLeft = f.sendWindow
		f.recvWindow = o.local.SessionWindow
		f.recvLeft = f.recvWindow
	}
	return f
}

func (f *flowState) signalLocked() {
	close(f.changed)
	f.changed = make(chan struct{})
}

func (s *Session) reserve(ctx context.Context, st *Stream, want int) (int, error) {
	f := s.flow
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if stopped(st.done) {
			return 0, ErrStreamClosed
		}
		if stopped(s.done) {
			return 0, ErrSessionClosed
		}
		if !f.enabled {
			return want, nil
		}
		f.mu.Lock()
		n := min(want, st.sendLeft, f.sendLeft)
		if st.earlyDataCap > 0 {
			// Establishment is incomplete: the per-phase
			// early-data allowance (optimistic hard cap, then
			// the Accepted sub-limit) bounds this stream on
			// top of the peer's credit. The credit counters
			// still rule — the allowance only ever grants
			// less, never more.
			n = min(n, st.earlyDataCap-st.earlyDataSent)
		}
		if n > 0 {
			st.sendLeft -= n
			f.sendLeft -= n
			st.earlyDataSent += n
			f.mu.Unlock()
			return n, nil
		}
		wait := f.changed
		f.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-st.done:
			return 0, ErrStreamClosed
		case <-s.done:
			return 0, ErrSessionClosed
		case <-wait:
		}
	}
}

// refund returns an unsent reservation after a canceled queue operation.
func (s *Session) refund(st *Stream, n int) {
	f := s.flow
	if !f.enabled {
		return
	}
	f.mu.Lock()
	st.sendLeft += n
	f.sendLeft += n
	if st.earlyDataSent > 0 {
		st.earlyDataSent = max(0, st.earlyDataSent-n)
	}
	f.signalLocked()
	f.mu.Unlock()
}

// setEarlyDataCap moves a stream's early-data allowance to a
// new phase bound (0 lifts it) and wakes writers blocked on
// the old one. Called only by the read loop's phase
// transitions, so allowance changes are ordered with the
// frames that caused them.
func (s *Session) setEarlyDataCap(st *Stream, cap int) {
	f := s.flow
	if !f.enabled {
		return
	}
	f.mu.Lock()
	st.earlyDataCap = cap
	f.signalLocked()
	f.mu.Unlock()
}

func (s *Session) applyWindowUpdate(frame *protocol.Frame) error {
	f := s.flow
	if !f.enabled {
		return nil
	} // v1 has no credit extension
	delta, err := protocol.ParseWindowUpdate(frame)
	if err != nil {
		return err
	}
	n := int64(delta)
	if frame.StreamID == 0 {
		f.mu.Lock()
		defer f.mu.Unlock()
		if n > int64(f.sendWindow-f.sendLeft) {
			return fmt.Errorf("session WINDOW_UPDATE exceeds outstanding credit")
		}
		f.sendLeft += int(n)
		f.signalLocked()
		return nil
	}
	s.mu.Lock()
	st := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	s.mu.Unlock()
	if st == nil {
		if retired {
			return nil
		} // stream completed before its final update
		return fmt.Errorf("WINDOW_UPDATE references unknown stream %d", frame.StreamID)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if n > int64(s.peerSettings().StreamWindow-st.sendLeft) {
		return fmt.Errorf("stream WINDOW_UPDATE exceeds outstanding credit")
	}
	st.sendLeft += int(n)
	f.signalLocked()
	return nil
}

// consumeLocked is called with st.mu held, or with st=nil for a late PSH
// on a retired stream. For v2, session credit must be returned even if the
// application discards unread bytes when resetting a stream.
func (s *Session) consumeLocked(st *Stream, n int, force bool) {
	f := s.flow
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buffered -= n
	if st != nil && st.pendingBuffered > 0 {
		// Bytes consumed while the stream's establishment is
		// unresolved leave the pending-buffered gauge here,
		// tracked by the stream's own pendingBuffered ledger
		// (st.mu held, as consumeLocked requires). The ledger
		// — not the accept phase — is the single source of
		// truth: deliver adds to it under the same lock, and
		// releasePendingBuffered settles whatever remains at
		// the terminal transition, so the gauge returns to
		// exactly zero on every path. The previous phase-keyed
		// accounting leaked: bytes consumed after the phase
		// flipped (by the relay the handler had started) were
		// never subtracted, leaving a permanent residue
		// (rework round 2, P1-3).
		d := min(st.pendingBuffered, n)
		st.pendingBuffered -= d
		s.counters.AddAsyncPendingBufferedBytes(int64(-d))
	}
	if f.enabled {
		f.recvConsumed += n
		if st != nil {
			st.recvConsumed += n
			if st.recvConsumed >= max(1, s.options.local.StreamWindow/4) || force {
				d := st.recvConsumed
				st.recvConsumed = 0
				st.recvLeft += d
				s.queue.update(st.id, d)
			}
		}
		if f.recvConsumed >= max(1, f.recvWindow/4) || force {
			d := f.recvConsumed
			f.recvConsumed = 0
			f.recvLeft += d
			s.queue.update(0, d)
		}
	}
	f.signalLocked()
}

func (s *Session) discardLatePSH(n int) error {
	f := s.flow
	if !f.enabled {
		return nil
	}
	f.mu.Lock()
	if n > f.recvLeft {
		f.mu.Unlock()
		return fmt.Errorf("late PSH exceeds session receive window")
	}
	f.recvLeft -= n
	f.buffered += n
	f.mu.Unlock()
	s.consumeLocked(nil, n, true)
	return nil
}

// UnacknowledgedBytes is the session-level send debt for v2. Legacy
// peers cannot acknowledge consumption, so use queued bytes as a proxy.
func (s *Session) UnacknowledgedBytes() int64 {
	if s == nil {
		return 0
	}
	f := s.flow
	if !f.enabled {
		return s.queue.bytes()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(f.sendWindow - f.sendLeft)
}

func (s *Session) RelayBufferSize() int {
	if s == nil {
		return 256 << 10
	}
	return s.options.relayBuffer
}

// activeSenders counts distinct streams that are sending now. The
// accounting is owned by the write queue: a stream counts while a
// writer holds its write gate inside WriteContext, or while at least
// one of its CmdPSH frames is still queued. Idle open streams do not
// count, and neither do queued UDP datagrams or control frames. The
// read is the length of the queue's sender map, so its cost does not
// grow with the number of open streams. A stream removed from
// s.streams keeps counting until its queued PSH frames drain, because
// the entry lives in the queue, not in the stream table.
func (s *Session) activeSenders() int {
	return s.queue.activeSenders()
}

func (s *Session) dataFrameLimit() int {
	// A single active sender may use the enlarged frame. While several
	// streams send at once, cap each write quantum to the smaller
	// configured size.
	//
	// The guarantee is deliberately weaker than a strict invariant:
	// the limit is chosen from the contention observed at sizing time.
	// A frame sized before contention appeared may still be sent at
	// the single-stream size, and contention appearing mid-write only
	// shrinks later frames of that write. That was already the shape
	// of the pre-existing behavior (one queued/in-flight frame may
	// finish at its original size); counting active senders instead
	// of open streams does not change it.
	//
	// The counting is also deliberately conservative: a writer blocked
	// on stream or session credit still counts as an active sender
	// for as long as it sits inside WriteContext, so a stalled writer
	// can keep the whole session at the multi-stream quantum. That is
	// accepted: the blocked writer will send the moment credit lands,
	// and understating contention would be worse than overstating it.
	//
	// dataFrameLimit is only called from WriteContext, after the
	// caller has acquired its stream's write gate and registered
	// itself with the queue, so the caller is already included in
	// activeSenders and needs no special case here.
	n := s.options.dataFrame
	if s.flow.enabled {
		switch s.activeSenders() {
		case 0, 1:
			n = s.options.singleFrame
		default:
			n = s.options.multiFrame
		}
		n = min(n, s.peerSettings().MaxFrameSize)
	}
	return min(n, s.frameCeilingValue())
}

// applyServerSettings applies the server's authoritative settings
// to a session that was created optimistically from cached
// parameters (client side only). It runs in the read loop when
// the CmdServerSettings correction frame arrives, which frame
// ordering guarantees happens before any SYNACK is processed, so
// no stream data can have been sent under the cached parameters.
//
// Session limits are replaced outright. Flow windows are adjusted
// by the delta between the cached and the authoritative
// advertisement, clamped so a shrinking window never revokes
// credit already consumed; streams created later pick the new
// values up from peerSettings.
//
// The negotiation outcome is a tri-state (negoState): this
// function records confirmed or failed BEFORE closing
// settingsConfirm, so waiters — the pool's redial decision and
// UDP allocation — can distinguish a session whose negotiation
// failed (and which is about to be torn down) from one that
// merely has not been corrected yet.
func (s *Session) applyServerSettings(frame *protocol.Frame) error {
	settings, err := ParseServerSettingsFrame(frame)
	if err != nil {
		return err
	}

	// The reader applies at most one authoritative correction. A later
	// SETTINGS frame must not switch capabilities on an active session.
	if s.negoState.Load() != negoPending || (settings.UDPClose && !s.udpCloseOffered) {
		return ErrInvalidServerSettings
	}
	// Capabilities are never accepted half-set: two-phase open
	// without the flow-control exchange that bounds its early
	// data, or local optimistic open without two-phase open
	// beneath it, means the peer's implementation is broken.
	if settings.AsyncOpen && settings.V2 == nil {
		return ErrInvalidServerSettings
	}
	if settings.OptimisticOpen && (!settings.AsyncOpen || settings.V2 == nil) {
		return ErrInvalidServerSettings
	}
	if settings.V2 == nil && s.flow.enabled {
		// This session enabled flow control from cached or
		// provisional parameters, but the authoritative server
		// does not advertise V2 at all and will never send
		// WINDOW_UPDATEs, so the session would stall forever
		// once the optimistic credit is spent. (Before this
		// round only the no-cache provisional case was
		// handled; a client WITH a V2 cache talking to a
		// downgraded server hit the same stall.) Record the
		// authoritative settings, mark the negotiation FAILED
		// — visible to the pool and to UDP allocation before
		// the teardown lands — then fail the session: the
		// pool redials and the synchronous path rebuilds the
		// session in legacy flow mode. This is the one
		// session-level fallback of Settings pipelining.
		if s.onServerSettings != nil {
			s.onServerSettings(settings)
		}
		s.failSettings()
		return errOptimisticSettingsNoV2
	}
	// The capability flags are NOT published here. They are
	// stored only at the very end of this function, after the
	// frame ceiling, the sustained-padding state, the session
	// limits and both flow windows have all been corrected, so
	// a stream opened at any moment observes one consistent
	// snapshot: either the pre-correction parameters with the
	// capabilities still off, or the authoritative parameters
	// with them on. Publishing async/optimistic open first let
	// an opener size its first PSH frames from the cached
	// windows — e.g. a 2048-byte frame against an authoritative
	// 1024-byte stream window, a twofold credit overrun
	// (rework round 2, P0-1).
	if settings.V2 != nil {
		// Converge the send-side frame ceiling on the
		// authoritative advertisement: the provisional value
		// (the protocol default) may overshoot a peer with a
		// smaller ceiling, and a cached value may undershoot
		// a peer that grew. The result equals what the
		// synchronous path computes at construction,
		// min(local ceiling, peer advertisement).
		s.frameCeiling.Store(int64(min(s.localFrameCeiling, settings.V2.MaxFrameSize)))
		// Rebuild the sustained-padding state from the
		// authoritative mode: a correction that flips the
		// negotiated mode (in either direction) must not
		// leave the session padding — or not padding — under
		// the mode it was created with.
		if s.options.local != nil && s.options.local.PaddingMode == "sustained" &&
			settings.V2.PaddingMode == "sustained" {
			s.sustainedPad.Store(newSustainedPadding(s.options.padOverhead))
		} else {
			s.sustainedPad.Store(nil)
		}
	}
	s.mu.Lock()
	if settings.UDPClose {
		s.udpCloseRole.Store(uint32(udpRoleClient))
	}
	s.maxStreams = int(settings.MaxStreams)
	s.reuseLimit = int(settings.ReuseLimit)
	// Publish the new stream window before releasing the admission lock.
	// A concurrent newStream must either be in the snapshot below or
	// start with the corrected window. Never hold settingsMu over f.mu.
	var old *V2Settings
	if settings.V2 != nil {
		s.settingsMu.Lock()
		old = s.options.peer
		s.options.peer = settings.V2
		s.settingsMu.Unlock()
	}
	s.notifyPoolLocked()
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()

	if old != nil && s.flow.enabled {
		f := s.flow
		dStream := settings.V2.StreamWindow - old.StreamWindow
		dSession := settings.V2.SessionWindow - old.SessionWindow

		f.mu.Lock()
		f.sendWindow = settings.V2.SessionWindow
		f.sendLeft = min(max(f.sendLeft+dSession, 0), f.sendWindow)
		for _, st := range streams {
			st.sendLeft = min(max(st.sendLeft+dStream, 0), settings.V2.StreamWindow)
		}
		f.signalLocked()
		f.mu.Unlock()
	}

	if s.onServerSettings != nil {
		s.onServerSettings(settings)
	}

	// Every correction is now applied: publish the negotiated
	// capabilities and only then record the confirmed outcome.
	// Until this point the session ran on the cached parameters
	// with async/optimistic open still at their pre-correction
	// values, and no stream could observe the new capabilities
	// against the old windows (P0-1).
	s.asyncOpen.Store(settings.AsyncOpen)
	s.optimisticOpen.Store(settings.OptimisticOpen)

	s.confirmSettings()

	return nil
}
