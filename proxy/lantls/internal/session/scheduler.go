package session

import (
	"context"
	"errors"
	"sync"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// senderState is the queue-owned accounting for one stream: whether a
// writer currently holds the stream's write gate inside WriteContext,
// and how many of its CmdPSH frames are still queued. A stream counts
// as an active sender while either is non-zero.
type senderState struct {
	writing   bool
	queuedPSH int
}

// fairQueue bounds queued data frames globally and per stream. Non-data
// frames retain per-stream FIFO ordering (SYN, SYNACK, FIN, RST). Credit
// updates have a separate coalescing lane so readers never block on writers.
// One complete frame is the scheduling quantum. Streams are never migrated.
type fairQueue struct {
	mu           sync.Mutex
	closed       bool
	space        chan struct{}
	wake         chan struct{}
	queues       map[uint32][]*protocol.Frame
	ready        []uint32
	updates      map[uint32]uint32
	senders      map[uint32]senderState
	dataCount    int
	controlCount int
	controlLimit int
	queuedBytes  int64
	udpBypass    int
}

// maxUDPBypass bounds how many datagram frames may jump ahead of queued
// bulk data frames in a row, so a datagram flood cannot starve bulk
// streams outright.
const maxUDPBypass = 8

func newFairQueue(maxStreams int) *fairQueue {
	return &fairQueue{space: make(chan struct{}), wake: make(chan struct{}, 1), queues: make(map[uint32][]*protocol.Frame),
		updates: make(map[uint32]uint32), senders: make(map[uint32]senderState), controlLimit: 4*maxStreams + defaultWriteQueueSize}
}

// dropSenderLocked removes id's entry once it no longer counts as an
// active sender. Caller holds q.mu.
func (q *fairQueue) dropSenderLocked(id uint32) {
	if st, ok := q.senders[id]; ok && !st.writing && st.queuedPSH == 0 {
		delete(q.senders, id)
	}
}

// beginWrite marks id as writing. It is called from WriteContext after
// the per-stream write gate has been acquired, so writers on the same
// stream are serialized and cannot clear each other's mark.
func (q *fairQueue) beginWrite(id uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.senders == nil {
		return
	}
	st := q.senders[id]
	st.writing = true
	q.senders[id] = st
}

// endWrite clears id's writing mark. It must run before the write gate
// is released. After release() it is a no-op: the map is gone and the
// mark must not be resurrected.
func (q *fairQueue) endWrite(id uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.senders == nil {
		return
	}
	st, ok := q.senders[id]
	if !ok {
		return
	}
	st.writing = false
	q.senders[id] = st
	q.dropSenderLocked(id)
}

// activeSenders returns the number of distinct streams currently
// counted as sending: holding the write gate inside WriteContext, or
// holding at least one queued CmdPSH frame. It is a plain map length
// read under the queue mutex, independent of how many streams are open.
func (q *fairQueue) activeSenders() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.senders)
}

func (q *fairQueue) notifyWriterLocked() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *fairQueue) notifySpaceLocked() {
	close(q.space)
	q.space = make(chan struct{})
}

func stopped(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (q *fairQueue) enqueue(ctx context.Context, sessionDone, streamDone <-chan struct{}, f *protocol.Frame) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stopped(sessionDone) {
			return ErrSessionClosed
		}
		if stopped(streamDone) {
			return ErrStreamClosed
		}
		q.mu.Lock()
		if q.closed || stopped(sessionDone) {
			q.mu.Unlock()
			return ErrSessionClosed
		}
		if stopped(streamDone) {
			q.mu.Unlock()
			return ErrStreamClosed
		}
		frames := q.queues[f.StreamID]
		data := f.IsDataFrame()
		if !data || (len(frames) < 2 && q.dataCount < defaultWriteQueueSize) {
			// An authenticated peer can repeat CLOSE for unknown IDs.
			// Coalesce adjacent ACKs and reserve at least half the existing
			// control budget for TCP FIN/RST, heartbeats and other controls.
			limit := q.controlLimit
			if f.Command == protocol.CmdUDPCloseAck {
				if n := len(frames); n > 0 && frames[n-1].Command == f.Command {
					q.mu.Unlock()
					return nil
				}
				limit /= 2
			}
			if !data && q.controlCount >= limit {
				q.mu.Unlock()
				return errors.New("session control queue limit exceeded")
			}
			if len(frames) == 0 {
				q.ready = append(q.ready, f.StreamID)
			}
			q.queues[f.StreamID] = append(frames, f)
			if data {
				q.dataCount++
				q.queuedBytes += int64(len(f.Payload))
			} else {
				q.controlCount++
			}
			if f.Command == protocol.CmdPSH {
				// Only PSH counts toward sender accounting. CmdUDP is
				// also a data frame for queue limits, but a datagram
				// sender must never shrink TCP frame sizing.
				st := q.senders[f.StreamID]
				st.queuedPSH++
				q.senders[f.StreamID] = st
			}
			q.notifyWriterLocked()
			q.mu.Unlock()
			return nil
		}
		wake := q.space
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sessionDone:
			return ErrSessionClosed
		case <-streamDone:
			return ErrStreamClosed
		case <-wake:
		}
	}
}

func (q *fairQueue) update(id uint32, n int) {
	if n <= 0 {
		return
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	// Outstanding credit is capped at 256 MiB, so coalesced deltas
	// are bounded below uint32 overflow.
	q.updates[id] += uint32(n)
	q.notifyWriterLocked()
	q.mu.Unlock()
}

func (q *fairQueue) pop() (*protocol.Frame, <-chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, n := range q.updates {
		delete(q.updates, id)
		f, _ := protocol.NewWindowUpdate(id, n)
		return f, q.wake
	}
	if len(q.ready) == 0 {
		return nil, q.wake
	}
	// Datagrams are latency-sensitive and tiny next to bulk frames.
	// Serve a queued datagram ahead of bulk data so it does not wait
	// behind a full round of stream frames while a stalled connection
	// drains. An association's frames all share one stream ID and are
	// only scanned at that queue's head, so per-association order is
	// preserved. The bypass is bounded by maxUDPBypass.
	if q.udpBypass < maxUDPBypass {
		for _, id := range q.ready {
			if frames := q.queues[id]; len(frames) > 0 && frames[0].Command == protocol.CmdUDP {
				q.udpBypass++
				return q.popReadyLocked(id), q.wake
			}
		}
	}
	q.udpBypass = 0
	return q.popReadyLocked(q.ready[0]), q.wake
}

// popReadyLocked removes and returns the head frame of stream id's
// queue. Caller holds q.mu and has verified the queue is non-empty.
func (q *fairQueue) popReadyLocked(id uint32) *protocol.Frame {
	for i, readyID := range q.ready {
		if readyID == id {
			q.ready = append(q.ready[:i], q.ready[i+1:]...)
			break
		}
	}
	frames := q.queues[id]
	f := frames[0]
	frames[0] = nil
	frames = frames[1:]
	if len(frames) == 0 {
		delete(q.queues, id)
	} else {
		q.queues[id] = frames
		q.ready = append(q.ready, id)
	}
	if f.IsDataFrame() {
		q.dataCount--
		q.queuedBytes -= int64(len(f.Payload))
	} else {
		q.controlCount--
	}
	if f.Command == protocol.CmdPSH {
		if st, ok := q.senders[f.StreamID]; ok {
			st.queuedPSH--
			q.senders[f.StreamID] = st
			q.dropSenderLocked(f.StreamID)
		}
	}
	q.notifySpaceLocked()
	return f
}

func (q *fairQueue) bytes() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.queuedBytes
}

// release drops queued payload references once the session is closed.
func (q *fairQueue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.queues = nil
	q.ready = nil
	q.updates = nil
	q.senders = nil
	q.queuedBytes = 0
	q.dataCount = 0
	q.controlCount = 0
	q.notifySpaceLocked()
	q.notifyWriterLocked()
}

func (q *fairQueue) hasPending() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ready) > 0 || len(q.updates) > 0
}
