// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/config/describe.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package config

import "fmt"

// The fixed parameters of the two-phase (async) stream-open
// mechanism. Of the mechanism's four bounds, only the pending
// stream count is a configuration key (session.open.
// max_pending_streams — it has an independent operational
// tuning need and the accepting side can decide it alone).
// The other three stay constants: they are shared by both
// peers or coupled to the flow-control windows, and letting
// one side tune them independently would buy inconsistency,
// not control. They are defined here — not buried in the
// session package — so the generated reference documentation
// and the check output can surface them from the same source
// the runtime consumes (the session package aliases these
// constants). They are read-only mechanism, never writable
// keys in disguise.
const (
	// DefaultOpenMaxPendingStreams is the pending-stream
	// budget used when session.open.max_pending_streams is
	// absent (further capped by max_concurrent_streams).
	DefaultOpenMaxPendingStreams = 32

	// OpenPendingTimeoutSeconds bounds how long a stream may
	// stay pending (Accepted, not yet Connected) before it is
	// reset and its buffered early data discarded. Both peers
	// apply the same deadline to their side of the second
	// phase.
	OpenPendingTimeoutSeconds = 30

	// OpenAcceptedStreamBufferBytes caps the early data one
	// pending stream may hold against the session while its
	// destination is still being dialed (Accepted phase,
	// per-stream cumulative).
	OpenAcceptedStreamBufferBytes = 256 << 10

	// OpenLocalPendingBufferBytes caps the early data the
	// opening side may buffer for one stream before the
	// accepting side's first acknowledgement (LocalPending
	// phase, coupled to the provisional credit window).
	OpenLocalPendingBufferBytes = 64 << 10
)

// OpenMechanismInfo describes the fixed parameters of the
// async stream-open mechanism for read-only surfaces
// (configuration reference, check output). It is derived from
// the constants above, so the documentation moves when the
// constants do.
type OpenMechanismInfo struct {
	DefaultMaxPendingStreams  int
	PendingTimeoutSeconds     int
	AcceptedStreamBufferBytes int
	LocalPendingBufferBytes   int

	// AcceptedBufferTotalBytes is the theoretical maximum
	// early-data footprint of a full pending set at the
	// default budget: DefaultMaxPendingStreams ×
	// AcceptedStreamBufferBytes. It is a bound for capacity
	// reasoning, not a preallocation.
	AcceptedBufferTotalBytes int
}

// DescribeOpenMechanism returns the read-only mechanism
// parameters of session.open.
func DescribeOpenMechanism() OpenMechanismInfo {
	return OpenMechanismInfo{
		DefaultMaxPendingStreams:  DefaultOpenMaxPendingStreams,
		PendingTimeoutSeconds:     OpenPendingTimeoutSeconds,
		AcceptedStreamBufferBytes: OpenAcceptedStreamBufferBytes,
		LocalPendingBufferBytes:   OpenLocalPendingBufferBytes,
		AcceptedBufferTotalBytes:  DefaultOpenMaxPendingStreams * OpenAcceptedStreamBufferBytes,
	}
}

// Lines renders the mechanism parameters as human-readable
// read-only lines for check/explain output.
func (m OpenMechanismInfo) Lines() []string {
	return []string{
		fmt.Sprintf("session.open.max_pending_streams default: %d (min(32, session.max_concurrent_streams))", m.DefaultMaxPendingStreams),
		fmt.Sprintf("session.open pending timeout (fixed): %ds", m.PendingTimeoutSeconds),
		fmt.Sprintf("session.open accepted-phase per-stream early-data cap (fixed): %s", humanBytes(m.AcceptedStreamBufferBytes)),
		fmt.Sprintf("session.open local-pending per-stream buffer cap (fixed): %s", humanBytes(m.LocalPendingBufferBytes)),
		fmt.Sprintf("session.open accepted-phase theoretical total at the default budget (fixed): %s", humanBytes(m.AcceptedBufferTotalBytes)),
	}
}
