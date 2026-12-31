package metrics

import (
	"context"
	"time"
)

// LogSummaries emits a counter snapshot once per interval until
// the context is canceled.
//
// Each emission carries cumulative totals plus the current gauge
// values: deltas between consecutive lines can be derived by the
// reader, and totals stay meaningful even if a line is missed.
// The async interval peaks in each emission are taken (and
// re-seeded) by the emission itself, so each line's peak fields
// describe the interval since the previous line.
//
// A nil counters receiver, a nil emit function or a non-positive
// interval disables the logger: the function returns immediately
// without emitting anything.
func LogSummaries(
	ctx context.Context,
	c *Counters,
	interval time.Duration,
	emit func(Snapshot),
) {
	if c == nil || emit == nil || interval <= 0 {
		return
	}

	if ctx == nil {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case <-ticker.C:
			emit(c.SnapshotForSummary())
		}
	}
}
