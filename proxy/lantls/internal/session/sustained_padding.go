package session

import (
	"math/rand/v2"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// sustainedPadding is owned exclusively by the serialized session writer.
// A bounded token bucket is funded solely by real payload bytes. Padding
// and chaff consume encoded wire bytes, including frame headers. No startup
// allowance means an idle connection without real traffic sends no chaff.
type sustainedPadding struct {
	percent int
	tokens  int64 // hundredths of a byte
}

func newSustainedPadding(percent int) *sustainedPadding {
	return &sustainedPadding{percent: percent}
}

func (p *sustainedPadding) credit(n int) {
	p.tokens = min(int64(64<<10)*100, p.tokens+int64(n)*int64(p.percent))
}

func paddingTarget(n int) int {
	for _, bucket := range []int{256, 512, 1024, 1440} {
		if n <= bucket {
			return bucket
		}
	}
	return ((n + 1439) / 1440) * 1440
}

func (p *sustainedPadding) pad(wireSize, maxFrame int) []*protocol.Frame {
	target := paddingTarget(wireSize)
	return p.build(wireSize, target, maxFrame)
}

func (p *sustainedPadding) chaff(size, maxFrame int) []*protocol.Frame {
	return p.build(0, size, maxFrame)
}

func (p *sustainedPadding) build(current, target, maxFrame int) []*protocol.Frame {
	cost := target - current
	// Downgrade to no padding if there is insufficient budget for the
	// complete next bucket, rather than exceeding the configured ratio.
	if cost < 3 || int64(cost)*100 > p.tokens {
		return nil
	}
	frames, actual, err := BuildWasteFrames(current, target, min(maxFrame, MaxPaddingSize))
	if err != nil {
		return nil
	}
	p.tokens -= int64(actual-current) * 100
	return frames
}

func jitteredIdle(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)+1))
}

const (
	// paddingIdleDownshiftAfter is the continuous-idle duration at
	// which sustained chaff starts backing off. Real traffic resets
	// the idle clock, so the base rate returns immediately when the
	// session becomes active again; only the timer-driven chaff rate
	// changes, never the data-triggered rounding.
	paddingIdleDownshiftAfter = 60 * time.Second

	// paddingIdleDownshiftStep2 is the continuous-idle duration at
	// which chaff backs off to its slowest tier.
	paddingIdleDownshiftStep2 = 5 * paddingIdleDownshiftAfter

	// paddingIdleIntervalMax caps the scaled chaff interval.
	paddingIdleIntervalMax = 5 * time.Minute
)

// chaffInterval scales the configured idle interval by how long the
// session has been continuously idle: the base rate below
// paddingIdleDownshiftAfter, 4x up to paddingIdleDownshiftStep2 and
// 16x beyond it, capped at paddingIdleIntervalMax.
func chaffInterval(idleFor, lo, hi time.Duration) time.Duration {
	multiplier := time.Duration(1)
	switch {
	case idleFor >= paddingIdleDownshiftStep2:
		multiplier = 16
	case idleFor >= paddingIdleDownshiftAfter:
		multiplier = 4
	}
	return min(jitteredIdle(lo*multiplier, hi*multiplier), paddingIdleIntervalMax)
}
