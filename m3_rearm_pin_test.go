package main

import (
	"testing"
	"time"
)

// TestNextTickDelay pins the re-arm contract: the post-probe timer re-arm is a pure
// function of the post-probe state — paused holds the interval, error
// uses the capped fast-retry cadence, and recovery (fast → !fast)
// reverts to the configured interval.
func TestNextTickDelay(t *testing.T) {
	interval := 5 * time.Second
	setErrorRetryInterval(30 * time.Second)
	defer setErrorRetryInterval(30 * time.Second)

	// Normal (not paused, not error) → interval.
	if d := nextTickDelay(false, false, interval); d != interval {
		t.Errorf("normal: got %v, want %v", d, interval)
	}
	// Error → min(errorRetryInterval, interval) = 5s (never faster than user pace).
	if d := nextTickDelay(false, true, interval); d != interval {
		t.Errorf("error (fastRetry): got %v, want %v", d, interval)
	}
	// Paused → interval.
	if d := nextTickDelay(true, false, interval); d != interval {
		t.Errorf("paused: got %v, want %v", d, interval)
	}
	// Paused+error still → interval.
	if d := nextTickDelay(true, true, interval); d != interval {
		t.Errorf("paused+error: got %v, want %v", d, interval)
	}
	// Larger interval than the retry cadence: error uses the retry cadence.
	if d := nextTickDelay(false, true, 60*time.Second); d != 30*time.Second {
		t.Errorf("error, 60s interval: got %v, want %v", d, 30*time.Second)
	}
}
