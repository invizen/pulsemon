package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// m5 pin: Enabled()'s mutex path re-checks the cache freshness after
// acquiring enabledMu — N concurrent cold-cache misses run exactly one
// SELECT COUNT(*), not N. History: docs/DECISIONS.md → enabled-double-check.

// TestEnabledConcurrentMissesSingleQuery: 8 goroutines hit Enabled() from
// a cold cache and are ALL queued on enabledMu before any can refresh —
// the pre-fix failure shape: N waiters, N serial COUNT(*)s. The
// double-check after the mutex must let the 7 late waiters reuse the
// first caller's refresh.
func TestEnabledConcurrentMissesSingleQuery(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	// Hold the mutex so every goroutine queues on it (past the cold
	// fast path) before any of them can refresh.
	a.enabledMu.Lock()
	a.enabledAt = time.Time{}
	a.enabledAtFast.Store(0)

	var count int64
	a.userCountFn = func() (int, error) {
		atomic.AddInt64(&count, 1)
		return 1, nil
	}

	const N = 8
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !a.Enabled() {
				t.Error("Enabled() = false with one user")
			}
		}()
	}
	// Let every goroutine reach the mutex before releasing it.
	time.Sleep(100 * time.Millisecond)
	a.enabledMu.Unlock()
	wg.Wait()

	if c := atomic.LoadInt64(&count); c > 1 {
		t.Fatalf("userCount ran %d times for %d concurrent cold misses; want 1 (double-check after the mutex)", c, N)
	}
}

// TestEnabledStaleCacheStillRefreshes: positive control — a stale cache
// still refreshes (the double-check must not turn the TTL into a
// permanent latch), and the fast path is warm again after the refresh.
func TestEnabledStaleCacheStillRefreshes(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	a.enabledMu.Lock()
	a.enabledAt = time.Time{}
	a.enabledAtFast.Store(0)
	a.enabledMu.Unlock()

	var count int64
	a.userCountFn = func() (int, error) {
		atomic.AddInt64(&count, 1)
		return 1, nil
	}
	if !a.Enabled() {
		t.Fatal("Enabled() = false with one user")
	}
	if c := atomic.LoadInt64(&count); c != 1 {
		t.Fatalf("userCount ran %d times on a single cold call; want 1", c)
	}
	// Fast path warm again: no further query.
	if !a.Enabled() {
		t.Fatal("Enabled() = false on the warm fast path")
	}
	if c := atomic.LoadInt64(&count); c != 1 {
		t.Fatalf("userCount ran %d times after the warm call; want 1 (fast path)", c)
	}
}
