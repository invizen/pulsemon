package main

import (
	"sync"
	"testing"
)

// TestRecentFromCacheConcurrentWithRecordProbe pins the cache-read lock
// contract:
// recentFromCache must read the series under the per-series lock
// (s.mu.RLock), because recordProbe releases pw.statsMu BEFORE taking
// s.mu — a read holding only statsMu.RLock has no happens-before edge
// with a concurrent append on the same sensor and races s.raw/s.rawStart.
//
// The hammer runs recordProbe (writer) and recentFromCache (reader)
// concurrently on the SAME sensor id. Without s.mu, the reader's
// s.raw[i] access is unsynchronized with the writer's append — the
// -race detector flags it. With it, both hold s.mu for the
// series access — clean.
//
// The series is pre-seeded so the reader's window loop iterates real
// data from round one (an empty series returns before touching raw).
func TestRecentFromCacheConcurrentWithRecordProbe(t *testing.T) {
	pw := NewProbeWorker(nil)
	const id = "race-sensor"
	const iters = 2000
	const seed = 60

	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{id: id} // live state: recordProbe requires it
	pw.mu.Unlock()
	for i := 0; i < seed; i++ {
		pw.recordProbe(id, probeEntry{ts: int64(i), rtt: 1.0})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			pw.recordProbe(id, probeEntry{ts: int64(i + seed), rtt: float32(i%7 + 1)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			pw.recentFromCache(id, 20)
		}
	}()
	wg.Wait()
}
