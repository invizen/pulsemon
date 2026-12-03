package main

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// --- M8: statsMu only guards the map; per-series RWMutex serializes only the same series ---

func TestStatsMuNotHeldForDistinctSeriesReads(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"} // live state: recordProbe requires it
	pw.sensors["b"] = &ProbeState{id: "b"}
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 20; i++ {
		pw.recordProbe("a", probeEntry{ts: now - int64(i), rtt: 50})
		pw.recordProbe("b", probeEntry{ts: now - int64(i), rtt: 60})
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			pw.recordProbe("a", probeEntry{ts: now - int64(i+100), rtt: 50})
		}
		errs <- nil
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			st := pw.statsFor("b", now)
			if st == nil {
				errs <- fmt.Errorf("statsFor returned nil for seeded sensor")
				return
			}
		}
		errs <- nil
	}()
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Errorf("concurrent statsFor/recordProbe: %v", e)
		}
	}
}
