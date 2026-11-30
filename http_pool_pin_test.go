package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestStaleCertProbeDoesNotEvictFleetPool pins the fleet-pool isolation.
// A probe of sensor
// A whose cert is stale must NOT CloseIdleConnections on any other
// sensor's pooled connection. Calling
// probeTransport.CloseIdleConnections() from a stale gate unconditionally would
// wipe sensor B's idle pool every 10-min cycle — at fleet scale, one unreachable HTTPS
// sensor wipes the whole pool every probe tick.
//
// Setup: sensors A and B on the same process. Probe A once (real handshake),
// probe B twice (real handshake then keep-alive reuse — one distinct client
// connection). Backdate A's cert entry past certFreshness. Probe A again:
// the forced fresh handshake must not touch B. Then probe B: if the pool
// survived, B still sees one distinct connection.
func TestStaleCertProbeDoesNotEvictFleetPool(t *testing.T) {
	var mu sync.Mutex
	bSeen := map[string]bool{}
	srvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bSeen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srvB.Close()
	srvA := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srvA.Close()

	t.Cleanup(func() {
		probeTransport.CloseIdleConnections()
	})

	hostKeyA := "https://" + srvA.Listener.Addr().String()
	certReadMu.Lock()
	oldTimes := certReadTimes
	oldFingers := certFingerprints
	certReadTimes = make(map[string]time.Time)
	certFingerprints = make(map[string]string)
	certReadMu.Unlock()
	t.Cleanup(func() {
		certReadMu.Lock()
		certReadTimes = oldTimes
		certFingerprints = oldFingers
		certReadMu.Unlock()
	})

	hostKeyB := "https://" + srvB.Listener.Addr().String()
	certReadMu.Lock()
	certReadTimes[hostKeyB] = time.Now()
	certReadMu.Unlock()

	// Probe A once: no entry -> fresh dial, certReadTimes[A] = now.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second); res.Lost {
		t.Fatalf("probe A 1 lost: %+v", res)
	}
	// Probe B twice: with a seeded fresh cert entry, both reuse (fresh gate passes).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second); res.Lost {
		t.Fatalf("probe B 1 lost: %+v", res)
	}
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second); res.Lost {
		t.Fatalf("probe B 2 lost: %+v", res)
	}
	mu.Lock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B before A's stale probe: saw %d distinct conns, want 1", n)
	}
	mu.Unlock()

	// Backdate A's cert entry past freshness; the renewal is NOT happening
	// (same cert), so no pool eviction may follow.
	certReadMu.Lock()
	certReadTimes[hostKeyA] = time.Now().Add(-certFreshness - time.Second)
	certReadMu.Unlock()

	// Probe A: stale -> forced fresh handshake. Same cert throughout.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second); res.Lost {
		t.Fatalf("probe A stale lost: %+v", res)
	}

	// Probe B again: if the stale-A probe wiped the idle pool, this
	// re-dials B (second distinct connection).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second); res.Lost {
		t.Fatalf("probe B 3 lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B after A's stale probe: saw %d distinct conns, want 1 — the stale cert gate must not CloseIdleConnections fleet-wide", n)
	}
}
