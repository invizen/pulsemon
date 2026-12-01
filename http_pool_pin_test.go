package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
// connection). Backdate A's cert entry past ct.freshness. Probe A again:
// the forced fresh handshake must not touch B. Then probe B: if the pool
// survived, B still sees one distinct connection.
func TestStaleCertProbeDoesNotEvictFleetPool(t *testing.T) {
	ct := newCertTracker()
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

	hostKeyB := "https://" + srvB.Listener.Addr().String()
	// Seed a fresh cert entry for B so its first probe passes the fresh
	// gate and reuses the pooled conn.
	ct.readTimes[hostKeyB] = time.Now()

	// Probe A once: no entry -> fresh dial, ct.readTimes[A] = now.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 1 lost: %+v", res)
	}
	// Probe B twice: with a seeded fresh cert entry, both reuse (fresh gate passes).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 1 lost: %+v", res)
	}
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 2 lost: %+v", res)
	}
	mu.Lock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B before A's stale probe: saw %d distinct conns, want 1", n)
	}
	mu.Unlock()

	// Backdate A's cert entry past freshness; the renewal is NOT happening
	// (same cert), so no pool eviction may follow.
	ct.readTimes[hostKeyA] = time.Now().Add(-ct.freshness - time.Second)

	// Probe A: stale -> forced fresh handshake. Same cert throughout.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A stale lost: %+v", res)
	}

	// Probe B again: if the stale-A probe wiped the idle pool, this
	// re-dials B (second distinct connection).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 3 lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B after A's stale probe: saw %d distinct conns, want 1 — the stale cert gate must not CloseIdleConnections fleet-wide", n)
	}
}

// TestMultiCertHostDoesNotEvictFleetPool pins the [m2] fix: a host behind a
// load balancer / CDN that serves DIFFERENT certs (different serials) at the
// SAME expiry must NOT evict the fleet's idle pool. The old serial|expiry
// fingerprint flipped on every 10-min forced handshake and called
// probeTransport.CloseIdleConnections() fleet-wide — one multi-cert host
// drained every HTTP sensor's pool. The fix evicts only when the new expiry
// is LATER than the last one seen (a genuine renewal), so a same-expiry
// rotation stays quiet.
func TestMultiCertHostDoesNotEvictFleetPool(t *testing.T) {
	ct := newCertTracker()
	// Two certs, the SAME expiry, different serials — the LB/CDN rotation.
	expiry := time.Now().Add(72 * time.Hour)
	certA := testSelfSignedSerial(t, 1, expiry)
	certB := testSelfSignedSerial(t, 2, expiry)
	leafA, err := x509.ParseCertificate(certA.Certificate[0])
	if err != nil {
		t.Fatalf("parse certA: %v", err)
	}
	leafB, err := x509.ParseCertificate(certB.Certificate[0])
	if err != nil {
		t.Fatalf("parse certB: %v", err)
	}
	if leafA.SerialNumber.Cmp(leafB.SerialNumber) == 0 {
		t.Fatal("test certs share a serial — the fixture would not exercise the multi-cert path")
	}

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
	srvA := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srvA.TLS = &tls.Config{Certificates: []tls.Certificate{certA}}
	srvA.StartTLS()
	defer srvA.Close()
	t.Cleanup(func() {
		probeTransport.CloseIdleConnections()
	})

	hostKeyA := "https://" + srvA.Listener.Addr().String()
	hostKeyB := "https://" + srvB.Listener.Addr().String()
	// Seed a fresh cert entry for B so it reuses its pooled conn.
	ct.readTimes[hostKeyB] = time.Now()

	ctx := context.Background()
	// Probe A: fresh dial, records A's expiry (certA).
	if res := probeHTTP(ctx, srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 1 lost: %+v", res)
	}
	// Probe B: pools its conn (one distinct connection).
	if res := probeHTTP(ctx, srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 1 lost: %+v", res)
	}
	// The host now serves certB (same expiry, different serial) and the
	// freshness window elapses.
	srvA.TLS.Certificates = []tls.Certificate{certB}
	ct.readTimes[hostKeyA] = time.Now().Add(-ct.freshness - time.Second)
	// Probe A: stale -> forced fresh handshake, sees certB (same expiry).
	if res := probeHTTP(ctx, srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 2 lost: %+v", res)
	}
	// Probe B: if A's same-expiry cert rotation evicted the pool, B re-dials
	// (second distinct connection).
	if res := probeHTTP(ctx, srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 2 lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B after A's multi-cert handshake: saw %d distinct conns, want 1 — a same-expiry cert rotation must not CloseIdleConnections fleet-wide", n)
	}
}
