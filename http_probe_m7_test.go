package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ---- m7: probe transport gzip + drain-abort race ----

// TestM7ProbeTransportDisablesCompression pins the M7 transport contract:
// probes discard the body, so gzip negotiation is pure risk — a compressed
// body is a *gzip.Reader (no internal mutex), and the bounded-drain abort
// plus the post-copy Close race a blocked Read. The field must be set.
func TestM7ProbeTransportDisablesCompression(t *testing.T) {
	if !probeTransport.DisableCompression {
		t.Fatal("probeTransport.DisableCompression is false — a gzip-wrapped probe body races the drain abort (M7)")
	}
}

// TestM7DrainAbortUsesRequestCancel pins the abort mechanism: the drain
// bound must abort via the request context's cancel (net/http's
// concurrency-safe body-cancel path), never a concurrent resp.Body.Close()
// — the old form races a blocked Read on the same body (data race + panic
// risk).
func TestM7DrainAbortUsesRequestCancel(t *testing.T) {
	s := readSource(t, "http.go")
	if !strings.Contains(s, "time.AfterFunc(250*time.Millisecond, cancel)") {
		t.Fatal("the drain bound does not abort via cancel — the race-prone Close form is back (M7)")
	}
	if strings.Contains(s, "func() { _ = resp.Body.Close() }") {
		t.Fatal("the drain abort is a concurrent resp.Body.Close() — races a blocked Read (M7)")
	}
}

// TestM7GzipSlowDripProbeNoRace is the behavioral half: a server answering
// with Content-Encoding: gzip and dripping the body slowly (past the 250ms
// drain bound) must probe cleanly — status 200, no panic, and under -race
// no unordered-access report. The old shape's timer fired Close into the
// blocked Read here.
func TestM7GzipSlowDripProbeNoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for i := 0; i < 6; i++ {
			_, _ = w.Write([]byte("not-really-gzip-payload"))
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond) // ~480ms total, past the 250ms bound
		}
	}))
	defer srv.Close()
	r := probeHTTP(context.Background(), srv.URL, 10*time.Second, newCertTracker())
	if r.Lost || r.Status == nil || *r.Status != http.StatusOK {
		t.Fatalf("probe = %+v, want 200 up", r)
	}
}
