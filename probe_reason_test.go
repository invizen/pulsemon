package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

// QA 2026-12-24 finding 1.5: a lost probe must carry a short reason so
// the card/inspector say WHY instead of beside a stale last-good RTT.

func TestClassifyProbeErr(t *testing.T) {
	if got := classifyProbeErr(nil); got != "" {
		t.Errorf("nil -> %q, want empty", got)
	}
	if got := classifyProbeErr(fmt.Errorf("dial tcp 10.0.0.5:22: %w", syscall.ECONNREFUSED)); got != "connection refused" {
		t.Errorf("ECONNREFUSED -> %q", got)
	}
	if got := classifyProbeErr(context.DeadlineExceeded); got != "timed out" {
		t.Errorf("DeadlineExceeded -> %q", got)
	}
	if got := classifyProbeErr(errors.New("x509: certificate has expired or is not yet valid")); got != "TLS certificate error" {
		t.Errorf("cert error -> %q", got)
	}
	if got := classifyProbeErr(errors.New("dial tcp: i/o timeout")); got != "timed out" {
		t.Errorf("i/o timeout -> %q", got)
	}
	long := strings.Repeat("x", 200)
	if got := classifyProbeErr(errors.New(long)); len([]rune(got)) > 73 {
		t.Errorf("long error not capped: %d runes", len([]rune(got)))
	}
}

func TestHTTPProbeCheckedNamesBodyCheckFailure(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("degraded"))
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{BodyContains: "healthy"})
	if !r.Lost {
		t.Fatal("200 without expected body must be lost")
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200 (the card keeps the 200 badge)", r.Status)
	}
	if r.Err == nil || r.Err.Error() != "body check failed" {
		t.Fatalf("Err = %v, want 'body check failed'", r.Err)
	}
}

func TestHTTPProbeCheckedNamesStatusFailure(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{})
	if !r.Lost {
		t.Fatal("503 must be lost")
	}
	if r.Err == nil || r.Err.Error() != "HTTP 503 (expected 2xx)" {
		t.Fatalf("Err = %v, want 'HTTP 503 (expected 2xx)'", r.Err)
	}
}

func TestHTTPProbeCheckedSuccessHasNoErr(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy"))
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{BodyContains: "healthy"})
	if r.Lost || r.Err != nil {
		t.Fatalf("healthy 200: Lost=%v Err=%v, want up with no error", r.Lost, r.Err)
	}
}
