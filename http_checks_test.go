package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// HTTP status/content checks: the per-sensor judgment layered on the
// final response. History: docs/DECISIONS.md → http-status-content-checks.

func TestParseExpectedStatuses(t *testing.T) {
	cases := []struct {
		in      string
		want    []int
		wantErr bool
	}{
		{"", nil, false},
		{"  ", nil, false},
		{"200", []int{200}, false},
		{"200, 204", []int{200, 204}, false},
		{"200,200,204", []int{200, 204}, false}, // duplicates collapse
		{"401", []int{401}, false},
		{"abc", nil, true},
		{"99", nil, true},
		{"600", nil, true},
		{"200,", nil, true},
		{",200", nil, true},
		{"20a", nil, true},
		{"-200", nil, true},
	}
	for _, c := range cases {
		got, err := parseExpectedStatuses(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseExpectedStatuses(%q): want error, got %v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseExpectedStatuses(%q): unexpected error %v", c.in, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("parseExpectedStatuses(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("parseExpectedStatuses(%q) = %v, want %v", c.in, got, c.want)
				break
			}
		}
	}
}

func TestHTTPStatusUp(t *testing.T) {
	cases := []struct {
		code  int
		allow string
		want  bool
	}{
		{200, "", true}, {204, "", true}, {301, "", false}, {404, "", false}, {500, "", false},
		{200, "200,204", true}, {204, "200,204", true}, {201, "200,204", false},
		{401, "401", true}, {200, "401", false}, // a 401 sensor must not pass on a 200
		{200, "abc", false}, {500, "abc", false}, // corrupt stored allowlist: nothing is up
	}
	for _, c := range cases {
		if got := httpStatusUp(c.code, c.allow); got != c.want {
			t.Errorf("httpStatusUp(%d, %q) = %v, want %v", c.code, c.allow, got, c.want)
		}
	}
}

func TestHTTPBodyChecksPass(t *testing.T) {
	body := []byte(`<html><title>Dashboard</title><p>Service OK, 42 workers</p></html>`)
	cases := []struct {
		checks httpChecks
		want   bool
	}{
		{httpChecks{}, true},
		{httpChecks{BodyContains: "service ok"}, true}, // case-insensitive
		{httpChecks{BodyContains: "SERVICE"}, true},
		{httpChecks{BodyContains: "missing"}, false},
		{httpChecks{BodyNotContains: "error"}, true},
		{httpChecks{BodyNotContains: "DASHBOARD"}, false},
		{httpChecks{BodyContains: "ok", BodyNotContains: "workers"}, false},
	}
	for _, c := range cases {
		if got := httpBodyChecksPass(body, c.checks); got != c.want {
			t.Errorf("httpBodyChecksPass(%+v) = %v, want %v", c.checks, got, c.want)
		}
	}
}

func TestProbeHTTPCheckedStatusAllowlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	up := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{ExpectedStatuses: "204"})
	if up.Lost {
		t.Fatalf("204 with allowlist 204: want up, got lost (err=%v)", up.Err)
	}
	if up.Status == nil || *up.Status != 204 {
		t.Fatalf("status should still be recorded, got %v", up.Status)
	}
	down := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{ExpectedStatuses: "200"})
	if !down.Lost {
		t.Fatal("204 with allowlist 200: want lost")
	}
	if down.Status == nil || *down.Status != 204 {
		t.Fatalf("status should be recorded even on check failure, got %v", down.Status)
	}
	// Zero checks preserves the default 2xx rule: 204 is up.
	def := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(), httpChecks{})
	if def.Lost {
		t.Fatal("zero checks: 204 should be up under the default 2xx rule")
	}
}

func TestProbeHTTPCheckedBodyChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"OK","workers":42}`))
	}))
	defer srv.Close()

	probe := func(checks httpChecks) httpProbeResult {
		return probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(), checks)
	}
	if r := probe(httpChecks{BodyContains: "workers"}); r.Lost {
		t.Fatalf("body_contains present: want up, got lost (err=%v)", r.Err)
	}
	if r := probe(httpChecks{BodyContains: "WORKERS"}); r.Lost {
		t.Fatal("body_contains must be case-insensitive")
	}
	if r := probe(httpChecks{BodyContains: "missing"}); !r.Lost {
		t.Fatal("body_contains absent: want lost")
	}
	if r := probe(httpChecks{BodyNotContains: "error"}); r.Lost {
		t.Fatal("body_not_contains absent: want up")
	}
	if r := probe(httpChecks{BodyNotContains: "ok"}); !r.Lost {
		t.Fatal("body_not_contains present (case-insensitive): want lost")
	}
	// Status judgment still applies first: a 200 body check passes, but a
	// status allowlist miss is a loss regardless of the body.
	if r := probe(httpChecks{ExpectedStatuses: "201", BodyContains: "workers"}); !r.Lost {
		t.Fatal("allowlist miss must be lost even when the body matches")
	}
}
