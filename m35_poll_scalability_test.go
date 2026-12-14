package main

// Batch-7 m35(a): the sensors list filled every view's HTTP status/cert
// expiry through LastHTTPStatus — one pw.mu lock/unlock per sensor per
// 5s poll. LastHTTPStatusesFor reads the fleet under ONE acquisition;
// fillHTTPViews is the list handler's single pass.
// History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability.

import (
	"strings"
	"testing"
	"time"
)

func TestM35BatchStatusEquivalence(t *testing.T) {
	code := 200
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	pw := &ProbeWorker{sensors: map[string]*ProbeState{
		"a": {id: "a", lastHTTPStatus: &code},
		"b": {id: "b", lastCertExpiry: &exp},
	}}
	got := pw.LastHTTPStatusesFor([]string{"a", "b", "missing"})
	for _, id := range []string{"a", "b"} {
		ws, we := pw.LastHTTPStatus(id)
		gp := got[id]
		if (gp.status == nil) != (ws == nil) || (gp.expiry == nil) != (we == nil) {
			t.Fatalf("batch vs per-sensor shape mismatch for %q: batch=(%v,%v) per=(%v,%v)", id, gp.status, gp.expiry, ws, we)
		}
		if gp.status != nil && *gp.status != *ws {
			t.Errorf("batch status for %q = %d, want %d", id, *gp.status, *ws)
		}
		if gp.expiry != nil && !gp.expiry.Equal(*we) {
			t.Errorf("batch expiry for %q = %v, want %v", id, gp.expiry, we)
		}
	}
	if _, ok := got["missing"]; ok {
		t.Error("an unknown id leaked into the batch map — callers must see the same absent-key shape as the per-sensor read")
	}
}

func TestM35ListUsesBatchFill(t *testing.T) {
	src := readSource(t, "api_sensors.go")
	if !strings.Contains(src, "s.fillHTTPViews(views)") {
		t.Error("the sensors list no longer fills HTTP status via the batch pass (m35)")
	}
}
