package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSensorCapAtLimit pins the fleet cap on BOTH write paths: at
// PULSEMON_MAX_SENSORS the create and clone paths answer 409 naming the
// limit, and below it the create succeeds. The back-to-back creates also
// pin the count-cache invalidation: without it the second create would ride
// the 2s cached count (0) and slip past the cap.
func TestSensorCapAtLimit(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "1")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create below cap: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-2","target":"10.0.0.2"}`)))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "sensor limit reached (1)") {
		t.Fatalf("create at cap: %d %s, want 409 naming the limit", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/"+first.ID+"/clone", nil))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "sensor limit reached (1)") {
		t.Fatalf("clone at cap: %d %s, want 409 naming the limit", rr.Code, rr.Body.String())
	}
}

// TestSensorCapDeleteThenCreateWithinCacheTTL pins M16.1: DELETE
// /api/sensors/{id} must invalidate the sensor-count cache. Without it, at
// the cap a delete followed by a create/clone within the 2s TTL reads the
// stale cached count (== cap) and answers a false 409 "sensor limit
// reached" — and /api/healthz over-reports the count for the TTL. The
// healthz read between the create and the delete primes the cache at the
// cap, so the replacement create below rides the stale entry exactly like
// the real-world sequence.
func TestSensorCapDeleteThenCreateWithinCacheTTL(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "1")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Prime the count cache at the cap (healthz reads the cached count).
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/healthz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("healthz: %d", rr.Code)
	}

	// Delete, then immediately create a replacement — inside the 2s TTL.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/api/sensors/"+first.ID, nil))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s, want 204", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-2","target":"10.0.0.2"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create after delete at cap: %d %s, want 201 (DELETE must invalidate the count cache — a false 409 at the cap locks the operator out of replacing a sensor)", rr.Code, rr.Body.String())
	}
}

// TestSensorByIDCanaryOverlayMatchesList pins M16.2: while the gateway
// canary is down, GET /api/sensors/{id} (the inspector modal's 5s poll)
// must overlay Status = "warning" on an active sensor exactly like the
// list path — otherwise the card shows WARN while the modal shows the raw
// up/error for the same sensor.
func TestSensorByIDCanaryOverlayMatchesList(t *testing.T) {
	f := newCanaryFixture(t, false)
	// Engage path-down DIRECTLY: the overlay contract is about the detail
	// route mirroring the list route, and canaryDown() is the only state
	// it reads. Driving the state (instead of canaryClassify) keeps the
	// pin off the engine-dependent classify path — a prior test's engine
	// mutation made EngineDead() runner-dependent and flaked this pin on
	// CI (the classify machinery itself is pinned by
	// TestCanaryUnreachableEngagesPathDown).
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.mu.Unlock()
	if !f.pw.canaryDown() {
		t.Fatal("fixture: canaryDown must be engaged")
	}
	mux := NewServer(f.db, f.pw).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"canary-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Sensors are created PAUSED (the operator activates them) — the
	// overlay is active-only (as on the list path), so engage the sensor
	// first, exactly as a monitored sensor would be.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("PATCH", "/api/sensors/"+first.ID, strings.NewReader(`{"state":"active"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("activate: %d %s, want 200", rr.Code, rr.Body.String())
	}

	// The inspector's by-id poll and the fleet list must agree.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/sensors/"+first.ID, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("get by id: %d %s", rr.Code, rr.Body.String())
	}
	var byID SensorView
	if err := json.Unmarshal(rr.Body.Bytes(), &byID); err != nil {
		t.Fatalf("decode by-id response: %v", err)
	}
	if byID.Status != "warning" {
		t.Fatalf("by-id status = %q, want %q (canary down + active sensor must overlay warning like the list path)", byID.Status, "warning")
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/sensors", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rr.Code, rr.Body.String())
	}
	var list []SensorView
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	for _, sv := range list {
		if sv.ID == first.ID && sv.Status != "warning" {
			t.Fatalf("list status = %q, want %q — the two paths must not disagree", sv.Status, "warning")
		}
	}
}

// TestSensorCapEnvOverrideWidens is the positive control: the override is
// honored (cap 2 admits two creates), so the 409 above is the cap and not a
// validation artifact.
func TestSensorCapEnvOverrideWidens(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "2")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	for i, name := range []string{"widening-1", "widening-2"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"`+name+`","target":"10.0.0.1"}`)))
		if rr.Code != http.StatusCreated {
			t.Fatalf("create %d of 2: %d %s", i+1, rr.Code, rr.Body.String())
		}
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"widening-3","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("third create: %d, want 409", rr.Code)
	}
}

// TestSensorCapConcurrentCreates pins that the cap is arbitrated inside
// the create ImmediateTx: two racing POSTs at cap-1 admit exactly one. A
// pre-tx check on the 2s-cached count lets both through, overrunning the
// cap. History: docs/DECISIONS.md → sensor-cap-in-tx
func TestSensorCapConcurrentCreates(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "2")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"race-seed","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("seed create: %d %s, want 201", rr.Code, rr.Body.String())
	}

	start := make(chan struct{})
	codes := make(chan int, 2)
	for _, name := range []string{"race-a", "race-b"} {
		go func() {
			<-start
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"`+name+`","target":"10.0.0.1"}`)))
			codes <- rr.Code
		}()
	}
	close(start)

	created, conflicts := 0, 0
	for range 2 {
		switch <-codes {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected status in racing creates (want one 201, one 409)")
		}
	}
	if created != 1 || conflicts != 1 {
		t.Fatalf("racing creates: %d created, %d conflicts; want exactly one each (cap overrun)", created, conflicts)
	}
	var n int
	if err := d.QueryRow("SELECT COUNT(*) FROM sensors WHERE state <> 'deleting'").Scan(&n); err != nil {
		t.Fatalf("final count: %v", err)
	}
	if n != 2 {
		t.Fatalf("final sensor count = %d, want 2 (cap)", n)
	}
}

// TestSensorCapDefault pins the default at the documented scale ceiling and
// the env parser's reject-invalid shape (garbage or zero falls back).
func TestSensorCapDefault(t *testing.T) {
	if defaultMaxSensors != 1000 {
		t.Errorf("defaultMaxSensors = %d, want 1000 (the documented scale ceiling)", defaultMaxSensors)
	}
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with no env = %d, want 1000", got)
	}
	t.Setenv("PULSEMON_MAX_SENSORS", "garbage")
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with garbage env = %d, want the 1000 default", got)
	}
	t.Setenv("PULSEMON_MAX_SENSORS", "0")
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with 0 env = %d, want the 1000 default", got)
	}
}
