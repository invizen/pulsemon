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
