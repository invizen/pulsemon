// m4 regression pins: an unknown probe type must be REJECTED at write time,
// never silently coerced to icmp. The old normalizeProbeType default arm
// made sensorSpec.validateCrossField's unknown-type rejection unreachable
// from the API: {"type":"https"} created an ICMP sensor and probed an
// unvalidated target as if it were pinged.
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// newSensorTypeServer boots the real server with auth disabled (bootstrapped
// install, zero users — the same setup TestRequestBodyBounded uses).
func newSensorTypeServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)
	db.SetSetting("auth_bootstrapped", "1")
	return httpSrv, db
}

func TestNormalizeProbeTypePassesThroughUnknown(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", "icmp"},    // omitted field: the old-dashboard default
		{"   ", "icmp"}, // whitespace-only
		{"http", "http"},
		{"HTTP", "http"},
		{" Http ", "http"},
		{"tcp", "tcp"},
		{"TCP", "tcp"},
		{"icmp", "icmp"},
		{"ICMP", "icmp"},
		{"https", "https"}, // unknown: passes through → validateCrossField rejects
		{"udp", "udp"},     // unknown
		{"icmp2", "icmp2"}, // unknown, icmp-ish prefix
	} {
		if got := normalizeProbeType(c.in); got != c.want {
			t.Errorf("normalizeProbeType(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPostSensorRejectsUnknownProbeType(t *testing.T) {
	httpSrv, db := newSensorTypeServer(t)
	// The defect shape: "https" with an ICMP-VALID target. Old behavior:
	// coerced to icmp → 201 + an ICMP sensor probing an unvalidated target.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"typo-sensor","target":"example.com","type":"https"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST type=https = %d, want 400 — an unknown probe type must be rejected, not coerced to icmp", resp.StatusCode)
	}
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if !strings.Contains(out.Error, "unknown sensor type") {
		t.Errorf("400 error = %q, want the unknown-sensor-type message", out.Error)
	}
	if n, err := db.SensorCount(); err != nil || n != 0 {
		t.Errorf("sensor count after a rejected POST = %d (%v), want 0 — the rejected sensor must not be created", n, err)
	}
}

func TestPostSensorAcceptsKnownAndOmittedProbeType(t *testing.T) {
	httpSrv, db := newSensorTypeServer(t)
	// Positive controls: known types still create, and an omitted type
	// (old dashboard) still defaults to icmp.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"tcp-sensor","target":"10.0.0.5:5432","type":"tcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var tcpSensor Sensor
	jsonDecode(t, resp, &tcpSensor)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || tcpSensor.Type != "tcp" {
		t.Fatalf("POST type=tcp = %d type=%q, want 201 tcp", resp.StatusCode, tcpSensor.Type)
	}

	resp, err = http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"icmp-sensor","target":"10.0.0.6"}`))
	if err != nil {
		t.Fatal(err)
	}
	var icmpSensor Sensor
	jsonDecode(t, resp, &icmpSensor)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || icmpSensor.Type != "icmp" {
		t.Fatalf("POST with no type = %d type=%q, want 201 icmp (old-dashboard default)", resp.StatusCode, icmpSensor.Type)
	}
	if n, _ := db.SensorCount(); n != 2 {
		t.Errorf("sensor count = %d, want 2", n)
	}
}

func TestPatchSensorRejectsUnknownProbeType(t *testing.T) {
	httpSrv, _ := newSensorTypeServer(t)
	// Seed an icmp sensor (target valid for icmp).
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"ping-me","target":"example.com","type":"icmp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var seeded Sensor
	jsonDecode(t, resp, &seeded)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed POST = %d, want 201", resp.StatusCode)
	}

	// PATCH type=https: the old behavior coerced to icmp → 200 with the
	// type unchanged — the client's "https" was dropped silently.
	req, err := http.NewRequest(http.MethodPatch, httpSrv.URL+"/api/sensors/"+seeded.ID,
		strings.NewReader(`{"type":"https"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH type=https = %d, want 400 — an unknown probe type must be rejected, not silently coerced", resp.StatusCode)
	}
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if !strings.Contains(out.Error, "unknown sensor type") {
		t.Errorf("400 error = %q, want the unknown-sensor-type message", out.Error)
	}

	// The stored type is unchanged.
	resp, err = http.Get(httpSrv.URL + "/api/sensors/" + seeded.ID)
	if err != nil {
		t.Fatal(err)
	}
	var current Sensor
	jsonDecode(t, resp, &current)
	resp.Body.Close()
	if current.Type != "icmp" {
		t.Errorf("stored type = %q, want icmp (the rejected PATCH must not change it)", current.Type)
	}
}
