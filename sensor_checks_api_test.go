package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// HTTP checks + DNS sensor API surface: validation, persistence, and
// PATCH cross-field rules. History: docs/DECISIONS.md →
// http-status-content-checks, dns-sensor.

func newChecksTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)
	db.SetSetting("auth_bootstrapped", "1")
	return httpSrv
}

func postSensor(t *testing.T, baseURL, body string) (int, []byte) {
	t.Helper()
	resp, err := http.Post(baseURL+"/api/sensors", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/sensors: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestSensorAPIDNSCreate(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"zendns-a","target":"zendns","type":"dns",
		"dns_server":"192.168.1.7","dns_name":"example.com","dns_type":"A","dns_expected":"192.168.1.7"}`)
	if code != http.StatusCreated {
		t.Fatalf("valid dns sensor: want 201, got %d: %s", code, body)
	}
	var got Sensor
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Type != "dns" || got.DNSServer != "192.168.1.7" || got.DNSName != "example.com" ||
		got.DNSType != "A" || got.DNSExpected != "192.168.1.7" {
		t.Fatalf("dns fields not echoed: %+v", got)
	}

	bad := []string{
		`{"name":"d2","target":"x","type":"dns","dns_server":"192.168.1.7","dns_type":"A"}`,                            // missing dns_name
		`{"name":"d3","target":"x","type":"dns","dns_server":"zendns","dns_name":"example.com","dns_type":"A"}`,        // hostname server
		`{"name":"d4","target":"x","type":"dns","dns_server":"192.168.1.7","dns_name":"example.com","dns_type":"MX"}`,  // bad type
		`{"name":"d5","target":"x","type":"dns","dns_server":"192.168.1.7:0","dns_name":"example.com","dns_type":"A"}`, // bad port
		`{"name":"d6","target":"x","type":"dns","dns_server":"192.168.1.7","dns_name":"bad..name","dns_type":"A"}`,     // bad name
	}
	for _, b := range bad {
		if code, body := postSensor(t, srv.URL, b); code != http.StatusBadRequest {
			t.Errorf("invalid dns sensor %s: want 400, got %d: %s", b, code, body)
		}
	}
}

func TestSensorAPIHTTPChecksCreate(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"web","target":"https://example.com/health","type":"http",
		"expected_statuses":"200,204","body_contains":"ok","body_not_contains":"error"}`)
	if code != http.StatusCreated {
		t.Fatalf("valid http checks: want 201, got %d: %s", code, body)
	}
	var got Sensor
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.ExpectedStatuses != "200,204" || got.BodyContains != "ok" || got.BodyNotContains != "error" {
		t.Fatalf("http checks not echoed: %+v", got)
	}

	bad := []string{
		`{"name":"h2","target":"https://example.com","type":"http","expected_statuses":"abc"}`,
		`{"name":"h3","target":"https://example.com","type":"http","expected_statuses":"600"}`,
		`{"name":"h4","target":"10.0.0.1","type":"icmp","body_contains":"ok"}`,                  // checks on icmp
		`{"name":"h5","target":"https://example.com","type":"http","dns_server":"192.168.1.7"}`, // dns field on http
	}
	for _, b := range bad {
		if code, body := postSensor(t, srv.URL, b); code != http.StatusBadRequest {
			t.Errorf("invalid http checks %s: want 400, got %d: %s", b, code, body)
		}
	}
}

func TestSensorAPIChecksPatch(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"web","target":"https://example.com/health","type":"http"}`)
	if code != http.StatusCreated {
		t.Fatalf("seed sensor: want 201, got %d: %s", code, body)
	}
	var seeded Sensor
	if err := json.Unmarshal(body, &seeded); err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	patch := func(p string) (int, []byte) {
		req, err := http.NewRequest(http.MethodPatch, srv.URL+"/api/sensors/"+seeded.ID,
			strings.NewReader(p))
		if err != nil {
			t.Fatalf("build PATCH: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PATCH: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if code, body := patch(`{"expected_statuses":"200,204","body_contains":"ok"}`); code != http.StatusOK {
		t.Fatalf("PATCH checks: want 200, got %d: %s", code, body)
	}
	if code, body := patch(`{"dns_type":"A"}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH dns field on http sensor: want 400, got %d: %s", code, body)
	}
	// Switching type while stale checks are stored must 400 until cleared…
	if code, body := patch(`{"type":"tcp","target":"10.0.0.5:443"}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH type switch with stale checks: want 400, got %d: %s", code, body)
	}
	// …and clearing the checks in the same PATCH lands.
	if code, body := patch(`{"type":"tcp","target":"10.0.0.5:443","expected_statuses":"","body_contains":""}`); code != http.StatusOK {
		t.Fatalf("PATCH type switch clearing checks: want 200, got %d: %s", code, body)
	}
}

func TestSensorSpecDNSValidation(t *testing.T) {
	spec := sensorSpec{Name: "d", Target: "zendns", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "txt"}
	spec.applyDefaults()
	if err := spec.validate(); err != nil {
		t.Fatalf("valid dns spec: %v", err)
	}
	if spec.DNSType != "TXT" {
		t.Fatalf("dns_type should normalize to upper, got %q", spec.DNSType)
	}
}
