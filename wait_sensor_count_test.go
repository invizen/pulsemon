// m2 (minor, 2026-11-28): waitSensorCount must NOT treat a missing
// "sensors" field as a legitimate 0. Old shape unmarshalled into `Sensors int`
// (absent → 0) so the error path was unreachable and sensorRestoreDecision(0, ...)
// rolled back a healthy release. Pin: absent sensors → ok=false; present → ok=true.

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func serveHealthz(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	// point PULSEMON_ADDR at the test server's listener
	addr := srv.Listener.Addr().String()
	t.Setenv("PULSEMON_ADDR", addr)
	// healthzHostPort path: addr contains ':', host=127.0.0.1
	return srv
}

func TestWaitSensorCountAbsentFieldRejected(t *testing.T) {
	serveHealthz(t, `{"status":"ok","version":"v9"}`)
	n, ok, detail := waitSensorCount(nil, 500*time.Millisecond)
	if ok {
		t.Errorf("absent sensors field must yield ok=false, got ok=true (count=%d, detail=%q)", n, detail)
	}
	if n != -1 {
		t.Errorf("count=%d, want -1 on reject", n)
	}
}

func TestWaitSensorCountPresentFieldAccepted(t *testing.T) {
	serveHealthz(t, `{"status":"ok","sensors":42}`)
	n, ok, _ := waitSensorCount(nil, 500*time.Millisecond)
	if !ok {
		t.Fatalf("present sensors field must yield ok=true")
	}
	if n != 42 {
		t.Errorf("count=%d, want 42", n)
	}
}

func TestWaitSensorCountZeroSensorsAccepted(t *testing.T) {
	serveHealthz(t, `{"status":"ok","sensors":0}`)
	n, ok, _ := waitSensorCount(nil, 500*time.Millisecond)
	if !ok {
		t.Fatalf("sensors:0 is a legitimate answer (healthy, no sensors)")
	}
	if n != 0 {
		t.Errorf("count=%d, want 0", n)
	}
}
