package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serveHealthzStatus is the serveHealthz shape (sensors_test.go) with an
// explicit status: the 3xx arm is the discriminator — CheckRedirect stops
// at the first hop, so the body still matches healthzPayloadOK while the
// status does not.
// History: docs/DECISIONS.md -> healthz-pollers-200-only
func serveHealthzStatus(t *testing.T, status int, body string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	// Same env pointer the serveHealthz harness uses: the pollers resolve
	// their targets through healthzHostPort -> PULSEMON_ADDR.
	t.Setenv("PULSEMON_ADDR", srv.Listener.Addr().String())
}

// TestWaitHealthyRejectsNon200WithHealthzPayload: a 302 whose body happens
// to match the healthz payload must not read as healthy — the old
// `StatusCode < 400` gate accepted it (a proxy redirect on the candidate
// port verified the update). The detail string is NOT asserted: lastErr
// carries the LAST target's error (a :443 dial/listener result on every
// box), not the httptest target's, so the status contract is the ok flag.
func TestWaitHealthyRejectsNon200WithHealthzPayload(t *testing.T) {
	serveHealthzStatus(t, http.StatusFound, `{"status":"ok","sensors":7}`)
	ok, _ := waitHealthyWithTimeout(nil, 300*time.Millisecond)
	if ok {
		t.Errorf("302 + valid healthz payload must not read as healthy")
	}
}

// TestWaitSensorCountRejectsNon200WithHealthzPayload: same gate in the
// count poller.
func TestWaitSensorCountRejectsNon200WithHealthzPayload(t *testing.T) {
	serveHealthzStatus(t, http.StatusFound, `{"status":"ok","sensors":7}`)
	n, ok, _ := waitSensorCount(nil, 300*time.Millisecond)
	if ok || n != -1 {
		t.Errorf("302 + valid payload: count=%d ok=%v, want -1/false", n, ok)
	}
}

// TestWaitSensorCountOmitsBodyFromSensorsFieldError: a payload that passes
// healthzPayloadOK but fails the sensors unmarshal (a string value) must
// reject AND the error must not carry the body — up to 4 KiB of it would
// land in the error log and the CLI. The no-dump half is a SOURCE pin:
// the detail string can never carry the message on any box (lastErr is
// overwritten by the last target's error — a :443 answer here, a refused
// dial on CI), so the observable property lives in the source, not the
// return value.
func TestWaitSensorCountOmitsBodyFromSensorsFieldError(t *testing.T) {
	pad := strings.Repeat("x", 3900)
	serveHealthzStatus(t, http.StatusOK, `{"status":"ok","sensors":"`+pad+`"}`)
	n, ok, _ := waitSensorCount(nil, 300*time.Millisecond)
	if ok || n != -1 {
		t.Fatalf("string sensors must reject: count=%d ok=%v", n, ok)
	}
	src := stripGoComments(readSource(t, "update_install.go"))
	body, found := funcBody(src, "waitSensorCount")
	if !found {
		t.Fatal("waitSensorCount not found in update_install.go")
	}
	if !strings.Contains(body, `errors.New("pulsemon healthz payload without a sensors field")`) {
		t.Error("the sensors-field error must be the fixed message (no body interpolation)")
	}
	if strings.Contains(body, "sensors field: %s") {
		t.Error("the sensors-field error must not interpolate the response body")
	}
}

// Positive control: a 200 with a sensors count still reads healthy — the
// 200-only gate must not over-refuse.
func TestWaitSensorCountAccepts200WithSensors(t *testing.T) {
	serveHealthzStatus(t, http.StatusOK, `{"status":"ok","sensors":3}`)
	n, ok, _ := waitSensorCount(nil, 300*time.Millisecond)
	if !ok || n != 3 {
		t.Errorf("200 + sensors:3 must read healthy: count=%d ok=%v", n, ok)
	}
}
