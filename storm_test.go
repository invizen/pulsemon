package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"strings"
	"sync"
	"testing"
	"time"
)

// sameCert reports whether two loaded certs carry identical leaf DER.
func sameCert(a, b *tls.Certificate) bool { return bytes.Equal(a.Leaf.Raw, b.Leaf.Raw) }

// withStormBudget runs fn with the storm budget shrunk to (budget, window),
// restoring the originals afterwards.
func withStormBudget(t *testing.T, budget int, window time.Duration, fn func()) {
	t.Helper()
	oldBudget, oldWindow := stormBudget, stormWindow
	stormBudget, stormWindow = budget, window
	defer func() { stormBudget, stormWindow = oldBudget, oldWindow }()
	fn()
}

// newStormTestWorker builds a worker with a google_chat provider pointing at
// a capture server; bodies (the "text" field) are returned via the closure.
func newStormTestWorker(t *testing.T) (*ProbeWorker, *store.Store, func() []string, func()) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	var (
		mu     sync.Mutex
		bodies []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b["text"])
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	_ = db.SetSetting("google_chat_url", srv.URL)
	// The provider is set AFTER NewProbeWorker (which loaded the snapshot
	// with no providers), so reload the snapshot to pick it up — the same
	// swap the production PUT /api/settings path does.
	pw.reloadAlertSettings()
	get := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(bodies))
		copy(out, bodies)
		return out
	}
	cleanup := func() {
		pw.StopAlerts()
		srv.Close()
	}
	return pw, db, get, cleanup
}

func insertStormSensor(t *testing.T, db *store.Store, id string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 2, 5, 'active', 'up', ?)`, id, id, now); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
}

// TestStormCoalescing: 5 simultaneous error alerts with a budget of 3 must
// produce exactly 3 individual alerts + ONE coalesced summary carrying the
// 2 suppressed sensors — 4 deliveries total, not 5.
func TestStormCoalescing(t *testing.T) {
	withStormBudget(t, 3, 200*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			for i := 0; i < 5; i++ {
				insertStormSensor(t, db, fmt.Sprintf("s%d", i))
			}
			for i := 0; i < 5; i++ {
				i := i
				pw.launchAlert(func() {
					pw.sendAlert(fmt.Sprintf("s%d", i), fmt.Sprintf("s%d", i), "127.0.0.1", "up", "error", 0)
				})
			}
			// Mirror the engine: the probe loop writes the new status to the DB
			// BEFORE launching the alert (probe.go: DB UPDATE → launchAlert).
			// The storm flush filters its queue on that column.
			for i := 0; i < 5; i++ {
				if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = ?`, fmt.Sprintf("s%d", i)); err != nil {
					t.Fatalf("set s%d error: %v", i, err)
				}
			}
			// Wait for the coalesced summary: the flush fires at window end,
			// AFTER the individual deliveries have drained alertWG, so
			// DrainAlerts alone returns before it (and racing it is what the
			// race detector flags). Poll for 3 individual + 1 summary.
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 4 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var individual, summaries int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					summaries++
					summaryBody = b
				} else {
					individual++
				}
			}
			if individual != 3 {
				t.Errorf("individual alerts = %d, want 3 (budget)", individual)
			}
			if summaries != 1 {
				t.Fatalf("storm summaries = %d, want exactly 1", summaries)
			}
			if !strings.Contains(summaryBody, "2 sensors changed state") {
				t.Errorf("summary should name 2 suppressed sensors, got:\n%s", summaryBody)
			}
			// Every sensor appears exactly once across individual + summary.
			for i := 0; i < 5; i++ {
				id := fmt.Sprintf("s%d", i)
				n := 0
				for _, b := range bodies {
					if strings.Contains(b, "*Sensor*: "+id) || strings.Contains(b, id+": up → error") {
						n++
					}
				}
				if n != 1 {
					t.Errorf("sensor %s appears %d times, want exactly 1", id, n)
				}
			}
		})
	})
}

// TestRecoveryStormCoalescingOverBudget: recoveries
// ride their OWN storm budget, symmetric with the down direction — at
// recovery budget 0 the operator hears ONE coalesced "recovery storm"
// summary, not N individual cards fanning out N×providers concurrent
// deliveries. (Always admitting recoveries would let a 500-1,000-sensor mass
// recovery bypass coalescing entirely.)
func TestRecoveryStormCoalescingOverBudget(t *testing.T) {
	withRecoveryStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "r0")
			insertStormSensor(t, db, "r1")
			// Mirror the engine: the probe loop stamps the new status in
			// the DB before the alert fires — the flush filter reads it.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id IN ('r0','r1')`); err != nil {
				t.Fatalf("set r0/r1 up: %v", err)
			}
			pw.launchAlert(func() { pw.sendAlert("r0", "r0", "127.0.0.1", "error", "up", 0) })
			pw.launchAlert(func() { pw.sendAlert("r1", "r1", "127.0.0.1", "error", "up", 0) })
			// The flush lands at window end, AFTER alertWG drains — poll
			// (same shape as TestStormCoalescing).
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 1 {
				t.Fatalf("deliveries at recovery budget 0 = %d, want 1 (the coalesced summary)", len(bodies))
			}
			b := bodies[0]
			if !strings.Contains(b, "recovery storm") {
				t.Fatalf("delivery must be a recovery storm summary:\n%s", b)
			}
			if !strings.Contains(b, "2 sensors recovered") {
				t.Errorf("summary must count 2 recovered sensors:\n%s", b)
			}
			for _, id := range []string{"r0", "r1"} {
				if !strings.Contains(b, id+": error → up") {
					t.Errorf("summary missing %s:\n%s", id, b)
				}
			}
		})
	})
}

// TestStormFlushDropsRecovered: a suppressed sensor that recovers before the
// flush must not appear in the summary (it would contradict the recovery
// alert it raced).
func TestStormFlushDropsRecovered(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "a0")
			insertStormSensor(t, db, "a1")
			pw.launchAlert(func() { pw.sendAlert("a0", "a0", "127.0.0.1", "up", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("a1", "a1", "127.0.0.1", "up", "error", 0) })
			// Mirror the engine's DB write (see TestStormCoalescing).
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('a0','a1')`); err != nil {
				t.Fatalf("set a0/a1 error: %v", err)
			}

			// Wait until BOTH are in the suppressed queue. Budget is 0, not 1:
			// with a budget of 1 the FIRST alert is admitted individually and
			// only the second is queued, so WHICH one ends up queued is a coin
			// flip between the two concurrent launchAlert goroutines — and the
			// assertions below (summary has a0, not a1) only hold when a0 is
			// the queued one. When the race went the other way (a0 admitted,
			// a1 queued), a1 recovered → dropped → empty queue → no summary
			// ("summaries = 0, want 1"): the flake. Budget 0 queues BOTH
			// deterministically (no admission), so the recovered-sensor drop is
			// tested against a guaranteed non-empty summary.
			deadline := time.Now().Add(3 * time.Second)
			for {
				pw.stormMu.Lock()
				n := len(pw.stormQueue)
				pw.stormMu.Unlock()
				if n >= 2 || time.Now().After(deadline) {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			// a1 recovers before the window elapses.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'a1'`); err != nil {
				t.Fatalf("mark a1 up: %v", err)
			}
			// Poll for the summary (same reason as TestStormCoalescing: the
			// flush lands after alertWG has drained).
			var bodies []string
			deadline = time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				hasSummary := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						hasSummary = true
					}
				}
				if hasSummary || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var summaries []string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					summaries = append(summaries, b)
				}
			}
			if len(summaries) != 1 {
				t.Fatalf("summaries = %d, want 1", len(summaries))
			}
			s := summaries[0]
			if !strings.Contains(s, "a0: up → error") {
				t.Errorf("summary missing the still-down sensor a0:\n%s", s)
			}
			if strings.Contains(s, "a1:") {
				t.Errorf("summary includes recovered sensor a1:\n%s", s)
			}
		})
	})
}

// TestPartialRecoveryStormCoalescing: a partial
// recovery (error -> warning) is a recovery — it rides the recovery storm
// budget exactly like error -> up. At recovery budget 0 it is coalesced
// into the "recovery storm" summary; the line shows "error → warning"
// verbatim so the partial nature is not lost.
func TestPartialRecoveryStormCoalescing(t *testing.T) {
	withRecoveryStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "p0")
			if _, err := db.Exec(`UPDATE sensors SET status = 'warning' WHERE id = 'p0'`); err != nil {
				t.Fatalf("set p0 warning: %v", err)
			}
			pw.launchAlert(func() { pw.sendAlert("p0", "p0", "127.0.0.1", "error", "warning", 0) })
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 1 {
				t.Fatalf("partial recovery at recovery budget 0: deliveries = %d, want 1 (the coalesced summary)", len(bodies))
			}
			b := bodies[0]
			if !strings.Contains(b, "recovery storm") {
				t.Fatalf("delivery must be a recovery storm summary:\n%s", b)
			}
			if !strings.Contains(b, "p0: error → warning") {
				t.Errorf("summary must show the partial transition verbatim:\n%s", b)
			}
		})
	})
}

// TestStormFlushDedupesPerSensor: a sensor that flapped
// twice inside one storm window (up -> error, then warning -> error) leaves
// TWO entries in the queue. The summary must carry only the LATEST
// transition per sensor — the older line is stale by definition — with the
// header counting sensors, not transitions.
func TestStormFlushDedupesPerSensor(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "f0")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'f0'`); err != nil {
				t.Fatalf("set f0 error: %v", err)
			}
			pw.mu.Lock()
			pw.sensors["f0"] = &ProbeState{id: "f0", lastStatus: "error"}
			pw.mu.Unlock()
			pw.stormMu.Lock()
			pw.stormQueue = append(pw.stormQueue,
				stormEntry{id: "f0", name: "f0", target: "127.0.0.1", oldState: "up", state: "error"},
				stormEntry{id: "f0", name: "f0", target: "127.0.0.1", oldState: "warning", state: "error"},
			)
			pw.stormMu.Unlock()
			pw.stormMu.Lock()
			armedAt := pw.stormWindowStart
			pw.stormMu.Unlock()
			pw.flushStorm(stormDirOutage, armedAt)
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				done := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						done = true
					}
				}
				if done || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var s string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					s = b
				}
			}
			if !strings.Contains(s, "f0: warning → error") {
				t.Errorf("summary must keep the latest transition:\\n%s", s)
			}
			if strings.Contains(s, "f0: up → error") {
				t.Errorf("summary must drop the superseded transition:\\n%s", s)
			}
			if !strings.Contains(s, "1 sensors changed state") {
				t.Errorf("header must count 1 sensor, not 2 transitions:\\n%s", s)
			}
		})
	})
}

// TestStormFlushUsesInMemoryStatus: flushStorm filters
// recovered sensors by their CURRENT status. During a real storm the sensors
// are actively probed, so the in-memory lastStatus is the freshest source —
// reading it (currentStatus) avoids one SQLite round-trip per queued entry
// and beats a DB row a tick behind. A sensor that is 'up' in memory but
// still 'error' in the DB must be DROPPED; one that is 'error' in both must
// be KEPT.
func TestStormFlushUsesInMemoryStatus(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			// Both a0 and a1 are 'error' in the DB (the storm that queued
			// them). a0 has since recovered IN MEMORY (lastStatus 'up');
			// a1 is still down in memory too.
			insertStormSensor(t, db, "a0")
			insertStormSensor(t, db, "a1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('a0','a1')`); err != nil {
				t.Fatalf("set a0/a1 error: %v", err)
			}
			pw.mu.Lock()
			pw.sensors["a0"] = &ProbeState{id: "a0", lastStatus: "up"}    // recovered in memory
			pw.sensors["a1"] = &ProbeState{id: "a1", lastStatus: "error"} // still down
			pw.mu.Unlock()
			pw.stormMu.Lock()
			pw.stormQueue = append(pw.stormQueue,
				stormEntry{id: "a0", name: "a0", target: "127.0.0.1", oldState: "up", state: "error"},
				stormEntry{id: "a1", name: "a1", target: "127.0.0.1", oldState: "up", state: "error"},
			)
			pw.stormMu.Unlock()
			pw.stormMu.Lock()
			armedAt := pw.stormWindowStart
			pw.stormMu.Unlock()
			pw.flushStorm(stormDirOutage, armedAt)
			// a1 is kept, so a summary is delivered; poll for it.
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				done := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						done = true
					}
				}
				if done || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var s string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					s = b
				}
			}
			if !strings.Contains(s, "a1") {
				t.Errorf("summary must keep a1 (still down):\n%s", s)
			}
			if strings.Contains(s, "a0") {
				t.Errorf("summary must drop a0 (recovered in memory):\n%s", s)
			}
		})
	})
}

// TestStormSummaryDropsRecoveredBeforePost: the flush-time
// filter (TestStormFlushDropsRecovered) only catches recoveries that happen
// BEFORE flushStorm runs. This covers the other half of the window: a sensor
// that the flush filter KEEPT (it was "error" at flush time) but that
// recovers AFTER the filter, before the async post. The summary bypasses the
// per-sensor ordering gate, so the recovery alert (ordered on that gate) can
// land first — then the summary lists the sensor as "error", contradicting
// the recovery. deliverStormSummary must re-check each entry's status and
// drop the recovered ones before building the body.
func TestStormSummaryDropsRecoveredBeforePost(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		// r10 is in the storm queue (errored at flush time). The flush filter
		// ran and kept it (it was "error" then). It has since recovered: the
		// in-memory lastStatus is "up" and the DB row agrees.
		insertStormSensor(t, db, "r10")
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'r10'`); err != nil {
			t.Fatalf("set r10 up: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["r10"] = &ProbeState{id: "r10", lastStatus: "up"}
		pw.mu.Unlock()
		// Deliver the summary with r10 (now "up") — exactly what flushStorm
		// hands to launchAlert after its filter keeps r10. deliverStormSummary
		// is synchronous here (no launchAlert), so the post is done by the
		// time it returns.
		pw.deliverStormSummary([]stormEntry{{id: "r10", name: "r10", target: "127.0.0.1", oldState: "up", state: "error"}}, stormDirOutage, false)
		bodies := getBodies()
		for _, b := range bodies {
			if strings.Contains(b, "r10") {
				t.Errorf("summary lists recovered sensor r10 (lands after its recovery alert):\n%s", b)
			}
		}
		// A summary whose entries all recovered before the post is not sent.
		if len(bodies) != 0 {
			t.Errorf("deliveries = %d, want 0 (every entry recovered before the post)", len(bodies))
		}
	})
}

// --- m10: TLS cert hot reload ---

// writeTestCertPEM writes a fresh self-signed ECDSA pair to (certPath,
// keyPath). Each call produces a distinct key/cert.
func writeTestCertPEM(t *testing.T, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pulsemon-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

// TestHotReloadCert pins the hot-reload contract: the served pair follows the files
// (a renewal takes effect at the next handshake, no restart), and a broken
// reload keeps the last good pair instead of failing handshakes.
func TestHotReloadCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	c1, err := get(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Renew: new pair, explicitly bumped mtime (no reliance on FS
	// timestamp granularity).
	writeTestCertPEM(t, certPath, keyPath)
	future := time.Now().Add(time.Second)
	if err := os.Chtimes(certPath, time.Time{}, future); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c2, err := get(nil)
	if err != nil {
		t.Fatalf("reload after renewal: %v", err)
	}
	if sameCert(c1, c2) {
		t.Fatal("renewal did not take effect — the old pair is still served")
	}

	// Second call with unchanged files: same pair, no reload churn.
	c2b, err := get(nil)
	if err != nil {
		t.Fatalf("cached call: %v", err)
	}
	if !sameCert(c2, c2b) {
		t.Fatal("unchanged files must serve the cached pair")
	}

	// Corrupt the cert: the reload fails, but the LAST GOOD pair is kept
	// (handshakes keep working until the file is repaired).
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c3, err := get(nil)
	if err != nil {
		t.Fatalf("corrupt reload must keep the last good pair, got error: %v", err)
	}
	if !sameCert(c3, c2) {
		t.Fatal("corrupt reload changed the served pair")
	}

	// Repair: the next handshake picks up the good pair again.
	writeTestCertPEM(t, certPath, keyPath)
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(3*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c4, err := get(nil)
	if err != nil {
		t.Fatalf("reload after repair: %v", err)
	}
	if sameCert(c4, c2) {
		t.Fatal("repair did not take effect — the old pair is still served")
	}
}

// logWriter is an io.Writer that hands each non-empty line to a callback.
type logWriter struct {
	add func(string)
}

func (w *logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		if line != "" {
			w.add(line)
		}
	}
	return len(p), nil
}

// TestHotReloadCertNoRespinWhileBroken: a failed reload
// must NOT re-parse + re-log on every handshake for as long as the files stay
// broken. Leaving certMT/keyMT unset on failure would make
// every handshake see the changed mtime, re-run tls.LoadX509KeyPair, and log — a
// log-spam + CPU cost on a busy TLS server. Recording the (broken)
// mtimes on failure retries the reload only when a file's mtime changes
// again. Each failed reload logs exactly one line, so the log count is a
// direct count of re-parse attempts.
func TestHotReloadCertNoRespinWhileBroken(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	if _, err := get(nil); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Capture log output (mutex-guarded: safe if any goroutine logs).
	var (
		lcMu    sync.Mutex
		lcLines []string
	)
	lcWriter := &logWriter{add: func(line string) {
		lcMu.Lock()
		lcLines = append(lcLines, line)
		lcMu.Unlock()
	}}
	oldOut := log.Writer()
	log.SetOutput(lcWriter)
	defer log.SetOutput(oldOut)
	failLines := func() int {
		lcMu.Lock()
		defer lcMu.Unlock()
		n := 0
		for _, line := range lcLines {
			if strings.Contains(line, "tls: cert reload from") {
				n++
			}
		}
		return n
	}
	clearLines := func() {
		lcMu.Lock()
		lcLines = nil
		lcMu.Unlock()
	}

	// Corrupt the cert and bump its mtime so the reload is triggered.
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}

	// First broken handshake: reload attempted, fails, keeps the last good
	// pair, logs exactly ONCE.
	if _, err := get(nil); err != nil {
		t.Fatalf("broken reload must keep the last good pair: %v", err)
	}
	if n := failLines(); n != 1 {
		t.Fatalf("first broken handshake logged %d reload-failure lines, want 1", n)
	}
	clearLines()

	// Repeated handshakes, files STILL broken (same mtime): no re-parse, no
	// re-log. A missing mtime record would make each of these log again.
	for i := 0; i < 5; i++ {
		if _, err := get(nil); err != nil {
			t.Fatalf("broken handshake %d must keep the last good pair: %v", i, err)
		}
	}
	if n := failLines(); n != 0 {
		t.Fatalf("5 unchanged-broken handshakes logged %d reload-failure lines, want 0 (no respin while the files are unchanged)", n)
	}

	// Repair (new pair, bumped mtime): the reload is retried and succeeds —
	// no failure log.
	writeTestCertPEM(t, certPath, keyPath)
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	if _, err := get(nil); err != nil {
		t.Fatalf("repair reload: %v", err)
	}
	if n := failLines(); n != 0 {
		t.Fatalf("repair handshake logged %d reload-failure lines, want 0 (reload succeeded)", n)
	}
}

// TestStormSummaryMarkdownEscapesAsterisks: stormSummaryMarkdown wraps
// each line in *…*. * is
// legal in sensor names (validSensorName only blocks quotes/angles/backticks/
// controls), so a raw * in a NAME renders as literal formatting in Google
// Chat / Discord — the name must be backslash-escaped. The target's markup
// characters (including *) are percent-encoded (alertDisplayTarget, m10):
// a stray * in the target could pair with the line's own emphasis markers
// or with another entry's *, and %2A keeps the URL valid and clickable —
// the old n4 "verbatim" rule was about mdEscape's BACKSLASHES, which
// corrupt the link; percent-encoding does not (deliberate pin update,
// DECISIONS → m10-target-markup-caps). The emphasis markers (format
// string, not data) stay intact.
func TestStormSummaryMarkdownEscapesAsterisks(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "nas*01", target: "https://nas.lan/x*y", oldState: "up", state: "error"},
	}
	md := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	// Name's * is escaped; the target's * is percent-encoded (clickable).
	want := "*nas\\*01: up → error (https://nas.lan/x%2Ay)*"
	if !strings.Contains(md, want) {
		t.Fatalf("markdown line wrong (name escaped, target markup-encoded):\n%s\nwant line %q", md, want)
	}
	if !strings.Contains(md, "*pulsemon: alert storm — 1 sensors changed state (coalesced to limit alert noise)*") {
		t.Fatalf("header emphasis lost: %q", md)
	}
}

// TestStormSummaryMentionNeutralizationScopedToMarkdown:
// discordMentionSafe injects an invisible \u200b into @everyone/@here to
// defuse Discord mass-mentions. That neutralization belongs ONLY to the
// Discord/Google Chat Markdown path — the Telegram (HTML) and SMTP (plain)
// summaries must carry the sensor name verbatim, or the invisible char
// corrupts email copy-paste and renders as tofu in non-UTF-8 readers.
func TestStormSummaryMentionNeutralizationScopedToMarkdown(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "@everyone", target: "10.0.0.1", oldState: "up", state: "error"},
	}
	const zwsp = "\u200b"
	// Markdown (Discord/Google Chat): the mention IS neutralized.
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); !strings.Contains(md, zwsp) {
		t.Errorf("markdown summary must neutralize the mention (want %q present): %q", zwsp, md)
	}
	// Plain (SMTP) and HTML (Telegram): the mention is NOT neutralized.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, zwsp) {
		t.Errorf("SMTP plain summary must not carry the zero-width space: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, zwsp) {
		t.Errorf("Telegram HTML summary must not carry the zero-width space: %q", h)
	}
	// The plain summary carries the sensor name verbatim.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); !strings.Contains(p, "@everyone") {
		t.Errorf("SMTP plain summary must carry the sensor name verbatim: %q", p)
	}
}

// TestStormSummaryMarkdownTargetMentionNeutralized:
// the storm summary goes to Discord (case "discord" in
// deliverStormSummary). The payload's allowed_mentions.parse = [] covers
// compliant clients, but the codebase neutralizes mention tokens in the
// Markdown text for bridges/clients that ignore the field — the per-sensor
// discordCard/discordCardRe do this for the name AND the target. The
// summary's target would slip past: a target path like
// https://example.com/@everyone would mass-ping the channel. The target
// stays verbatim w.r.t. mdEscape (n4) and the non-Markdown paths are
// untouched — only the mention tokens are neutralized.
func TestStormSummaryMarkdownTargetMentionNeutralized(t *testing.T) {
	const zwsp = "\u200b"
	entries := []stormEntry{
		{id: "a", name: "nas", target: "https://example.com/@everyone", oldState: "up", state: "error"},
		{id: "b", name: "cam", target: "https://user:pass@nas.lan/@here", oldState: "up", state: "error"},
	}
	md := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	// The target path's @everyone is neutralized (ZWSP right after the @).
	if !strings.Contains(md, "https://example.com/@"+zwsp+"everyone") {
		t.Errorf("storm markdown must neutralize the target's @everyone: %q", md)
	}
	// No RAW mention token remains anywhere in the markdown.
	if strings.Contains(md, "@everyone") || strings.Contains(md, "@here") {
		t.Errorf("storm markdown must not carry a raw mention token: %q", md)
	}
	// Credentials are still stripped (F22) and the rest of the URL verbatim.
	if !strings.Contains(md, "https://nas.lan/@"+zwsp+"here") {
		t.Errorf("target credentials must be stripped, mention neutralized: %q", md)
	}
	// Non-Markdown paths are untouched (no ZWSP — email/Telegram stay clean).
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, zwsp) {
		t.Errorf("SMTP plain summary must not carry the zero-width space: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, zwsp) {
		t.Errorf("Telegram HTML summary must not carry the zero-width space: %q", h)
	}
}

// TestMarkdownEscapesEmphasisChars: sensor names may legally contain
// * _ ~ (underscores are common in
// service names), and a raw one in the Discord / Google Chat Markdown
// renders as italic/strikethrough — db_primary_01 would show "primary" in
// italics with the underscores stripped. So the NAME must be
// backslash-escaped in every Markdown builder. The TARGET, however, is a
// URL/hostname whose path may contain _ and ~; it must stay VERBATIM
// (no backslashes) so it renders and auto-links cleanly — escaping those
// chars injected visible backslashes into the URL and broke the link (n4).
// The Telegram (HTML) and SMTP (plain) paths carry both verbatim.
func TestMarkdownEscapesEmphasisChars(t *testing.T) {
	name := "db_primary_01"
	target := "https://nas.lan/api_v1/health~check"
	entries := []stormEntry{{id: "a", name: name, target: target, oldState: "up", state: "error"}}

	// Google Chat card + re-alert (cardFor / cardForRe): name escaped,
	// target verbatim.
	if gc := cardFor("up", "error", name, target, 0); !strings.Contains(gc, "db\\_primary\\_01") || !strings.Contains(gc, "api_v1/health~check") || strings.Contains(gc, "api\\_v1") || strings.Contains(gc, "health\\~check") {
		t.Errorf("google_chat card must escape the name's _ but keep the target verbatim: %q", gc)
	}
	if gc := cardForRe("error", name, target, 0); !strings.Contains(gc, "db\\_primary\\_01") || !strings.Contains(gc, "api_v1/health~check") {
		t.Errorf("google_chat re-alert card must escape the name's _ but keep the target verbatim: %q", gc)
	}
	// Discord card + re-alert (discordCard / discordCardRe).
	if dc := discordCard("up", "error", name, target, 0); !strings.Contains(dc, "db\\_primary\\_01") || !strings.Contains(dc, "api_v1/health~check") {
		t.Errorf("discord card must escape the name's _ but keep the target verbatim: %q", dc)
	}
	if dc := discordCardRe("error", name, target, 0); !strings.Contains(dc, "db\\_primary\\_01") || !strings.Contains(dc, "api_v1/health~check") {
		t.Errorf("discord re-alert card must escape the name's _ but keep the target verbatim: %q", dc)
	}
	// Storm summary (Markdown).
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); !strings.Contains(md, "db\\_primary\\_01") || !strings.Contains(md, "api_v1/health~check") {
		t.Errorf("storm markdown must escape the name's _ but keep the target verbatim: %q", md)
	}
	// The non-Markdown paths must NOT carry backslash escapes.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, "\\") {
		t.Errorf("SMTP plain summary must not carry backslash escapes: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, "\\") {
		t.Errorf("Telegram HTML summary must not carry backslash escapes: %q", h)
	}
}

// TestMarkdownEscapesLinkBrackets: validSensorName
// permits [ ] ( ), so a sensor named "[click here](https://evil.example)"
// is legal input. In Discord/Google Chat Markdown, [text](url) renders as a
// masked hyperlink — the brackets are what make it a link, so mdEscape must
// escape them. The parens stay unescaped (no link syntax can form without
// the brackets), and the URL in the name stays verbatim (same n4 rule).
func TestMarkdownEscapesLinkBrackets(t *testing.T) {
	name := "[click here](https://evil.example)"
	target := "https://nas.lan/health"
	entries := []stormEntry{{id: "a", name: name, target: target, oldState: "up", state: "error"}}

	wantEscaped := `\[click here\](https://evil.example)`
	if gc := cardFor("up", "error", name, target, 0); !strings.Contains(gc, wantEscaped) {
		t.Errorf("google_chat card must escape the name's link brackets: %q", gc)
	}
	if dc := discordCard("up", "error", name, target, 0); !strings.Contains(dc, wantEscaped) {
		t.Errorf("discord card must escape the name's link brackets: %q", dc)
	}
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); !strings.Contains(md, wantEscaped) {
		t.Errorf("storm markdown must escape the name's link brackets: %q", md)
	}
	// The non-Markdown paths must NOT carry backslash escapes.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, "\\") {
		t.Errorf("SMTP plain summary must not carry backslash escapes: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, "\\") {
		t.Errorf("Telegram HTML summary must not carry backslash escapes: %q", h)
	}
}

// TestMDEscapeEscapesAllMetachars pins mdEscape's exact contract: all six
// metacharacters validSensorName permits (* _ ~ ` [ ]) are backslash-escaped,
// and nothing else is. This is the direct unit pin for the mdEscape
// replacement table — the card-builder tests
// (TestMarkdownEscapesEmphasisChars / TestMarkdownEscapesLinkBrackets)
// only exercise a subset (_ [ ])
// indirectly, so this nails the full replacement table.
func TestMDEscapeEscapesAllMetachars(t *testing.T) {
	cases := map[string]string{
		"a*b": "a\\*b",
		"a_b": "a\\_b",
		"a~b": "a\\~b",
		"a`b": "a\\`b",
		"a[b": "a\\[b",
		"a]b": "a\\]b",
		// All six at once, in a single name.
		"*_~`[]": "\\*\\_\\~\\`\\[\\]",
		// A name with no metachars is untouched (no stray backslashes).
		"plain-host": "plain-host",
		// Parens stay unescaped: no link syntax can form without the
		// brackets (the documented escaping decision).
		"a(b)": "a(b)",
	}
	for in, want := range cases {
		if got := mdEscape(in); got != want {
			t.Errorf("mdEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDiscordMentionSafeKeepsAtSign: the
// neutralization inserts a zero-width space AFTER the @ (breaking Discord's
// mention token) while KEEPING the @ visible. The old code replaced the @
// entirely, so a sensor named "@everyone" rendered as "‌everyone" (no @) in
// the card.
func TestDiscordMentionSafeKeepsAtSign(t *testing.T) {
	const zwsp = "\u200b"
	if got := discordMentionSafe("@everyone"); got != "@"+zwsp+"everyone" {
		t.Errorf("discordMentionSafe(@everyone) = %q, want %q (keep the @, ZWSP after it)", got, "@"+zwsp+"everyone")
	}
	if got := discordMentionSafe("@here"); got != "@"+zwsp+"here" {
		t.Errorf("discordMentionSafe(@here) = %q, want %q", got, "@"+zwsp+"here")
	}
	// Non-mention text is untouched.
	if got := discordMentionSafe("db_primary_01"); got != "db_primary_01" {
		t.Errorf("discordMentionSafe must not touch non-mention text: %q", got)
	}
}
