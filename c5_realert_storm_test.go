package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// --- C5: re-alerts ride their OWN storm budget -------------------------
//
// The sustained-outage shape: every sensor in error re-alerts on its own
// cadence (maybeRealert, default 30m). Old code exempted re-alerts from
// storm coalescing entirely (`if !reAlert && !pw.stormAdmit(...)`), so a
// mass sustained outage fanned out N individual deliveries in the same
// window — the queued ones outlived the provider concurrency caps (the
// 10s webhook / 15s SMTP deadlines start BEFORE acquiring MaxConnsPerHost /
// smtpSem), failed, and scheduleAlertRetry backdated them into a
// self-sustaining 60-90s herd. Re-alerts now coalesce into ONE
// "re-alert storm" summary (the realertStorm* twins), WITHOUT burning the
// transition budget — the dedicated budget answers the old exemption's
// stated concern, and the "still error (re-alert)" summary lines answer
// the bogus-"error -> error"-line concern.

// withRealertStormBudget runs fn with the re-alert storm budget shrunk to
// (budget, window), restoring the originals afterwards.
func withRealertStormBudget(t *testing.T, budget int, window time.Duration, fn func()) {
	t.Helper()
	oldBudget, oldWindow := realertStormBudget, realertStormWindow
	realertStormBudget, realertStormWindow = budget, window
	defer func() { realertStormBudget, realertStormWindow = oldBudget, oldWindow }()
	fn()
}

// TestC5RealertStormCoalescesOverBudget: 5 simultaneous re-alerts (the
// mass sustained-outage fan-out) with a re-alert budget of 3... here 2 —
// must produce exactly 2 individual "still error (re-alert)" cards + ONE
// coalesced "re-alert storm" summary carrying the other 3. Under the old
// bypass there is NO summary and 5 individual cards — the pin fails on
// "summaries = 0, want exactly 1".
func TestC5RealertStormCoalescesOverBudget(t *testing.T) {
	withRealertStormBudget(t, 2, 300*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			for i := 0; i < 5; i++ {
				insertStormSensor(t, db, fmt.Sprintf("r%d", i))
			}
			// Mirror the engine: the sensors are in a SUSTAINED error and
			// the probe loop stamps the DB before the alert fires — the
			// flush filter reads currentStatus.
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('r0','r1','r2','r3','r4')`); err != nil {
				t.Fatalf("set sensors error: %v", err)
			}
			// Fire the five re-alerts exactly the way maybeRealert does:
			// sendRealert (reAlert=true) on launchAlert goroutines.
			for i := 0; i < 5; i++ {
				i := i
				pw.launchAlert(func() {
					pw.sendRealert(fmt.Sprintf("r%d", i), fmt.Sprintf("r%d", i), "127.0.0.1", "error", 0)
				})
			}
			// Poll for the 2 individual cards + 1 summary (the flush lands
			// at window end, AFTER the individual deliveries — same shape
			// as TestStormCoalescing).
			var bodies []string
			deadline := time.Now().Add(3 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 3 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var individual, summaries int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					summaries++
					summaryBody = b
				} else {
					individual++
				}
			}
			if individual != 2 {
				t.Errorf("individual re-alert cards = %d, want 2 (budget); deliveries=%d", individual, len(bodies))
			}
			if summaries != 1 {
				t.Fatalf("re-alert storm summaries = %d (deliveries=%d), want exactly 1 — "+
					"uncoalesced re-alerts fan out N deliveries per window (C5): %q", summaries, len(bodies), bodies)
			}
			if !strings.Contains(summaryBody, "3 sensors still error") {
				t.Errorf("summary must count the 3 coalesced sensors:\n%s", summaryBody)
			}
			// The summary lines carry the re-alert shape, not a bogus
			// "error → error" transition (the old exemption's stated fear).
			if !strings.Contains(summaryBody, ": still error (re-alert) (") {
				t.Errorf("summary must carry re-alert-shaped lines:\n%s", summaryBody)
			}
			if strings.Contains(summaryBody, "error → error") {
				t.Errorf("summary must not render bogus transitions:\n%s", summaryBody)
			}
			// Every sensor appears exactly once across individuals + summary
			// (which 2 got admitted is a goroutine race; the count holds
			// either way).
			for i := 0; i < 5; i++ {
				id := fmt.Sprintf("r%d", i)
				n := 0
				for _, b := range bodies {
					if strings.Contains(b, id) {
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

// TestC5RealertBudgetIndependentOfOtherDirections: the dedicated budget
// must not become a shared one. At re-alert budget 0 the re-alert coalesces
// (1 summary), while a fresh transition alert and a fresh recovery alert —
// whose outage/recovery budgets are untouched — still deliver individually.
// If re-alerts rode the outage budget (or everything shared one counter),
// the re-alert would be admitted individually and NO summary would land.
func TestC5RealertBudgetIndependentOfOtherDirections(t *testing.T) {
	withRealertStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "x0") // re-alert: coalesces at budget 0
			insertStormSensor(t, db, "x1") // transition: must still deliver
			insertStormSensor(t, db, "x2") // recovery: must still deliver
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'x0'`); err != nil {
				t.Fatalf("set x0 error: %v", err)
			}
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'x1'`); err != nil {
				t.Fatalf("set x1 error: %v", err)
			}
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'x2'`); err != nil {
				t.Fatalf("set x2 up: %v", err)
			}
			pw.launchAlert(func() { pw.sendRealert("x0", "x0", "127.0.0.1", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("x1", "x1", "127.0.0.1", "up", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("x2", "x2", "127.0.0.1", "error", "up", 0) })
			// Poll for 3 deliveries: 1 summary + 2 individuals (the flush
			// lands at window end — poll, same shape as the other pins).
			var bodies []string
			deadline := time.Now().Add(3 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 3 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var summaries, individuals int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					summaries++
					summaryBody = b
				} else {
					individuals++
				}
			}
			if summaries != 1 {
				t.Fatalf("re-alert summaries = %d (deliveries=%d), want 1 (budget 0 coalesces x0): %q", summaries, len(bodies), bodies)
			}
			if individuals != 2 {
				t.Errorf("individual deliveries = %d, want 2 (the x1 transition + x2 recovery must not burn — or be burned by — the re-alert budget)", individuals)
			}
			if !strings.Contains(summaryBody, "x0: still error (re-alert)") {
				t.Errorf("summary must carry the coalesced re-alert line:\n%s", summaryBody)
			}
			// The two individuals are transition/recovery cards, never
			// re-alert cards (x0 was the only re-alert and it coalesced).
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					continue
				}
				if strings.Contains(b, "(re-alert)") {
					t.Errorf("x1/x2 must deliver as transition/recovery cards, got a re-alert card:\n%s", b)
				}
			}
		})
	})
}

// TestC5RealertSummaryRendering: the formatter contract for the third
// direction — "re-alert storm" headers and "still <state> (re-alert)"
// lines in all three provider paths, the "still error" count noun, and
// (positive control) the outage/recovery directions render exactly as
// before.
func TestC5RealertSummaryRendering(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "nas", target: "https://nas.lan/health", oldState: "error", state: "error"},
	}
	// Markdown (google_chat / discord).
	md := stormSummaryMarkdown(entries, 0, stormDirRealert, false)
	if !strings.Contains(md, "re-alert storm") || !strings.Contains(md, "1 sensors still error") {
		t.Errorf("markdown re-alert header wrong:\n%s", md)
	}
	if !strings.Contains(md, "*nas: still error (re-alert) (https://nas.lan/health)*") {
		t.Errorf("markdown re-alert line wrong:\n%s", md)
	}
	if strings.Contains(md, "error → error") {
		t.Errorf("markdown re-alert line must not render a bogus transition:\n%s", md)
	}
	// HTML (telegram).
	h := stormSummaryHTML(entries, 0, stormDirRealert)
	if !strings.Contains(h, "re-alert storm") || !strings.Contains(h, "nas: still error (re-alert) (https://nas.lan/health)") {
		t.Errorf("HTML re-alert summary wrong:\n%s", h)
	}
	// Plain (SMTP).
	p := stormSummaryPlain(entries, 0, stormDirRealert)
	if !strings.Contains(p, "re-alert storm") || !strings.Contains(p, "nas: still error (re-alert) (https://nas.lan/health)") {
		t.Errorf("plain re-alert summary wrong:\n%s", p)
	}
	if got := stormSummaryCountNoun(stormDirRealert); got != "still error" {
		t.Errorf("re-alert count noun = %q, want %q", got, "still error")
	}
	// Positive control: the outage direction is unchanged — transition
	// lines, "changed state" noun, "alert storm" header.
	mdO := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	if !strings.Contains(mdO, "alert storm") || !strings.Contains(mdO, "changed state") {
		t.Errorf("outage markdown must be unchanged:\n%s", mdO)
	}
	if !strings.Contains(mdO, "*nas: error → error (https://nas.lan/health)*") {
		t.Errorf("outage markdown transition line changed:\n%s", mdO)
	}
	if got := stormSummaryCountNoun(stormDirOutage); got != "changed state" {
		t.Errorf("outage count noun = %q, want %q", got, "changed state")
	}
	// The recovery direction's noun is unchanged too.
	if got := stormSummaryCountNoun(stormDirRecovery); got != "recovered" {
		t.Errorf("recovery count noun = %q, want %q", got, "recovered")
	}
}
