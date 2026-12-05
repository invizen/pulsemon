package main

// N5 pins: the six minor HTTP/JSON/formatting polish items — graph RTT
// rounding, Accept-Encoding multi-header + q-case, Google Chat / Discord
// bold markers, tagless-sensor "tags": [] parity, the healthz version-reveal
// read order, and webhookTransport idle-conn parity.

import (
	"context"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestGraphPointsRTTRoundedNotFloat32Noise: graphPoints widened float32 RTTs
// to float64 without roundRTT, emitting 12.340000152587891-style noise into
// /graph JSON. stats.go already rounds RTT to 1µs; the graph must too.
func TestGraphPointsRTTRoundedNotFloat32Noise(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["g"] = &ProbeState{id: "g"}
	pw.mu.Unlock()
	now := time.Now().Unix()
	pw.recordProbe("g", probeEntry{ts: now, rtt: 12.34})
	pw.statsMu.RLock()
	ser := pw.statsCache["g"]
	pw.statsMu.RUnlock()
	if ser == nil {
		t.Fatal("no series for 'g' after recordProbe")
	}
	pts := ser.graphPoints(60, 3600, now)
	if len(pts) != 1 {
		t.Fatalf("want 1 point, got %d", len(pts))
	}
	p := pts[0]
	if p.Avg == nil || p.Max == nil {
		t.Fatalf("want Avg and Max set, got %+v", p)
	}
	// float32(12.34) widens to 12.339999675750732; roundRTT collapses it to
	// 12.34. Without the fix the diff is ~3.2e-7, far above 1e-9.
	if math.Abs(*p.Avg-12.34) > 1e-9 {
		t.Errorf("Avg=%v, want 12.34 (roundRTT) — float32 widening noise", *p.Avg)
	}
	if math.Abs(*p.Max-12.34) > 1e-9 {
		t.Errorf("Max=%v, want 12.34 (roundRTT) — float32 widening noise", *p.Max)
	}
}

// TestAcceptsGzipMultipleHeadersAndQCase: acceptsGzip read only the FIRST
// Accept-Encoding header (Header.Get) and matched q= case-sensitively, so
// "br" + "gzip" on separate lines was missed and "gzip;Q=0" was accepted.
func TestAcceptsGzipMultipleHeadersAndQCase(t *testing.T) {
	multi := func(vals ...string) bool {
		r, _ := http.NewRequest(http.MethodGet, "/api/sensors", nil)
		for _, v := range vals {
			r.Header.Add("Accept-Encoding", v)
		}
		return acceptsGzip(r)
	}
	if !multi("br", "gzip") {
		t.Error("gzip on a SECOND Accept-Encoding line must qualify (RFC 9110 joins field lines)")
	}
	if !multi("gzip", "br") {
		// control: gzip on the FIRST line qualifies too (second is irrelevant)
		t.Error("sanity: gzip first should still qualify")
	}
	one := func(ae string) bool {
		r, _ := http.NewRequest(http.MethodGet, "/api/sensors", nil)
		r.Header.Set("Accept-Encoding", ae)
		return acceptsGzip(r)
	}
	if one("gzip;Q=0") {
		t.Error("gzip;Q=0 must decline (q parameter names are case-insensitive)")
	}
	if !one("gzip;Q=0.5") {
		t.Error("gzip;Q=0.5 must qualify")
	}
	if !one("gzip") {
		t.Error("bare gzip must qualify")
	}
}

// TestChatCardAndStormBoldMarkers: Google Chat bolds with a single *; Discord
// with a double **. The Chat card emitted ** for State (not Chat syntax), and
// the shared storm summary wrapped lines in single * — italics on Discord.
func TestChatCardAndStormBoldMarkers(t *testing.T) {
	card := cardFor("up", "error", "s1", "http://x", 0)
	if strings.Contains(card, "**") {
		t.Errorf("Google Chat card must use single-asterisk bold, got: %s", card)
	}
	if !strings.Contains(card, "*State*: *error*") {
		t.Errorf("Chat card State not single-asterisk bold: %s", card)
	}
	// Positive control: the Discord card DOES use ** bold.
	dcard := discordCard("up", "error", "s1", "http://x", 0)
	if !strings.Contains(dcard, "**") {
		t.Errorf("Discord card must use ** bold, got: %s", dcard)
	}

	entries := []stormEntry{{id: "a", name: "s1", target: "http://x", oldState: "up", state: "error"}}
	chat := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	disc := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	if strings.Contains(chat, "**") || !strings.Contains(chat, "*pulsemon:") {
		t.Errorf("chat storm summary must be single-asterisk bold: %s", chat)
	}
	if !strings.Contains(disc, "**pulsemon:") {
		t.Errorf("discord storm summary must be ** bold, got: %s", disc)
	}
}

// TestFetchSensorsTagsEmptyArrayNot: GET /api/sensors emitted "tags": null
// for tagless sensors (a map miss) while POST emitted "tags": [] (cleanTags
// returns a non-nil empty slice). The two paths must agree.
func TestFetchSensorsTagsEmptyArrayNot(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "s1", "tagless", "active")
	srv := NewServer(db, NewProbeWorker(db))
	got := srv.fetchSensors(context.Background())
	if len(got) != 1 {
		t.Fatalf("want 1 sensor, got %d", len(got))
	}
	if got[0].Tags == nil {
		t.Fatal("tagless sensor has nil Tags (serialises as null); want [] to match the POST path")
	}
	if len(got[0].Tags) != 0 {
		t.Errorf("tagless sensor has tags %v; want empty", got[0].Tags)
	}
}

// TestHealthzReadsBootstrappedBeforeEnabled: handleHealthz revealed Version
// for one request after a CLI first-user add — it read Enabled() (stale-false
// cache) before Bootstrapped() (live '1'), the torn pair. Reading Bootstrapped
// first triggers the latch's cache heal before Enabled() is read.
func TestHealthzReadsBootstrappedBeforeEnabled(t *testing.T) {
	src := readSource(t, "api.go")
	if strings.Contains(src, "!s.auth.Enabled() && s.auth.Bootstrapped()") {
		t.Fatal("handleHealthz reads Enabled() before Bootstrapped() — the torn-read shape that reveals Version mid-enablement")
	}
	i := strings.Index(src, "bootstrapped := s.auth.Bootstrapped()")
	j := strings.Index(src, "!s.auth.Enabled() && bootstrapped")
	if i < 0 || j < 0 || i > j {
		t.Fatal("handleHealthz must read Bootstrapped() (latch-heal) before Enabled() in the version-reveal")
	}
}

// TestWebhookTransportIdleConnsMatchActive: webhookTransport capped ACTIVE
// conns at 8 but inherited MaxIdleConnsPerHost 2, so a mass-recovery fan-out
// discarded 6 conns and re-handshaked on the next burst.
func TestWebhookTransportIdleConnsMatchActive(t *testing.T) {
	if webhookTransport.MaxIdleConnsPerHost != webhookTransport.MaxConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost=%d != MaxConnsPerHost=%d — burst conns get discarded and re-handshaked",
			webhookTransport.MaxIdleConnsPerHost, webhookTransport.MaxConnsPerHost)
	}
	if webhookTransport.MaxIdleConnsPerHost != 8 {
		t.Fatalf("MaxIdleConnsPerHost=%d, want 8", webhookTransport.MaxIdleConnsPerHost)
	}
}
