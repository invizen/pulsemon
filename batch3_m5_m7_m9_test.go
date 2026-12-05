// Batch-3 pins: m5 (releaseURLAllowed accepts the githubusercontent.com CDN
// zone; downloadAsset uses a DefaultTransport clone + CloseIdleConnections),
// m7 (PingNow's probe INSERT is guarded by the sensor's live state and
// recordProbe only runs when a row was written), m9 (warmStats carries `old`
// forward with a write lock and >=; a history clear bumps the per-sensor
// generation that doProbe checks before its status write).
package main

import (
	"regexp"
	"testing"
)

// m5 claim 2: a DIRECT release-assets.githubusercontent.com browser_download_url
// (not a redirect) must be allowed by releaseURLAllowed. The old code only
// checked the exact permittedReleaseHosts map and silently dropped such an
// asset; the githubusercontent.com CDN zone (dotted-suffix) must be accepted,
// and the lookalike rejected.
func TestReleaseURLAllowedGitHubusercontent(t *testing.T) {
	if !releaseURLAllowed("https://release-assets.githubusercontent.com/invizen/pulsemon/releases/download/v1.2.6/pulsemon") {
		t.Fatal("releaseURLAllowed must accept a direct release-assets.githubusercontent.com URL (the githubusercontent.com CDN zone)")
	}
	if releaseURLAllowed("https://evilgithubusercontent.com/asset") {
		t.Fatal("releaseURLAllowed must reject the lookalike evilgithubusercontent.com")
	}
	if releaseURLAllowed("http://release-assets.githubusercontent.com/asset") {
		t.Fatal("releaseURLAllowed must reject non-https")
	}
	// The shared helper is what both releaseURLAllowed and releaseCheckRedirect
	// use, so the two policies can no longer drift.
	if !releaseHostAllowed("release-assets.githubusercontent.com") {
		t.Fatal("releaseHostAllowed must accept release-assets.githubusercontent.com")
	}
	if releaseHostAllowed("evilgithubusercontent.com") {
		t.Fatal("releaseHostAllowed must reject the lookalike")
	}
}

// m5 claim 1: downloadAsset must clone http.DefaultTransport (carrying the
// environment proxy + sane TLS/idle timeouts) and close the idle pool on exit,
// not build a bare &http.Transport{} (which breaks HTTPS_PROXY and leaks
// idle conns).
func TestDownloadAssetTransportShape(t *testing.T) {
	src := readSource(t, "update_verify.go")
	if !regexp.MustCompile(`http\.DefaultTransport\.\(\*http\.Transport\)\.Clone\(\)`).MatchString(src) {
		t.Fatal("downloadAsset must clone http.DefaultTransport (proxy + TLS/idle timeouts), not a bare &http.Transport{}")
	}
	if !regexp.MustCompile(`dlTransport\.ResponseHeaderTimeout = 10 \* time\.Second`).MatchString(src) {
		t.Fatal("downloadAsset must keep the 10s ResponseHeaderTimeout on the cloned transport")
	}
	if !regexp.MustCompile(`defer downloadClient\.CloseIdleConnections\(\)`).MatchString(src) {
		t.Fatal("downloadAsset must defer downloadClient.CloseIdleConnections() (no leaked idle conns)")
	}
}

// m7: PingNow's probe INSERT is guarded by the sensor's LIVE state (a DELETE
// racing the ~30s probe no longer writes a row for a vanished sensor), and
// recordProbe only runs when a row was actually written.
func TestPingNowInsertGuardedByDeletingState(t *testing.T) {
	src := readSource(t, "probe.go")
	if !regexp.MustCompile(`INSERT INTO probes[\s\S]*?FROM sensors WHERE id = \? AND state <> 'deleting'`).MatchString(src) {
		t.Fatal("PingNow's probe INSERT must be guarded by `SELECT ... FROM sensors WHERE id = ? AND state <> 'deleting'` (m7)")
	}
	if !regexp.MustCompile(`aff, _ := res\.RowsAffected\(\)[\s\S]*?if aff == 0 \{`).MatchString(src) {
		t.Fatal("PingNow must only recordProbe when RowsAffected() > 0 (a sensor deleted mid-pulse writes no row and no statsCache entry)")
	}
}

// m9 sub-claim 1: warmStats carries `old` forward even when the warm snapshot
// is empty (no `a.series.len() > 0` guard), takes the WRITE lock for the
// carry-over (mutually exclusive with a concurrent recordProbe append), and
// uses >= (not >) so a same-second probe is kept.
func TestWarmStatsCarryOverShape(t *testing.T) {
	src := readSource(t, "stats.go")
	if regexp.MustCompile(`old != nil && a\.series\.len\(\) > 0`).MatchString(src) {
		t.Fatal("warmStats must carry `old` forward even when the warm snapshot is empty (drop the `a.series.len() > 0` guard)")
	}
	if !regexp.MustCompile(`old\.mu\.Lock\(\)[\s\S]*?for _, e := range old\.snapshot\(\)`).MatchString(src) {
		t.Fatal("warmStats must take old.mu.Lock() (write lock) for the carry-over, not RLock")
	}
	if !regexp.MustCompile(`e\.ts >= a\.series\.lastTs\(\)`).MatchString(src) {
		t.Fatal("warmStats must use e.ts >= a.series.lastTs() (keep same-second entries), not >")
	}
}

// m9 sub-claim 2: a history clear (ResetStatsFor/All) bumps the per-sensor
// generation, ProbeState carries the field, and doProbe discards its stale
// status write if the generation changed mid-probe.
func TestResetBumpsGeneration(t *testing.T) {
	src := readSource(t, "stats.go")
	if !regexp.MustCompile(`ps\.gen\+\+`).MatchString(src) {
		t.Fatal("ResetStatsFor/ResetStatsAll must bump ps.gen (invalidate in-flight doProbe status writes)")
	}
	psrc := readSource(t, "probe.go")
	if !regexp.MustCompile(`gen uint64`).MatchString(psrc) {
		t.Fatal("ProbeState must carry a gen uint64 field")
	}
	// The gen check now lives inside doProbe's COMPOUND state-identity bail
	// (m5 merged pointer + liveness + ctx into the same condition): the
	// status write block must still discard on a gen mismatch.
	if !regexp.MustCompile(`if !live \|\| ps != origPS \|\| ps\.gen != gen \|\| ctx\.Err\(\) != nil \{`).MatchString(psrc) {
		t.Fatal("doProbe's status write block must bail on !live || ps != origPS || ps.gen != gen || ctx.Err() != nil — the gen check discards the stale status write when a history clear ran mid-probe (m9)")
	}
}

// m9 sub-claim 2 (behavioral): ResetStatsFor bumps the sensor's generation.
func TestResetStatsForBumpsGen(t *testing.T) {
	pw := &ProbeWorker{sensors: map[string]*ProbeState{"s1": {id: "s1", gen: 5}}}
	pw.ResetStatsFor("s1")
	if pw.sensors["s1"].gen != 6 {
		t.Fatalf("ResetStatsFor must bump gen (got %d, want 6)", pw.sensors["s1"].gen)
	}
	// ResetStatsAll bumps every sensor's generation.
	pw2 := &ProbeWorker{sensors: map[string]*ProbeState{"a": {id: "a", gen: 1}, "b": {id: "b", gen: 2}}}
	pw2.ResetStatsAll()
	if pw2.sensors["a"].gen != 2 || pw2.sensors["b"].gen != 3 {
		t.Fatalf("ResetStatsAll must bump every sensor's gen (a=%d, b=%d)", pw2.sensors["a"].gen, pw2.sensors["b"].gen)
	}
}
