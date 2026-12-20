// batch_s_test.go — batch-S (NIT batch) regression pins, package main.
// One file per batch; each pin names its DECISIONS slug.
package main

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---- s-storm-idx-lazy-init: a bare worker's first overflow must not panic ----

// TestStormQueueIdxLazyInit: queueIdx is only (re)built by flushStorm —
// a bare worker (or a fresh process's first overflow) carries a nil
// index, and appendStormEntry's WRITE into a nil map panics. The lazy
// init in stormAdmitLocked must keep the overflow arm alive.
func TestStormQueueIdxLazyInit(t *testing.T) {
	oBudget, oWindow := stormBudget, stormWindow
	stormBudget, stormWindow = 0, time.Hour // everything queues
	t.Cleanup(func() { stormBudget, stormWindow = oBudget, oWindow })

	pw := &ProbeWorker{} // bare: storms buckets zero-valued, queueIdx nil
	pw.stormMu.Lock()
	pw.stormAdmitLocked(stormDirOutage, stormEntry{id: "s1", state: "error"})
	pw.stormAdmitLocked(stormDirOutage, stormEntry{id: "s2", state: "error"})
	// Positive control: both entries queued and indexed (the write path ran).
	b := pw.storms[stormDirOutage]
	if len(b.queue) != 2 || b.queueIdx["s1"] != 0 || b.queueIdx["s2"] != 1 {
		t.Fatalf("queue=%v idx=%v, want both entries indexed", b.queue, b.queueIdx)
	}
	pw.stormMu.Unlock()
}

// ---- s-cardfit-single-render: the fast path renders ONCE ----

// TestFitCardTargetSingleRender: the old shape called render() twice on
// the fast path (measure + return).
func TestFitCardTargetSingleRender(t *testing.T) {
	calls := 0
	out := fitCardTarget("http://t/1", 100, func(s string) string { calls++; return s })
	if out != "http://t/1" || calls != 1 {
		t.Fatalf("fast path: out=%q render calls=%d, want unchanged + exactly 1", out, calls)
	}
	// Positive control: the truncation path still renders per candidate.
	calls = 0
	fitCardTarget("aaaaaaaaaaaaaaaaaaaaaaaa", 5, func(s string) string { calls++; return s })
	if calls < 2 {
		t.Fatalf("truncate path: render calls=%d, want >=2 (binary search)", calls)
	}
}

// ---- s-discord-spoiler-escape: pipes escaped on Discord paths only ----

// TestDiscordSpoilerEscape: a sensor named ||x|| renders as a spoiler on
// Discord cards; the pipe escape is Discord-scoped (Google Chat shows a
// literal backslash for an unknown escape).
func TestDiscordSpoilerEscape(t *testing.T) {
	if card := discordCard("up", "error", "||secret||", "http://t/1", 0); !strings.Contains(card, `\|\|secret\|\|`) {
		t.Errorf("discord card missing escaped pipes: %q", card)
	}
	if gc := cardFor("up", "error", "||secret||", "http://t/1", 0); strings.Contains(gc, `\|`) {
		t.Errorf("google chat card escaped pipes: %q", gc)
	}
	e := []stormEntry{{id: "s1", name: "||x||", oldState: "up", state: "error"}}
	if s := stormSummaryMarkdown(e, 0, stormDirOutage, true); !strings.Contains(s, `\|\|x\|\|`) {
		t.Errorf("discord storm summary missing escaped pipes: %q", s)
	}
	if s := stormSummaryMarkdown(e, 0, stormDirOutage, false); strings.Contains(s, `\|`) {
		t.Errorf("google storm summary escaped pipes: %q", s)
	}
}

// ---- s-logsafe-consistency: the cited log sites wrap in logSafe ----

// TestLogSafeConsistency: the alert/smtp log lines were inconsistent
// about logSafe (control-char/length scrubbing). Source-shape: the exact
// cited lines must carry the wrapper.
func TestLogSafeConsistency(t *testing.T) {
	want := map[string][]string{
		"alerts.go": {
			`log.Printf("alert: sensor %s alert queue full (8 pending); dropping alert", logSafe(id))`,
		},
		"alerts_state.go": {
			`log.Printf("alert: failed to persist alert_state for %s: %v", logSafe(id), err)`,
			`log.Printf("alert: failed to schedule retry for %s: %v", logSafe(id), err)`,
			`log.Printf("alert: recovery retry for sensor %s failed again (%s); notification dropped (state rows are correct)", logSafe(id), out)`,
			`log.Printf("alert: error retry for sensor %s failed again (%s); notification dropped (state rows are correct)", logSafe(id), out)`,
		},
		"smtp.go": {
			`log.Printf("smtp: %s does not offer STARTTLS; sending in plaintext (no credentials configured)", logSafe(cfg.Host))`,
		},
	}
	for file, needles := range want {
		src := readSource(t, file)
		for _, n := range needles {
			if !strings.Contains(src, n) {
				t.Errorf("%s: missing logSafe-wrapped line: %s", file, n)
			}
		}
	}
}

// ---- s-session-keep-log-guard: no "keeping session" claim on a dead ctx ----

// TestSessionKeepLogCtxGuard: the re-check-failed log claimed "keeping
// session" even when the request ctx was already dead (client
// disconnect) — the code below rejects that request. The log must ride
// the live-ctx guard.
func TestSessionKeepLogCtxGuard(t *testing.T) {
	src := readSource(t, "auth_session.go")
	if !strings.Contains(src, "if ctx.Err() == nil {\n\t\t\t\tlog.Printf(\"auth: account re-check failed") {
		t.Fatal("the 'keeping session' log is not guarded by a live-ctx check")
	}
}

// ---- s-sweep-throttle-boundary: sweep drops at exactly the TTL ----

// TestSweepThrottleBoundary: readers exempt strictly below knownGoodTTL;
// the sweep must drop at >= (an entry at exactly the TTL is no longer
// exempt — it cannot ride one extra sweep).
func TestSweepThrottleBoundary(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	a := &AuthState{}
	a.loginThrottle.knownGood = map[string]time.Time{"edge": now.Add(-knownGoodTTL)}
	a.loginThrottle.knownGood["sub"] = now.Add(-knownGoodTTL + time.Nanosecond)
	a.sweepThrottle(now)
	if _, ok := a.loginThrottle.knownGood["edge"]; ok {
		t.Fatal("an entry at exactly knownGoodTTL survived the sweep")
	}
	if _, ok := a.loginThrottle.knownGood["sub"]; !ok {
		t.Fatal("a sub-TTL entry was swept — the boundary is off by a tick")
	}
}

// ---- s-blocklist-8char-adds: the cited 8+ char staples are blocked ----

// TestBlocklistAdds: minPasswordLen=8 admits 8-char passwords; the
// finding's cited staples must be on the list.
func TestBlocklistAdds(t *testing.T) {
	for _, pw := range []string{"changeme", "passw0rd", "pulsemon", "00000000", "11111111"} {
		if !isCommonPassword(pw) {
			t.Errorf("%q not blocked", pw)
		}
	}
	if isCommonPassword("zxcvbnm9") {
		t.Error("positive control blocked — list over-matches")
	}
}

// ---- s-warmstats-scan-logs: no silent rows.Scan drops in warmStats ----

// TestWarmStatsScanLogs: the warm paths silently dropped scan errors
// (a corrupt row made a sensor never warm with no trace).
func TestWarmStatsScanLogs(t *testing.T) {
	src := readSource(t, "stats.go")
	if strings.Contains(src, "rows.Scan(&k.sk, &k.id) == nil") || strings.Contains(src, "rows.Scan(&id) == nil") {
		t.Fatal("a silent rows.Scan drop is back")
	}
	for _, needle := range []string{
		"stats warm: sensor list row scan failed",
		"stats warm: existence re-check row scan failed",
		"stats warm: 24h row scan failed",
		"stats warm: last-60 row scan failed",
	} {
		if !strings.Contains(src, needle) {
			t.Errorf("missing scan-error log: %q", needle)
		}
	}
}

// ---- s-settings-conflict-first: the cheap conflict beats the DNS loop ----

// TestSettingsConflictBeforeProviders: webhook_url + providers[] for the
// same kind is a 400 — and must be raised BEFORE the provider loop's
// per-provider 5s DNS validation (the old order paid the DNS first).
func TestSettingsConflictBeforeProviders(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	req := httptest.NewRequest("PUT", "/api/settings",
		strings.NewReader(`{"webhook_url":"https://chat.google.com/x","providers":[{"kind":"google_chat","url":"not-a-url"}]}`))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "not both") {
		t.Fatalf("provider-loop error beat the cheap conflict check: %s", rr.Body.String())
	}
}

// ---- s-parsever-strict: 4th segment and signed parts are not versions ----

// TestParseVerStrict: "v1.2.3.4" silently compared EQUAL to "v1.2.3"
// (the tail was dropped) and Atoi's sign acceptance parsed "+1.2.3".
func TestParseVerStrict(t *testing.T) {
	for _, bad := range []string{"v1.2.3.4", "1.2.3.4.5", "v+1.2.3", "v-1.2.3", "v1..3", "v1.2.x"} {
		if v := parseVer(bad); v.ok {
			t.Errorf("parseVer(%q) accepted as %+v", bad, v)
		}
	}
	v := parseVer("v1.2.3")
	if !v.ok || v.maj != 1 || v.min != 2 || v.pat != 3 {
		t.Errorf("parseVer(v1.2.3) = %+v", v)
	}
	if v := parseVer("1.2"); !v.ok || v.pat != 0 {
		t.Errorf("two-segment version must stay valid: %+v", v)
	}
	if v := parseVer("v1.2.3-beta"); !v.ok || v.pre != "beta" {
		t.Errorf("pre-release must stay valid: %+v", v)
	}
}

// ---- s-install-addr-underscore: the gate class includes _ ----

// TestInstallAddrUnderscore: the install.sh comment promises underscores
// in PULSEMON_ADDR; the regex class omitted them. Runs the gate's own
// grep against good/bad values.
func TestInstallAddrUnderscore(t *testing.T) {
	src := readSource(t, "install.sh")
	if !strings.Contains(src, `grep -qzE '^[]0-9A-Za-z._:[-]+$'`) {
		t.Fatal("install.sh PULSEMON_ADDR gate missing the underscore")
	}
	// bash -c here is deliberate: the test runs install.sh's OWN grep
	// against hardcoded fixtures (no external input) — the shell regex is
	// the artifact under test. Linux-only: the fixture loop needs a POSIX
	// shell + GNU grep; the windows-release runner has no bash on PATH
	// (M17's source-needle check above still pins the fix everywhere).
	if runtime.GOOS == "linux" {
		for _, tc := range []struct {
			addr   string
			wantOK bool
		}{
			{"my_host:9299", true},
			{"host-1.example:9299", true},
			{":9299", true},
			{"a\"b", false},
			{"a\nb", false},
			{"a b", false},
		} {
			cmd := exec.Command("bash", "-c", `printf '%s' "$1" | grep -qzE '^[]0-9A-Za-z._:[-]+$'`, "bash", tc.addr)
			ok := cmd.Run() == nil
			if ok != tc.wantOK {
				t.Errorf("addr %q: gate ok=%v, want %v", tc.addr, ok, tc.wantOK)
			}
		}
	}
}
