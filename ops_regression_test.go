package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCIRunsAllFrontendPins(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	line := ""
	for _, l := range strings.Split(ci, "\n") {
		if strings.Contains(l, "node --test") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("ci.yml must run `node --test` for the frontend pins")
	}
	entries, err := os.ReadDir("web/test")
	if err != nil {
		t.Fatalf("read web/test: %v", err)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".test.mjs") {
			continue
		}
		n++
		if !strings.Contains(line, "web/test/"+e.Name()) {
			t.Errorf("ci.yml node --test line does not include web/test/%s — a frontend suite invisible to CI", e.Name())
		}
	}
	if n == 0 {
		t.Fatal("web/test/ contains no .test.mjs files (the pin has nothing to guard)")
	}
}

// TestCIPinsGovulncheck: CI must install a pinned govulncheck, never
// @latest — an unpinned scanner changes its tool AND its database between
// runs, so two "identical" CI runs can disagree (release.sh already pins
// a version; CI now matches it).
func TestCIPinsGovulncheck(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	if strings.Contains(ci, "govulncheck@latest") {
		t.Error("ci.yml must not install govulncheck@latest (unpinned scanner; release.sh pins a version)")
	}
	if m := regexp.MustCompile(`govulncheck@v[0-9]+\.[0-9]+\.[0-9]+`).FindString(ci); m == "" {
		t.Error("ci.yml must install a pinned govulncheck (govulncheck@vX.Y.Z)")
	}
}

// TestReleaseScriptRunsFullRaceSuite: release.sh must run the FULL race
// suite across ALL packages — a single-package `go test -count=1 .` would
// ship untested internal/store code and never run the race detector on the
// release path.
func TestReleaseScriptRunsFullRaceSuite(t *testing.T) {
	sh := readSource(t, "release.sh")
	// Line-anchored: the progress echo mentions the same string, so a
	// bare Contains would pass on the echo while the command regresses.
	if m := regexp.MustCompile(`(?m)^go test -race -count=1 \./\.\.\.`).FindString(sh); m == "" {
		t.Error("release.sh must RUN `go test -race -count=1 ./...` (the single-package, race-free form skips internal/store and -race)")
	}
}

// TestInnoSetupHashPinned: the Windows release workflow must verify the
// downloaded Inno Setup installer's SHA-256 BEFORE executing it — an
// unverified /SILENT execute of a third-party .exe is a supply-chain hole
// in an otherwise fully pinned pipeline.
func TestInnoSetupHashPinned(t *testing.T) {
	wf := readSource(t, ".github/workflows/windows-release.yml")
	if m := regexp.MustCompile(`[a-f0-9]{64}`).FindString(wf); m == "" {
		t.Fatal("windows-release.yml must carry a 64-hex SHA-256 for the Inno Setup installer")
	}
	if !strings.Contains(wf, "Get-FileHash") {
		t.Error("windows-release.yml must compute the installer's hash with Get-FileHash")
	}
	if !strings.Contains(wf, "-ne $expectedSha256") {
		t.Error("windows-release.yml must compare the computed hash against the pinned one (and throw on mismatch)")
	}
	// Anchor the order check to the INSTALLER download (the build step
	// above also uses Get-FileHash for the exe sidecar — the first
	// occurrence in the file is not the one under test).
	dl := strings.Index(wf, "Invoke-WebRequest")
	gh, sp := -1, -1
	if dl >= 0 {
		gh = strings.Index(wf[dl:], "Get-FileHash")
		if gh >= 0 {
			gh += dl
		}
		sp = strings.Index(wf[dl:], "Start-Process")
		if sp >= 0 {
			sp += dl
		}
	}
	if dl < 0 || gh < 0 || sp < 0 || sp < gh {
		t.Errorf("order must be download (idx %d) -> Get-FileHash (idx %d) -> Start-Process (idx %d): verify BEFORE executing", dl, gh, sp)
	}
}

// workflowJobBlock extracts one job's block from a workflow file: from
// its two-space-indented `  <name>:` line up to the next sibling job (or
// EOF). Used by the M17 pin so job-scoped assertions don't match text in
// OTHER jobs.
func workflowJobBlock(t *testing.T, src, job string) string {
	t.Helper()
	lines := strings.Split(src, "\n")
	start := -1
	for i, l := range lines {
		if l == "  "+job+":" {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("workflow has no job %q", job)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "	") {
			end = i // top-level key (e.g. the next jobs: section or EOF marker)
			break
		}
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.HasSuffix(l, ":") {
			end = i // next sibling job
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// TestCIWindowsRuntimeTestJob pins M17#2 + M17#3: the Windows runtime
// test gate. Before M17 the only CI coverage of *_windows.go was
// `GOOS=windows go vet` (compile-only), windows-release.yml ran ZERO tests
// and built tag-labeled binaries without checking out the ref it names (a
// workflow_dispatch backfill built main's HEAD under an arbitrary VER),
// and neither job had a timeout cap. Every pin here fails on the old
// shape. (M17#3 closes only on CI's first real windows run — see the
// task's checkpoint; this pin is the source-level half.)
func TestCIWindowsRuntimeTestJob(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	wr := readSource(t, ".github/workflows/windows-release.yml")

	// ci.yml: the test-windows job must exist on windows-2022, run the
	// full suite, and carry a job cap.
	winJob := workflowJobBlock(t, ci, "test-windows")
	if !strings.Contains(winJob, "runs-on: windows-2022") {
		t.Error("ci.yml test-windows: must run on windows-2022 (the runner that actually executes *_windows.go)")
	}
	if !strings.Contains(winJob, "timeout-minutes: 30") {
		t.Error("ci.yml test-windows: missing job timeout cap — a hung step would pin a runner for GitHub's 6h default")
	}
	if !strings.Contains(winJob, "go test -count=1 -timeout 25m ./...") {
		t.Error("ci.yml test-windows: missing the full-suite go test run (M17#3 — zero windows test execution was the gap)")
	}

	// windows-release.yml: job cap, checkout the requested ref (not the
	// default branch), and run the suite before building tag-labeled
	// binaries.
	relJob := workflowJobBlock(t, wr, "windows")
	if !strings.Contains(relJob, "timeout-minutes: 30") {
		t.Error("windows-release.yml windows: missing job timeout cap (M17)")
	}
	if !strings.Contains(relJob, "ref: ${{ github.event.inputs.version || github.ref }}") {
		t.Error("windows-release.yml windows: checkout must build the tag it names (workflow_dispatch backfill was building main's HEAD under an arbitrary VER)")
	}
	if !strings.Contains(relJob, "go test -count=1 -timeout 25m ./...") {
		t.Error("windows-release.yml windows: must run the test suite before building release artifacts (M17)")
	}
	// The test step must come BEFORE the build step — a release pipeline
	// that builds first only discovers test failures after the artifacts.
	testIdx := strings.Index(relJob, "go test -count=1")
	buildIdx := strings.Index(relJob, "go build -trimpath")
	if testIdx < 0 || buildIdx < 0 || testIdx > buildIdx {
		t.Errorf("windows-release.yml: go test (idx %d) must precede go build (idx %d)", testIdx, buildIdx)
	}
}

// ---- consolidated from m14b_ctx_test.go ----

// m14b regression pins: request-context threading (external review [m14]
// item 5). The store grew *Ctx twins (the no-ctx forms delegate with a
// Background ctx for CLI/startup callers), and the request-path call
// chains thread r.Context() down to the DB: settingsPayload /
// validateSettingsPut (settings reads), SessionUser/SessionUserAndRenewal
// (session validation), IsAdmin (admin check), Disable (bulk user
// removal). A disconnecting client's context must abort that work — not
// silently continue on a hidden Background ctx.
//
// Probe-verified on the gate box (go1.27.4 + modernc): a PRE-cancelled
// ctx makes ExecContext/QueryContext/QueryRowContext return "context
// canceled" WITHOUT executing the statement; a racing cancel on a fast
// statement can complete with a nil error — so every pin below uses a
// pre-cancelled ctx.

// TestM14bSettingsPUTCancelledCtxFailsLoud: end-to-end contract — a PUT
// whose request ctx is already cancelled answers 500 and leaves the store
// untouched; the live-ctx control lands the save.
func TestM14bSettingsPUTCancelledCtxFailsLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if err := db.SetSetting("maintenance_mode", "false"); err != nil {
		t.Fatal(err)
	}
	seedActiveSensor(t, db, "edge", "edge-1") // the maintenance pre-check needs an active sensor

	rr := putSettingsCancelledCtx(t, srv, `{"maintenance_mode": true}`)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with cancelled request ctx: %d, want 500 (fail-loud): %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("maintenance_mode"); got != "false" {
		t.Errorf("maintenance_mode = %q after a cancelled PUT; want the seeded false — the save must not run on a hidden Background ctx", got)
	}

	if rr := putSettings(t, srv, `{"maintenance_mode": true}`); rr.Code != http.StatusOK {
		t.Fatalf("live-ctx PUT: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("maintenance_mode"); got == "false" {
		t.Error("maintenance_mode still false after a live PUT; want the save to land")
	}
}

// TestM14bValidateSettingsPutCancelledCtxFailsLoud: the pre-flight read
// itself is request-scoped — a cancelled ctx must fail the validation
// (ok=false), not silently validate against a Background read and hand a
// write to the (also-cancelled) transaction. This is the discriminator
// for the preflight thread vs the tx backstop: respondInternal's body is
// the same generic 500 for both failure sites, so the HTTP-level code
// cannot tell them apart — the ok return can.
func TestM14bValidateSettingsPutCancelledCtxFailsLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if err := db.SetSetting("maintenance_mode", "false"); err != nil {
		t.Fatal(err)
	}
	seedActiveSensor(t, db, "edge", "edge-2")

	var req settingsPutReq
	if err := json.Unmarshal([]byte(`{"maintenance_mode": true}`), &req); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCtx := httptest.NewRequest(http.MethodPut, "/api/settings", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	if _, _, ok := srv.validateSettingsPut(w, reqCtx, &req); ok {
		t.Error("validateSettingsPut with a cancelled request ctx: ok=true; want fail-loud false — the pre-flight settings read must run under the request ctx")
	}
	if got := db.GetSetting("maintenance_mode"); got != "false" {
		t.Errorf("maintenance_mode = %q; want untouched false", got)
	}

	reqLive := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	wl := httptest.NewRecorder()
	if _, _, ok := srv.validateSettingsPut(wl, reqLive, &req); !ok {
		t.Errorf("live-ctx validateSettingsPut: ok=false (code %d: %s); want ok", wl.Code, wl.Body.String())
	}
}

// TestM14bStoreCtxTwinsAbortOnCancelledCtx: the store-level contract —
// the *Ctx twins abort on a cancelled ctx (no statement executes); the
// live ctx works; the no-ctx forms still delegate (CLI/startup callers).
func TestM14bStoreCtxTwinsAbortOnCancelledCtx(t *testing.T) {
	db := newTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := db.GetAllSettingsCtx(ctx); err == nil {
		t.Error("GetAllSettingsCtx with a cancelled ctx: nil error; want the read to abort")
	}
	if err := db.SetSettingCtx(ctx, "m14b_probe", "1"); err == nil {
		t.Error("SetSettingCtx with a cancelled ctx: nil error; want the write to abort")
	}
	if got := db.GetSetting("m14b_probe"); got != "" {
		t.Errorf("m14b_probe = %q — the cancelled write must not land", got)
	}

	if _, err := db.GetAllSettingsCtx(context.Background()); err != nil {
		t.Errorf("GetAllSettingsCtx(live): %v", err)
	}
	if err := db.SetSettingCtx(context.Background(), "m14b_probe", "1"); err != nil {
		t.Errorf("SetSettingCtx(live): %v", err)
	}
	if err := db.SetSetting("m14b_probe_delegated", "1"); err != nil {
		t.Errorf("SetSetting (no-ctx delegation): %v", err)
	}
	if got := db.GetSetting("m14b_probe_delegated"); got != "1" {
		t.Errorf("m14b_probe_delegated = %q; want 1 — the delegated no-ctx write must still land", got)
	}
}

// TestM14bSessionUserThreadsRequestCtx: the session-validation seam
// receives the CALLER's ctx (a cancelled one), not a hidden Background —
// the counting stub sees ctx.Err() == context.Canceled; the live control
// sees nil.
func TestM14bSessionUserThreadsRequestCtx(t *testing.T) {
	a, tok := newAuthSessionFixture(t)

	var seenErr error
	var seenCalls int
	orig := userHashQuery
	userHashQuery = func(as *AuthState, ctx context.Context, username string) (string, error) {
		seenCalls++
		seenErr = ctx.Err()
		return orig(as, ctx, username)
	}
	t.Cleanup(func() { userHashQuery = orig })

	expireUserOKCache(a, "admin")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.SessionUser(ctx, tok)
	if seenCalls == 0 {
		t.Fatal("userHashQuery seam never reached — the cache-expiry fixture is stale")
	}
	if seenErr != context.Canceled {
		t.Errorf("userHashQuery saw ctx.Err() = %v; want context.Canceled — SessionUser must thread the caller's ctx to the DB seam", seenErr)
	}

	// Live control: re-expire, run with a live ctx — the seam must see nil.
	expireUserOKCache(a, "admin")
	seenErr = nil
	seenCalls = 0
	a.SessionUser(context.Background(), tok)
	if seenCalls == 0 {
		t.Fatal("live-ctx arm never reached the seam")
	}
	if seenErr != nil {
		t.Errorf("live-ctx arm: seam saw ctx.Err() = %v; want nil", seenErr)
	}
}

// TestM14bIsAdminCancelledCtxFailsClosed: the admin check runs under the
// caller's ctx and fails CLOSED on a cancelled (or otherwise errored)
// read — a disconnected client must never be served an admin answer from
// a dead connection.
func TestM14bIsAdminCancelledCtxFailsClosed(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'x', '2026-01-01T00:00:00Z', 1)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := NewAuthState(db)
	if a.IsAdmin(ctx, "alice") {
		t.Error("IsAdmin with a cancelled ctx = true; want false (fail closed on the cancelled read)")
	}
	// Positive control: a fresh state (no cached answer) with a live ctx.
	b := NewAuthState(db)
	if !b.IsAdmin(context.Background(), "alice") {
		t.Error("IsAdmin(live) = false for a seeded admin; want true")
	}
}

// TestM14bDisableCancelledCtxFailsLoud: bulk user removal runs under the
// caller's ctx — a cancelled ctx errors out and leaves the users in
// place; the live control removes them.
func TestM14bDisableCancelledCtxFailsLoud(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('admin', 'x', '2026-01-01T00:00:00Z', 1)`); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	a := NewAuthState(db)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Disable(ctx); err == nil {
		t.Error("Disable with a cancelled ctx: nil error; want the cancelled removal to fail")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("users = %d after a cancelled Disable; want 1 — the removal must not run on a hidden Background ctx", n)
	}

	if err := a.Disable(context.Background()); err != nil {
		t.Fatalf("live-ctx Disable: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("users = %d after live Disable; want 0", n)
	}
}

// TestM14bSessionValidationCancelledCtxDoesNotStampCache: R1-followup2
// concern 7 — userExists FAILS OPEN on a cancelled-ctx read error, and
// that fail-open must not become a cache verdict: a pre-cancelled (or
// mid-query-cancelled) request ctx gets not-ok WITHOUT stamping
// userOKCache, WITHOUT sliding the session, and WITHOUT dropping the
// session (a disconnect is not an account deletion). The live control
// validates and stamps.
func TestM14bSessionValidationCancelledCtxDoesNotStampCache(t *testing.T) {
	a, tok := newAuthSessionFixture(t)
	expireUserOKCache(a, "admin") // force the live re-query path

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if u, ok := a.SessionUser(ctx, tok); ok {
		t.Errorf("SessionUser with a pre-cancelled ctx = (%q, true); want not-ok — a dead request ctx must not ride userExists' fail-open", u)
	}
	a.mu.Lock()
	_, stamped := a.userOKCache["admin"]
	_, live := a.sessions[tok]
	a.mu.Unlock()
	if stamped {
		t.Error("userOKCache[admin] was stamped on a cancelled-ctx validation; want untouched — fail-open on a dead ctx is not a verdict")
	}
	if !live {
		t.Error("session dropped on a cancelled-ctx validation; want alive — a client disconnect must not kill the session")
	}

	// Live control: the same session validates and stamps the cache.
	if _, ok := a.SessionUser(context.Background(), tok); !ok {
		t.Fatal("live-ctx SessionUser = not-ok; want ok")
	}
	a.mu.Lock()
	_, stamped = a.userOKCache["admin"]
	a.mu.Unlock()
	if !stamped {
		t.Error("userOKCache[admin] not stamped after a live-ctx validation; want stamped")
	}
}

// TestM14bUserHashMatchesCancelledCtxFailsClosed: the post-KDF hash
// re-check runs under the caller's ctx and fails CLOSED on a cancelled
// read — minting on an unverifiable row is the escalation this prevents.
// Sabotage-extension vector (R1-followup2 concern 7): reverting
// userHashMatches to a Background QueryRow keeps the query succeeding on
// a dead ctx — this pin catches it.
func TestM14bUserHashMatchesCancelledCtxFailsClosed(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-1', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	a := NewAuthState(db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a.userHashMatches(ctx, "alice", "hash-1") {
		t.Error("userHashMatches with a cancelled ctx = true for a MATCHING hash; want false (fail closed — the re-check must run under the request ctx)")
	}
	if !a.userHashMatches(context.Background(), "alice", "hash-1") {
		t.Error("live-ctx userHashMatches = false for a matching hash; want true")
	}
}

// TestM14bSetUserPasswordCtxCancelledCtxFailsLoud: the password write
// runs under the caller's ctx — a cancelled ctx errors and leaves the
// stored hash untouched; the live control lands. Sabotage-extension
// vector (R1-followup2 concern 7): reverting the twin to a Background
// Exec lets the cancelled write land.
func TestM14bSetUserPasswordCtxCancelledCtxFailsLoud(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-old', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.SetUserPasswordCtx(ctx, "alice", "hash-new"); err == nil {
		t.Error("SetUserPasswordCtx with a cancelled ctx: nil error; want the write to abort")
	}
	if got, _ := db.UserHash("alice"); got != "hash-old" {
		t.Errorf("password_hash = %q after a cancelled SetUserPasswordCtx; want hash-old — the write must not run on a hidden Background ctx", got)
	}
	if err := db.SetUserPasswordCtx(context.Background(), "alice", "hash-new"); err != nil {
		t.Fatalf("live SetUserPasswordCtx: %v", err)
	}
	if got, _ := db.UserHash("alice"); got != "hash-new" {
		t.Errorf("password_hash = %q after a live SetUserPasswordCtx; want hash-new", got)
	}
}

// TestM14bUserHashCtxCancelledCtxAborts: the login-path hash read runs
// under the caller's ctx — a cancelled ctx errors with an empty hash.
// Sabotage-extension vector (R1-followup2 concern 7): reverting the
// twin to a Background QueryRow returns the hash on a dead ctx.
func TestM14bUserHashCtxCancelledCtxAborts(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-1', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h, err := db.UserHashCtx(ctx, "alice")
	if err == nil {
		t.Errorf("UserHashCtx with a cancelled ctx: nil error (hash %q); want the read to abort", h)
	}
	if h != "" {
		t.Errorf("UserHashCtx returned %q on a cancelled ctx; want empty", h)
	}
	h2, err := db.UserHashCtx(context.Background(), "alice")
	if err != nil || h2 != "hash-1" {
		t.Errorf("live UserHashCtx = (%q, %v); want (hash-1, nil)", h2, err)
	}
}

// ---- consolidated from m17_defense_depth_test.go ----

// Pins for the m17 defense-in-depth edges: zoned IPv6 throttle bucketing,
// 1xx body survival in the gzip wrapper, the IsAdmin cache-generation
// guard, pre-dial SMTP local-config validation, the System32 icacls
// resolution, and the install.sh hardening (proto-redir, byte-truth
// checksum, trailing-newline pubkey loop, 0700 data dir, atomic install).

func TestThrottleKeyZonedIPv6BucketsBy64(t *testing.T) {
	a := throttleKey("fe80::1%eth0")
	b := throttleKey("fe80::2%eth0")
	if a != b {
		t.Fatalf("zoned link-local peers bucketed apart: %q vs %q — the zone must be stripped before /64 bucketing (m17)", a, b)
	}
	if a != "fe80::" {
		t.Fatalf("bucket = %q, want fe80:: (the /64 mask of link-local space)", a)
	}
	// Controls: unzoned IPv6 and IPv4 keep their existing shapes.
	if got := throttleKey("2001:db8::1"); got != "2001:db8::" {
		t.Fatalf("unzoned IPv6 bucket = %q, want 2001:db8::", got)
	}
	if got := throttleKey("192.168.1.55"); got != "192.168.1.55" {
		t.Fatalf("private IPv4 bucket = %q, want the exact address", got)
	}
	if got := throttleKey("not-an-ip"); got != "not-an-ip" {
		t.Fatalf("unparseable input = %q, want as-is", got)
	}
}

func TestGzip1xxDoesNotSwallowImplicitBody(t *testing.T) {
	// serverishWriter (gzip_test.go) models the real server: a 1xx is
	// sent immediately and a later body upgrades to 200 — the recorder
	// cannot represent that transition (it rejects the body outright).
	inner := &serverishWriter{}
	gzw := &gzipResponseWriter{ResponseWriter: inner}
	gzw.WriteHeader(http.StatusContinue) // 100: informational, response continues
	n, err := gzw.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write after 1xx: %v", err)
	}
	if n == 0 {
		t.Fatal("Write after 1xx returned 0 bytes — the implicit-200 body was dropped (m17)")
	}
	if inner.status != http.StatusOK {
		t.Fatalf("final status = %d, want 200 (implicit upgrade after the 1xx)", inner.status)
	}
	if ce := inner.snapshot.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("Content-Encoding in the header snapshot = %q, want gzip", ce)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	gr, err := gzip.NewReader(&inner.body)
	if err != nil {
		t.Fatalf("body is not a gzip stream (%v)", err)
	}
	var out bytes.Buffer
	if _, err := io.Copy(&out, gr); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello" {
		t.Fatalf("decompressed = %q, want hello", out.String())
	}
}

func TestIsAdminCacheGenGuardsWriteBack(t *testing.T) {
	src := readSource(t, "auth.go")
	for _, needle := range []string{
		"gen := a.adminCacheGen",
		"if a.adminCacheGen == gen {",
		"a.adminCacheGen++",
	} {
		if !strings.Contains(src, needle) {
			t.Fatalf("auth.go missing the cache-generation guard %q (m17)", needle)
		}
	}
}

func TestSMTPLocalConfigValidatedBeforeSem(t *testing.T) {
	src := readSource(t, "smtp.go")
	// The pre-queue local-config verdict: the none+credentials refusal.
	// (n5 moved the tls_mode DOMAIN gate to the settings-PUT allowlist —
	// sendSMTPWith's default: arm was unreachable dead code — and smtpDial
	// keeps the fail-closed backstop; both are asserted below.)
	iVal := strings.Index(src, `cfg.TLS == "none" && cfg.User != ""`)
	iSem := strings.Index(src, "case smtpSem <- struct{}{}:")
	if iVal < 0 || iSem < 0 || iVal > iSem {
		t.Fatal("sendSMTPWith must validate local config verdicts BEFORE the smtpSem queue (m17)")
	}
	as := readSource(t, "api_settings.go")
	if !strings.Contains(as, "valid: auto, starttls, tls, none") {
		t.Fatal("the settings-PUT tls_mode allowlist is missing (m17/n5)")
	}
	if !strings.Contains(src, `smtp: unknown tls_mode %q`) {
		t.Fatal("smtpDial's fail-closed tls_mode backstop is missing (n5)")
	}
	if !strings.Contains(src, `cfg.TLS == "none" && cfg.User != ""`) {
		t.Fatal("the pre-dial none+credentials check is missing")
	}
	at := readSource(t, "alerts_transport.go")
	if !strings.Contains(at, "errors.Is(err, errSMTPPermanentConfig)") {
		t.Fatal("sendSMTPWithRetry does not classify errSMTPPermanentConfig as non-retryable (m17)")
	}
}

func TestICACLSResolvedViaSystemRoot(t *testing.T) {
	src := readSource(t, "main_windows.go")
	if !strings.Contains(src, `filepath.Join(root, "System32", "icacls.exe")`) {
		t.Fatal("runICACLS does not resolve icacls via SystemRoot (m17)")
	}
	if strings.Contains(src, `exec.Command("icacls"`) {
		t.Fatal("runICACLS still resolves icacls through PATH (m17)")
	}
}

func TestInstallShHardening(t *testing.T) {
	src := readSource(t, "install.sh")
	if n := strings.Count(src, "--proto-redir '=https'"); n < 4 {
		t.Fatalf("--proto-redir appears %d times, want >= 4 (API, asset, sidecar, sig curls; m17)", n)
	}
	if strings.Contains(src, `sha256sum -c "$ASSET.sha256"`) {
		t.Fatal("install.sh still trusts the sidecar filename via sha256sum -c (m17)")
	}
	if !strings.Contains(src, "EXPECTED_SHA") || !strings.Contains(src, "ACTUAL_SHA") {
		t.Fatal("install.sh does not compare the sidecar token against the computed digest (m17)")
	}
	if !strings.Contains(src, `while read -r key _ || [ -n "$key" ]; do`) {
		t.Fatal("the pubkey loop drops the last line without a trailing newline (m17)")
	}
	if !strings.Contains(src, `chmod 700 "$PREFIX/data"`) {
		t.Fatal("the data dir is not forced to 0700 (m17)")
	}
	if !strings.Contains(src, `mv -f "$BIN.tmp.$$" "$BIN"`) {
		t.Fatal("the binary install is not atomic (m17)")
	}
}

// ---- consolidated from n1_deadcode_removal_test.go ----

// Pins for finding N1's dead-weight removals: the vestigial serve
// goroutine+channel wrappers in main.go (equivalent to returning
// srv.Serve directly), the duplicated restart-helper spawn shape in
// listener_linux.go (now one builder), and the two dead symbols whose
// replacements carry the live contracts — AuthState.CookieRenewalDue
// (SessionUserAndRenewal does the job; the duplicate had already drifted:
// it stamped cookieIssued and skipped the max-age gate) and
// Store.DeleteTag (DeleteTagReturning is the production path). The
// behavioral coverage moved WITH the symbols: cookie_secure_test.go,
// session_cookie_slide_test.go and api_context_test.go now ride the
// replacements.

func TestMainGoServeWrappersRemoved(t *testing.T) {
	src := readSource(t, "main.go")
	if strings.Contains(src, "errCh := make(chan error, 1)") {
		t.Fatal("main.go still carries the vestigial serve goroutine+channel wrapper (N1)")
	}
	if !strings.Contains(src, "return setup.srv.Serve(current)") {
		t.Fatal("the non-TLS serve path does not return setup.srv.Serve(current) directly (N1)")
	}
	if !strings.Contains(src, `return setup.srv.ServeTLS(current, "", "")`) {
		t.Fatal("the TLS serve path does not return setup.srv.ServeTLS(current, \"\", \"\") directly (N1)")
	}
}

func TestRestartHelperSpawnShapeShared(t *testing.T) {
	src := readSource(t, "listener_linux.go")
	if !strings.Contains(src, "func newRestartHelperCmd() (*exec.Cmd, error)") {
		t.Fatal("the shared restart-helper command builder is missing or stopped returning the executable-resolution error (N1/n6)")
	}
	// Builder definition + startRestartHelper + requestRestart call sites.
	if n := strings.Count(src, "newRestartHelperCmd()"); n < 3 {
		t.Fatalf("newRestartHelperCmd appears %d times, want >= 3 (definition + two callers)", n)
	}
	if strings.Contains(src, `strings.HasPrefix(kv, "SYSTEMD_EXEC_PID=")`) {
		t.Fatal("requestRestart still inlines the SYSTEMD_EXEC_PID env filter (N1)")
	}
}

func TestDeadAuthAndStoreSymbolsRemoved(t *testing.T) {
	as := readSource(t, "auth_session.go")
	if strings.Contains(as, "func (a *AuthState) CookieRenewalDue") {
		t.Fatal("the dead CookieRenewalDue duplicate is back — SessionUserAndRenewal is the single source (N1)")
	}
	if !strings.Contains(as, "func (a *AuthState) SessionUserAndRenewal") {
		t.Fatal("SessionUserAndRenewal is missing from auth_session.go")
	}
	src := readSource(t, "internal/store/store.go")
	if strings.Contains(src, "func (db *Store) DeleteTag(ctx") {
		t.Fatal("the dead DeleteTag duplicate is back — DeleteTagReturning is the single source (N1)")
	}
	if !strings.Contains(src, "func (db *Store) DeleteTagReturning(ctx") {
		t.Fatal("DeleteTagReturning is missing from store.go")
	}
}

// ---- consolidated from tail_hardening_test.go ----

// Regression tests for the full hardening batch: the items that the
// selected-minor and nit batches did not cover — authz (users roster,
// setup-path throttle), validation (target/URL length, SMTP send-time
// control chars), SSRF list correction (Teredo), update-path hardening
// (mode preservation, hardlink .prev), probe-worker edge cases (zero
// timeout, monotonic ts, orphan state, ctx-bounded purge), alert-goroutine
// panic survival, and the settings tls_mode/credentials in-tx TOCTOU.

// ---------- validation length caps ----------

func TestValidTargetLengthCap(t *testing.T) {
	// 253 is the RFC 1035 FQDN max; the labels already pass targetRe, so
	// only the total bound can reject the 1 MiB-body-length target.
	long := strings.TrimSuffix(strings.Repeat("ab.", 85), ".") + ".com" // > 253
	if len(long) <= 253 {
		t.Fatalf("fixture not long enough: %d", len(long))
	}
	if validTarget(long) {
		t.Errorf("target of %d chars accepted, want reject at >253", len(long))
	}
	if !validTarget("nas") {
		t.Error("bare label must stay valid")
	}
	if !validTarget("192.168.1.1") {
		t.Error("IPv4 must stay valid")
	}
}

func TestValidURLLengthCap(t *testing.T) {
	if validURL("http://host.example/" + strings.Repeat("p", 4000)) {
		t.Error("4 KiB URL must be rejected")
	}
	if !validURL("http://host.example:8080/status?x=1") {
		t.Error("normal URL must stay valid")
	}
}

// ---------- SMTP send-time control-char rejection ----------

func TestSmtpEnvelopeAddrRejectsControlChars(t *testing.T) {
	if _, err := smtpEnvelopeAddr("a@b.com\r\nMAIL FROM:<evil>"); err == nil {
		t.Error("CRLF-carrying stored value must be rejected at SEND time")
	}
	if got, err := smtpEnvelopeAddr("Ops Bot <ops@example.com>"); err != nil || got != "ops@example.com" {
		t.Errorf("legacy display-name rescue: got %q err %v", got, err)
	}
	if got, err := smtpEnvelopeAddr("raw-but-odd"); err != nil || got != "raw-but-odd" {
		t.Errorf("unparseable control-char-free value must pass through raw, got %q err %v", got, err)
	}
}

// ---------- SSRF list: 6to4 labeled, Teredo actually blocked ----------

func TestTeredoBlocked(t *testing.T) {
	// Teredo is 2001:0000::/32 — note the SECOND group must be zero, so
	// this fixture is a genuine Teredo client address (RFC 4380 example).
	for _, ip := range []string{"2002:7f00:1::", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"} {
		if err := checkWebhookIP(net.ParseIP(ip), "tunnel.example"); err == nil {
			t.Errorf("%s must be blocked (6to4 / Teredo embedding)", ip)
		}
	}
	if err := checkWebhookIP(net.ParseIP("2606:4700:4700::1111"), "public.example"); err != nil {
		t.Errorf("normal global v6 must stay allowed: %v", err)
	}
}

// ---------- update path: mode preservation + hardlink .prev ----------

func TestInstallBinaryPreservesModeAndNeverLosesDst(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "pulsemon")
	// Old binary, deliberately NOT 0755.
	if err := os.WriteFile(dst, []byte("OLD"), 0750); err != nil {
		t.Fatal(err)
	}
	// Chmod to pin 0750 exactly: WriteFile's mode is umask-filtered and
	// an earlier CLI test in this binary leaves umask 077 behind (the
	// auth-user path hardens the secret store — F15). The assertion
	// below is mode-exact, so the fixture must be umask-independent.
	if err := os.Chmod(dst, 0750); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "new")
	if err := os.WriteFile(src, []byte("NEWBINARY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installBinary(src, dst, ""); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Windows stat carries no permission bits (M17 Windows CI job).
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0750 {
		t.Errorf("dst mode = %o, want preserved 0750 (review nit: forced 0755 widened perms)", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(dst)
	if string(b) != "NEWBINARY" {
		t.Errorf("dst content = %q", b)
	}
	prev, err := os.ReadFile(dst + ".prev")
	if err != nil || string(prev) != "OLD" {
		t.Errorf(".prev = %q err %v, want OLD", prev, err)
	}
	// .prev is a HARDLINK of the old inode taken BEFORE the swap: at no
	// point between the two steps did the dst name not exist (the old
	// rename→rename order had that power-loss hole). Verify the link
	// mechanics the fix relies on: after a second update the previous
	// .prev is replaced, not accumulated.
	src2 := filepath.Join(dir, "new2")
	if err := os.WriteFile(src2, []byte("NEWEST"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installBinary(src2, dst, ""); err != nil {
		t.Fatal(err)
	}
	prev2, err := os.ReadFile(dst + ".prev")
	if err != nil || string(prev2) != "NEWBINARY" {
		t.Errorf("second .prev = %q err %v, want NEWBINARY", prev2, err)
	}
}

func TestInstallBinaryFreshInstallDefaultsExecutable(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "pulsemon") // no existing dst
	src := filepath.Join(dir, "new")
	if err := os.WriteFile(src, []byte("BIN"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installBinary(src, dst, ""); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(dst)
	// Windows stat carries no permission bits (M17 Windows CI job).
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0100 == 0 {
		t.Errorf("fresh install dst mode = %o, want owner-executable default", fi.Mode().Perm())
	}
}

// ---------- probe worker: zero-timeout fallback ----------

func TestDoProbeZeroTimeoutUsesFallback(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('zero1','zero','10.0.0.1','icmp',60,0,10,2,3,'active','up',?)`, store.FormatTS(time.Now())); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	old := pw.probe
	defer func() { pw.probe = old }()
	var got time.Duration
	pw.probe = func(_ context.Context, _, _ string, d time.Duration) probeOutcome {
		got = d
		return probeOutcome{lost: true}
	}
	pw.doProbe(context.Background(), sensorConfig{id: "zero1", target: "10.0.0.1", probeType: "icmp", timeoutMS: 0})
	if got != pingNowTimeout {
		t.Errorf("zero timeout_ms produced %v, want the %v fallback (legacy row must not read 100%% loss while Pulse Now works)", got, pingNowTimeout)
	}
	// A real config still wins.
	pw.doProbe(context.Background(), sensorConfig{id: "zero1", target: "10.0.0.1", probeType: "icmp", timeoutMS: 3000})
	if got != 3*time.Second {
		t.Errorf("timeout_ms=3000 produced %v", got)
	}
}

// ---------- recordProbe: monotonic ts invariant ----------

func TestRecordProbeMonotonicTs(t *testing.T) {
	pw := NewProbeWorker(newTestDB(t))
	pw.mu.Lock()
	pw.sensors["s"] = &ProbeState{id: "s"} // live state: recordProbe requires it
	pw.mu.Unlock()
	pw.recordProbe("s", probeEntry{ts: 100, rtt: 1})
	pw.recordProbe("s", probeEntry{ts: 90, rtt: 2}) // racing append landed out of order
	pw.recordProbe("s", probeEntry{ts: 95, rtt: 2})
	s := pw.statsCache["s"]
	if got := s.raw[len(s.raw)-1].ts; got != 100 {
		// raw: [100, 100(clamped 90), 100(clamped 95)]
		if got < 100 {
			t.Fatalf("series ends at ts %d — ts-monotonic invariant broken", got)
		}
	}
	for i := 1; i < len(s.raw); i++ {
		if s.raw[i].ts < s.raw[i-1].ts {
			t.Fatalf("ts decreased at %d: %d -> %d", i, s.raw[i-1].ts, s.raw[i].ts)
		}
	}
}

// ---------- purgeOld: ctx-cancellable ----------

func TestPurgeOldStopsOnCancel(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled
	done := make(chan struct{})
	go func() { pw.purgeOld(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("purgeOld ignored the cancelled context")
	}
}

func TestWarmStatsStopsOnCancel(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { pw.warmStats(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("warmStats ignored the cancelled context")
	}
	if len(pw.statsCache) != 0 {
		t.Errorf("cancelled warm must not publish, got %d entries", len(pw.statsCache))
	}
}

// ---------- alerts: panicking delivery survives ----------

func TestAlertGateConsumerSurvivesPanic(t *testing.T) {
	pw := NewProbeWorker(newTestDB(t))
	second := make(chan struct{})
	pw.enqueueAlert("s1", func() { panic("poisoned payload") })
	pw.enqueueAlert("s1", func() { close(second) })
	select {
	case <-second:
	case <-time.After(3 * time.Second):
		t.Fatal("a panicking job killed the gate consumer — the sensor's alerting is now permanently wedged")
	}
}

func TestLaunchAlertSurvivesPanic(t *testing.T) {
	pw := NewProbeWorker(newTestDB(t))
	pw.launchAlert(func() { panic("boom") })
	done := make(chan struct{})
	go func() { pw.alertWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("panicking launchAlert never released its WaitGroup count")
	}
}

// ---------- authz: users roster is admin-facing ----------

func TestUsersRosterSelfRowForNonAdmin(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Bootstrap admin, then an authenticated admin creates a helper.
	resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("bootstrap: %d", resp.StatusCode)
	}
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	resp, err = admin.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = admin.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"helper","password":"secretpw2","current_password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("admin add helper: %d", resp.StatusCode)
	}

	// Admin sees the roster.
	var users []store.AuthUser
	getJSON(t, admin, httpSrv.URL+"/api/auth/users", &users)
	if len(users) != 2 {
		t.Fatalf("admin roster = %d users, want 2", len(users))
	}

	// Helper sees ONLY itself.
	jar2, _ := cookiejar.New(nil)
	helper := &http.Client{Jar: jar2}
	resp, err = helper.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"helper","password":"secretpw2"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("helper login: %d", resp.StatusCode)
	}
	var mine []store.AuthUser
	getJSON(t, helper, httpSrv.URL+"/api/auth/users", &mine)
	if len(mine) != 1 || mine[0].Username != "helper" {
		t.Fatalf("helper roster = %+v, want exactly its own row (roster was client-hidden, not server-gated)", mine)
	}
}

func getJSON(t *testing.T, c *http.Client, url string, out any) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

// ---------- setup-path throttle ----------

func TestSetupPOSTThrottledAndBucketIsolated(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Pre-fill the dedicated setup bucket exactly the way the handler
	// computes it (setup|<throttleKey>), WITHOUT touching the login bucket.
	setupKey := "setup|" + throttleKey("127.0.0.1")
	for i := 0; i < loginFailMax; i++ {
		if ok, _ := srv.auth.beginAttempt(setupKey, ""); !ok {
			t.Fatalf("bucket filled in %d attempts (loginFailMax=%d)", i, loginFailMax)
		}
	}

	// The next unauthenticated setup POST must 429 with Retry-After,
	// never reaching bcrypt.
	resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("throttled setup POST = %d, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("429 missing Retry-After")
	}

	// The LOGIN bucket is separate: the operator can still claim the
	// install through a different path once the window allows — prove
	// non-interference directly on the login key.
	if ok, _ := srv.auth.beginAttempt(throttleKey("127.0.0.1"), ""); !ok {
		t.Error("setup throttle leaked into the login bucket")
	}
}

func TestSetupValidationFloodRefundsBucket(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Flood with payloads rejected BEFORE bcrypt: every one is refunded,
	// so the free rejections can never lock the operator out of claiming
	// the install (the throttle exists for KDF cost, which none paid).
	for i := 0; i < loginFailMax+3; i++ {
		resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
			strings.NewReader(`{"username":"!!bad","password":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("flood attempt %d = %d, want 400 (refunded, never 429)", i, resp.StatusCode)
		}
	}
	// Operator claims the install right after the flood: still works.
	resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("post-flood bootstrap = %d, want 200", resp.StatusCode)
	}
}

// ---------- settings: tls_mode=none + credentials TOCTOU (in-tx recheck) ----------

func TestSettingsTLSNoneCredsConcurrentPUTCannotCombine(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	resp, err = admin.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	put := func(body string) int {
		r, err := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		resp, err := admin.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Pre-fill the guard's check window deterministically: alternate the
	// winning write so BOTH orderings are exercised. The invariant must
	// hold every round: tls_mode=none AND stored credentials never coexist.
	for round := 0; round < 8; round++ {
		if err := db.SetSetting("smtp_tls_mode", "auto"); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("smtp_username", ""); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("smtp_password", ""); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		codeA, codeB := 0, 0
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			codeA = put(`{"providers":[{"kind":"smtp","extra":{"tls_mode":"none"}}]}`)
		}()
		go func() {
			defer wg.Done()
			<-start
			codeB = put(`{"providers":[{"kind":"smtp","extra":{"username":"user","password":"pass"}}]}`)
		}()
		close(start)
		wg.Wait()

		mode := db.GetSetting("smtp_tls_mode")
		creds := db.GetSetting("smtp_username") != "" || db.GetSetting("smtp_password") != ""
		if mode == "none" && creds {
			t.Fatalf("round %d: concurrent PUTs combined tls_mode=none with credentials (codes %d/%d) — in-tx recheck bypassed", round, codeA, codeB)
		}
		// The two bodies conflict by construction, so exactly one must be
		// refused with 400 (never two, never a silent both-OK — and with
		// the write lock pinned at BeginTx, never a BUSY 500 either).
		if got := boolInt(codeA == 400) + boolInt(codeB == 400); got != 1 {
			t.Fatalf("round %d: codes %d/%d — want exactly one 400 (guard must fire once, not over-block and not BUSY-fail)", round, codeA, codeB)
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- consolidated from validation_bounds_test.go ----

// newM10bServer builds a real server over a temp DB and returns it plus a
// do() helper that drives the Mux directly (auth gate bypassed — these
// tests exercise the sensor-write validation, not auth).
func newM10bServer(t *testing.T) (*Server, func(string, string, string) (int, map[string]any)) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "m10b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	do := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, path, bytes.NewBufferString(body))
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}
	return srv, do
}

// TestFix_M10b_PostIntervalFloor pins the 5s floor on the POST path:
// interval_s below 5 is a 400 (with the exact message), 5 and 3600 are the
// accepted bounds, 3601 is a 400, and an omitted value still defaults to 60.
func TestFix_M10b_PostIntervalFloor(t *testing.T) {
	_, do := newM10bServer(t)

	code, out := do(http.MethodPost, "/api/sensors", `{"name":"a","target":"192.0.2.1","interval_s":4}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST interval_s=4 = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "interval_s must be 5-3600" {
		t.Fatalf("POST interval_s=4 error = %q, want the exact floor message", msg)
	}

	for _, ok := range []int{5, 3600} {
		code, out = do(http.MethodPost, "/api/sensors", fmt.Sprintf(`{"name":"ok%d","target":"192.0.2.1","interval_s":%d}`, ok, ok))
		if code != http.StatusCreated {
			t.Fatalf("POST interval_s=%d = %d, want 201: %v", ok, code, out)
		}
	}

	code, out = do(http.MethodPost, "/api/sensors", `{"name":"big","target":"192.0.2.1","interval_s":3601}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST interval_s=3601 = %d, want 400: %v", code, out)
	}
}

// TestFix_M10b_PostIntervalDefault pins that an OMITTED interval_s still
// defaults to 60 (the floor must not change the default).
func TestFix_M10b_PostIntervalDefault(t *testing.T) {
	srv, do := newM10bServer(t)
	code, out := do(http.MethodPost, "/api/sensors", `{"name":"dflt","target":"192.0.2.1"}`)
	if code != http.StatusCreated {
		t.Fatalf("POST omitted interval_s = %d, want 201: %v", code, out)
	}
	id := out["id"].(string)
	var stored int
	if err := srv.db.QueryRow(`SELECT interval_s FROM sensors WHERE id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 60 {
		t.Fatalf("default interval_s = %d, want 60", stored)
	}
}

// TestFix_M10b_DownAfterBounded pins down_after 1-100 on BOTH POST and
// PATCH. POST: omitted defaults to 2, 1 and 100 are accepted, 101 is a 400
// with the exact message. PATCH: 101 is a 400, 1 is accepted.
func TestFix_M10b_DownAfterBounded(t *testing.T) {
	srv, do := newM10bServer(t)

	code, out := do(http.MethodPost, "/api/sensors", `{"name":"da","target":"192.0.2.1","down_after":101}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST down_after=101 = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "down_after must be 1-100" {
		t.Fatalf("POST down_after=101 error = %q, want the exact message", msg)
	}
	for _, ok := range []int{1, 100} {
		code, out = do(http.MethodPost, "/api/sensors", fmt.Sprintf(`{"name":"da%d","target":"192.0.2.1","down_after":%d}`, ok, ok))
		if code != http.StatusCreated {
			t.Fatalf("POST down_after=%d = %d, want 201: %v", ok, code, out)
		}
	}
	// Omitted down_after still defaults to 2.
	code, out = do(http.MethodPost, "/api/sensors", `{"name":"dada","target":"192.0.2.1"}`)
	if code != http.StatusCreated {
		t.Fatalf("POST omitted down_after = %d, want 201: %v", code, out)
	}
	id := out["id"].(string)
	var stored int
	if err := srv.db.QueryRow(`SELECT down_after FROM sensors WHERE id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 2 {
		t.Fatalf("default down_after = %d, want 2", stored)
	}

	// PATCH side.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"down_after":101}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH down_after=101 = %d, want 400: %v", code, out)
	}
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"down_after":1}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH down_after=1 = %d, want 200: %v", code, out)
	}
}

// TestFix_M10b_TimeoutVsInterval pins the timeout_ms <= interval_s*1000
// cross-check on both paths. POST: 5s interval + 6000ms timeout is a 400,
// the equal boundary (5s + 5000ms) is accepted. PATCH uses the STORED value
// for whichever of the two is not supplied.
func TestFix_M10b_TimeoutVsInterval(t *testing.T) {
	srv, do := newM10bServer(t)

	// POST: timeout longer than the interval is rejected.
	code, out := do(http.MethodPost, "/api/sensors", `{"name":"t1","target":"192.0.2.1","interval_s":5,"timeout_ms":6000}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST 5s+6000ms = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "Timeout can't be longer than the interval." {
		t.Fatalf("POST cross-check error = %q, want the exact message", msg)
	}
	// Equal boundary is allowed.
	code, out = do(http.MethodPost, "/api/sensors", `{"name":"t2","target":"192.0.2.1","interval_s":5,"timeout_ms":5000}`)
	if code != http.StatusCreated {
		t.Fatalf("POST 5s+5000ms = %d, want 201: %v", code, out)
	}

	// PATCH: seed a 10s/10000ms row via SQL (a fast row the API would now
	// refuse to create), then exercise the stored-value fallback.
	id := store.NewID()
	if _, err := srv.db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, created_at, status)
		VALUES (?, 'p1', '192.0.2.9', 'icmp', 10, 10000, 25, 2, 5, 'paused', ?, 'up')`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	// Shrink the interval below the stored timeout: 10000ms > 5s*1000.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"interval_s":5}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH interval_s=5 (stored 10000ms) = %d, want 400: %v", code, out)
	}
	// Grow the timeout past the stored interval: 11000ms > 10s*1000.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"timeout_ms":11000}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH timeout_ms=11000 (stored 10s) = %d, want 400: %v", code, out)
	}
	// Equal boundary on the PATCH cross-check is accepted.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"timeout_ms":10000}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH timeout_ms=10000 (stored 10s) = %d, want 200: %v", code, out)
	}
	if !strings.Contains(strings.Join([]string{fmt.Sprint(out["status"])}, " "), "updated") {
		t.Fatalf("PATCH timeout_ms=10000 body = %v, want updated", out)
	}
}

// TestPatchCrossFieldSentinelsNotSubstrings pins
// that PATCH routes every validateCrossField rejection onto its sentinel
// through the error VALUE (crossFieldError.Unwrap → errors.Is), not
// through substrings of the message ("URL" / "timeout" / "down_after").
// Pre-refactor the closure re-derived the mapping from err.Error() text,
// so any wording tweak in sensor_spec.go silently mis-routed the 400 —
// and with the refactor's plain-returns as the sabotage (sentinel codes
// stripped from the returned errors), every case here lands on the
// closure's outer default (respondInternal) and answers 500.
// All field values stay inside sensorBounds so each request reaches the
// cross-field gate, not the per-field bound check.
func TestPatchCrossFieldSentinelsNotSubstrings(t *testing.T) {
	_, do := newM10bServer(t)
	code, out := do("POST", "/api/sensors", `{"name":"cf-1","target":"10.0.0.1","type":"icmp","interval_s":60,"timeout_ms":1000,"loss_warn":25,"down_after":2,"spike_mult":3}`)
	if code != http.StatusCreated {
		t.Fatalf("seed sensor: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	cases := []struct{ label, body, want string }{
		{"http target not a URL", `{"type":"http","target":"notaurl"}`, "target must be an http://"},
		// #29: the errPatchTargetInvalid 400 now renders the
		// probe-type-specific message (patchErr.Error()), so a TCP target
		// without a port gets the TCP text, not the ICMP "IPv4 address or
		// hostname". The sentinel routing this test pins is unchanged.
		{"tcp target without port", `{"type":"tcp","target":"noport"}`, "target must be host:port with an explicit port"},
		{"icmp target invalid", `{"target":"!!!"}`, "target must be an IPv4 address or hostname"},
		{"timeout over interval", `{"interval_s":5,"timeout_ms":30000}`, "Timeout can't be longer than the interval."},
		{"down_after over retention", `{"interval_s":3600,"down_after":100}`, "'Error after' multiplied by the interval can't exceed 24 hours."},
	}
	for _, c := range cases {
		code, out = do("PATCH", "/api/sensors/"+id, c.body)
		msg, _ := out["error"].(string)
		if code != http.StatusBadRequest {
			t.Errorf("%s: PATCH got %d %v, want 400 routed to its sentinel (500 = sentinel lost, fell through to respondInternal)", c.label, code, out)
			continue
		}
		if !strings.Contains(msg, c.want) {
			t.Errorf("%s: 400 body %q, want it to carry %q (silent cross-field misroute)", c.label, msg, c.want)
		}
	}

	// The detailed POST text is the SAME Error() string: validate() must
	// keep rendering the full example message (client-visible contract).
	code, out = do("POST", "/api/sensors", `{"name":"cf-2","target":"notaurl","type":"http"}`)
	msg, _ := out["error"].(string)
	if code != http.StatusBadRequest || !strings.Contains(msg, "target must be an http:// or https:// URL (e.g. https://example.com/health)") {
		t.Errorf("POST http invalid target: %d %v, want 400 with the detailed example text", code, out)
	}
}

// TestPatchSensorRejectsUnknownField pins the strict-decode fix: a misspelled
// field alongside a valid one is now a 400 (before the fix the misspelled
// field was silently ignored and the valid one applied). Well-formed payloads
// are unaffected.
func TestPatchSensorRejectsUnknownField(t *testing.T) {
	_, do := newM10bServer(t)
	code, out := do(http.MethodPost, "/api/sensors", `{"name":"uf","target":"192.0.2.1"}`)
	if code != http.StatusCreated {
		t.Fatalf("seed sensor: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// "timout_ms" is a typo for "timeout_ms" — with a valid "name" present.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"name":"renamed","timout_ms":5000}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH with a misspelled field = %d, want 400: %v", code, out)
	}
	// The valid-only request still works (strict decode must not reject
	// well-formed payloads).
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"name":"renamed"}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH with a valid field = %d, want 200: %v", code, out)
	}
}

// TestPatchTCPInvalidTargetGetsTCPMessage pins the PATCH error-message fix:
// a TCP sensor with an invalid target must get the TCP "host:port" message,
// not the ICMP "IPv4 address or hostname" text (the old hardcoded case returned
// the ICMP text for BOTH types). The ICMP path is the positive control — it
// still gets its own message.
func TestPatchTCPInvalidTargetGetsTCPMessage(t *testing.T) {
	_, do := newM10bServer(t)

	code, out := do(http.MethodPost, "/api/sensors", `{"name":"tcp1","target":"192.0.2.1:80","type":"tcp"}`)
	if code != http.StatusCreated {
		t.Fatalf("seed TCP sensor: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// PATCH the TCP target to a bare IP (no port) — invalid for TCP.
	code, out = do(http.MethodPatch, "/api/sensors/"+id, `{"target":"192.0.2.1"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH TCP target without port = %d, want 400: %v", code, out)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "host:port") {
		t.Fatalf("TCP target error = %q, want the TCP 'host:port' message", msg)
	}
	if strings.Contains(msg, "IPv4 address or hostname") {
		t.Fatalf("TCP target error = %q leaked the ICMP 'IPv4 address or hostname' text", msg)
	}

	// Positive control: an ICMP sensor with an IPv6 literal (neither an IPv4
	// address nor a hostname) still gets the ICMP message.
	code, out = do(http.MethodPost, "/api/sensors", `{"name":"icmp1","target":"2001:db8::1"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST ICMP sensor with an IPv6 target = %d, want 400: %v", code, out)
	}
	if msg, _ := out["error"].(string); msg != "target must be an IPv4 address or hostname" {
		t.Fatalf("ICMP target error = %q, want the ICMP 'IPv4 address or hostname' message", msg)
	}
}

// TestValidateRangeBeforeCrossField pins the
// CHECK ORDER in sensorSpec.validate(): per-field range checks must run
// BEFORE validateCrossField. When both a range violation and a cross-field
// violation are present, the RANGE error wins — a cross-field message about
// an out-of-range field is misleading (interval_s=4 + timeout_ms=4500 must
// say "interval_s must be 5-3600", not "timeout_ms must not exceed
// interval_s*1000"), and an out-of-range interval_s makes the
// IntervalS*1000 / DownAfter*IntervalS products in validateCrossField
// meaningless (they can overflow int).
func TestValidateRangeBeforeCrossField(t *testing.T) {
	_, do := newM10bServer(t)

	// interval_s=4 is below the 5-3600 bound AND timeout_ms=4500 exceeds
	// 4*1000 — the range error must be reported, not the timeout rule.
	code, out := do(http.MethodPost, "/api/sensors", `{"name":"ord1","target":"192.0.2.1","interval_s":4,"timeout_ms":4500}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST 4s+4500ms = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "interval_s must be 5-3600" {
		t.Fatalf("POST 4s+4500ms error = %q, want the interval_s range error (cross-field fired first = order regression)", msg)
	}

	// Huge interval_s (1e18): DownAfter*IntervalS overflows the 24h
	// cross-field comparison — the range check must fire before any
	// cross-field product is computed.
	code, out = do(http.MethodPost, "/api/sensors", `{"name":"ord2","target":"192.0.2.1","interval_s":1000000000000000000,"timeout_ms":100}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST 1e18s interval = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "interval_s must be 5-3600" {
		t.Fatalf("POST 1e18s interval error = %q, want the interval_s range error (a cross-field product overflowed)", msg)
	}

	// Positive control: both fields IN range, timeout over interval — the
	// cross-field rule must still fire with its own message.
	code, out = do(http.MethodPost, "/api/sensors", `{"name":"ord3","target":"192.0.2.1","interval_s":5,"timeout_ms":6000}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST 5s+6000ms = %d, want 400: %v", code, out)
	}
	if msg := out["error"].(string); msg != "Timeout can't be longer than the interval." {
		t.Fatalf("POST 5s+6000ms error = %q, want the cross-field message (range-first broke the in-range path)", msg)
	}
}

// TestInstallerReadsPingGroupFromProc (M18): install.sh must read
// ping_group_range from /proc/sys, NOT `sysctl` — a non-root Debian user
// has no /usr/sbin in $PATH, so sysctl exits 127 and `set -euo pipefail`
// aborted the installer with ZERO output, making the "could not read"
// fallback unreachable.
func TestInstallerReadsPingGroupFromProc(t *testing.T) {
	sh := readSource(t, "install.sh")
	if strings.Contains(sh, "sysctl -n net.ipv4.ping_group_range") {
		t.Error("install.sh still reads ping_group_range via `sysctl -n` — non-root Debian aborts the installer silently")
	}
	if !strings.Contains(sh, "/proc/sys/net/ipv4/ping_group_range") {
		t.Error("install.sh must read /proc/sys/net/ipv4/ping_group_range directly")
	}
	// The fixed read must survive the failure shape: set -euo pipefail
	// with a PATH that lacks /usr/sbin (the non-root Debian shape —
	// sysctl unreachable, tr still available). The live bash repro is
	// Linux-only: the Windows CI leg has no real /proc, so the shape
	// check above carries the pin there (batch-4 CI red lesson).
	if runtime.GOOS == "linux" {
		out, err := exec.Command("bash", "-c", `set -euo pipefail; PATH=/usr/bin:/bin; PGG="$(tr '	' ' ' < /proc/sys/net/ipv4/ping_group_range 2>/dev/null || true)"; printf '%s' "$PGG"`).Output()
		if err != nil {
			t.Fatalf("the /proc read shape failed under empty PATH + pipefail: %v", err)
		}
		if len(out) == 0 {
			t.Fatal("ping_group_range read produced nothing — the pin's premise (readable /proc) does not hold on this host")
		}
	}
}

// ---- consolidated from batch_q_test.go ----
func TestRedirectSameHostCrossPortIsJudged(t *testing.T) {
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })
	calls := 0
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	orig := &url.URL{Scheme: "https", Host: "example.com:8443"}

	// Positive control: same host, same effective port (:443 == implicit)
	// — the operator's own endpoint, trusted without resolution.
	ips, err := redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com"},
		&url.URL{Scheme: "https", Host: "example.com:443"})
	if err != nil || ips != nil || calls != 0 {
		t.Fatalf("same-host same-port: ips=%v err=%v lookupCalls=%d, want nil/nil/0", ips, err, calls)
	}

	// The defect: same hostname, cross-port — the loopback answer must be
	// refused (the old shape bypassed every check here).
	_, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"}, orig)
	if err == nil {
		t.Fatal("cross-port same-host hop to a loopback answer was not refused (m-1)")
	}
	if calls == 0 {
		t.Fatal("cross-port hop skipped resolution entirely")
	}

	// A cross-port hop to a PUBLIC answer is allowed and pinned.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}, nil
	}
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"}, orig)
	if err != nil {
		t.Fatalf("public cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.9")) {
		t.Fatalf("want the public IP pinned, got %v", ips)
	}
}

// TestRedirectSameHostCrossPortIPLiteralsPinned: a same-host cross-port
// hop from an IP-literal origin is pinned to that literal (no DNS to
// rebind), and a localhost origin is pinned only when every resolved
// address is loopback. Hostname origins keep the judged path.
func TestRedirectSameHostCrossPortIPLiteralsPinned(t *testing.T) {
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })

	// IP literal, cross-port (http:8080 -> https:8443, UniFi-style):
	// pinned, no lookup, no blocklist refusal despite loopback.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		t.Fatal("IP-literal cross-port hop must not resolve")
		return nil, nil
	}
	ips, err := redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "127.0.0.1:8443"},
		&url.URL{Scheme: "http", Host: "127.0.0.1:8080"})
	if err != nil {
		t.Fatalf("loopback literal cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("want 127.0.0.1 pinned, got %v", ips)
	}
	// Link-local literal likewise.
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "169.254.10.20:8443"},
		&url.URL{Scheme: "http", Host: "169.254.10.20"})
	if err != nil {
		t.Fatalf("link-local literal cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("169.254.10.20")) {
		t.Fatalf("want 169.254.10.20 pinned, got %v", ips)
	}

	// localhost, cross-port, all-loopback answers: pinned.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}}, nil
	}
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "localhost"},
		&url.URL{Scheme: "http", Host: "localhost"})
	if err != nil {
		t.Fatalf("localhost all-loopback cross-port hop refused: %v", err)
	}
	if len(ips) != 2 {
		t.Fatalf("want 2 loopback IPs pinned, got %v", ips)
	}
	// localhost answering with a non-loopback address: refused outright.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("203.0.113.9")}}, nil
	}
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "localhost"},
		&url.URL{Scheme: "http", Host: "localhost"}); err == nil {
		t.Fatal("localhost hop with a non-loopback answer was accepted")
	}
	// Hostname origin, cross-port, loopback answer: still judged/refused.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"},
		&url.URL{Scheme: "https", Host: "example.com:8443"}); err == nil {
		t.Fatal("hostname cross-port hop to loopback was not refused")
	}
	// Cross-host IP literal: no same-host trust, blocklist still applies.
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "127.0.0.1:8443"},
		&url.URL{Scheme: "http", Host: "example.com"}); err == nil {
		t.Fatal("cross-host redirect to a loopback literal was not refused")
	}
}

// ---- m-2: probe transports cap response headers at 64 KiB ----

func TestProbeTransportHeaderCap(t *testing.T) {
	if probeTransport.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("probeTransport.MaxResponseHeaderBytes = %d, want %d (m-2)",
			probeTransport.MaxResponseHeaderBytes, 64<<10)
	}
	if probeFreshTransport.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("probeFreshTransport.MaxResponseHeaderBytes = %d, want %d (m-2)",
			probeFreshTransport.MaxResponseHeaderBytes, 64<<10)
	}
}

// ---- m-3: transient read errors back off in all three readers ----

func TestTransientReadBackoffInAllReaders(t *testing.T) {
	// Every reader's transient branch must carry the captured backoff select —
	// a bare continue tight-spins a core under sustained ENOBUFS.
	want := map[string]int{"ping.go": 1, "ping_linux.go": 1, "ping_windows.go": 1}
	for f, n := range want {
		src := readSource(t, f)
		if c := strings.Count(src, "time.After(backoff)"); c != n {
			t.Errorf("%s: %d captured-backoff selects, want %d (m-3)", f, c, n)
		}
	}
	ping := readSource(t, "ping.go")
	supervisor := mustFuncBody(t, ping, "func runReaderSupervisor(")
	capture := strings.Index(supervisor, "backoff := transientReadBackoff")
	spawn := strings.Index(supervisor, "go func()")
	if capture < 0 || spawn < 0 || capture > spawn {
		t.Fatal("runReaderSupervisor must capture transientReadBackoff before spawning")
	}
	if !strings.Contains(supervisor, "read(backoff)") {
		t.Fatal("runReaderSupervisor must pass the captured backoff to each reader")
	}
}

// ---- m-4: the hourly purge runs async and never overlaps ----

func TestPurgeOldAsyncNonOverlapping(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	origFn := purgeOldFn
	t.Cleanup(func() { purgeOldFn = origFn })

	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	purgeOldFn = func(pw *ProbeWorker, ctx context.Context) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-block
	}
	pw.purgeOldAsync(context.Background())
	<-entered
	if !pw.purgeRunning.Load() {
		t.Fatal("purgeRunning not set while the purge is in flight")
	}
	// A second tick during the in-flight purge must be DROPPED (the CAS
	// guard) — no second entry. The window gives a (mutant) spawned
	// goroutine time to reach the seam — a bare non-blocking select is
	// scheduling-dependent.
	pw.purgeOldAsync(context.Background())
	select {
	case <-entered:
		t.Fatal("a second purge started while the first was in flight (m-4)")
	case <-time.After(50 * time.Millisecond):
	}
	close(block)
	// The goroutine is tracked by pw.wg: Wait returns after release.
	pw.wg.Wait()
	if pw.purgeRunning.Load() {
		t.Fatal("purgeRunning not cleared after completion")
	}
	// After completion a new tick runs again.
	entered2 := make(chan struct{}, 1)
	purgeOldFn = func(pw *ProbeWorker, ctx context.Context) { entered2 <- struct{}{} }
	pw.purgeOldAsync(context.Background())
	select {
	case <-entered2:
	case <-time.After(2 * time.Second):
		t.Fatal("purge never re-ran after the first completed")
	}
	pw.wg.Wait()
}

// ---- m-5: a cancelled caller leaves the one-shot engine open ----

func TestSharedEngineCancelledCtxLeavesInit(t *testing.T) {
	origInst, origErr := sharedEngineInst, sharedEngineErr
	origSeam := newEngineSeam
	t.Cleanup(func() {
		sharedEngineInst, sharedEngineErr = origInst, origErr
		newEngineSeam = origSeam
	})
	sharedEngineInst, sharedEngineErr = nil, nil

	called := make(chan struct{}, 1)
	release := make(chan struct{})
	newEngineSeam = func(ctx context.Context) (*Engine, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		<-release
		return &Engine{}, nil
	}
	// Join the opener: its sharedEngineInst write must land BEFORE the
	// test's cleanup restores the globals (a -race full-suite run caught
	// the unjoined goroutine racing the cleanup write).
	aDone := make(chan struct{})
	go func() {
		_, _ = SharedEngine(context.Background())
		close(aDone)
	}()
	<-called // the open started: the initSem slot is held

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, err := SharedEngine(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller: want context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled ctx blocked on the engine open (m-5: the acquisition ignored ctx.Done)")
	}
	close(release)
	<-aDone
}

// ---- m-6: batched stats match the per-sensor path ----

func TestGetStatsForBatchMatchesSingle(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	// recordProbe refuses ids without a live ProbeState (the
	// deleted-sensor guard).
	for _, id := range []string{"bq1", "bq2"} {
		pw.sensors[id] = &ProbeState{id: id}
	}
	// Deterministic series anchored to the WALL clock (GetStatsFor's
	// window): 4 successes + 2 losses per sensor inside the last hour,
	// clear of every window edge.
	now := time.Now().Unix()
	for i := 0; i < 4; i++ {
		pw.recordProbe("bq1", probeEntry{ts: now - 300 - int64(i)*5, rtt: float32(10 + i)})
		pw.recordProbe("bq2", probeEntry{ts: now - 300 - int64(i)*5, rtt: float32(math.NaN())})
	}
	batch := pw.GetStatsFor([]string{"bq1", "bq2", "bq-ghost"})
	if _, ok := batch["bq-ghost"]; ok {
		t.Fatal("an unknown id came back in the batch (m-6)")
	}
	s1, s2 := batch["bq1"], batch["bq2"]
	// Minute-independent fields only (compareStats' Hour buckets shift if
	// a minute boundary lands between the batch and single calls).
	if s1 == nil || s1.Total != 4 || s1.LostCount != 0 {
		t.Fatalf("bq1 batch: %+v, want 4 healthy probes", s1)
	}
	if s2 == nil || s2.Total != 4 || s2.LostCount != 4 {
		t.Fatalf("bq2 batch: %+v, want 4 lost probes", s2)
	}
	// The merged single-pass hourly accounting stays correct.
	if s1.HourLossPct != 0 {
		t.Fatalf("bq1 HourLossPct = %v, want 0 (merged pass, m-6)", s1.HourLossPct)
	}
	if s2.HourLossPct != 100 {
		t.Fatalf("bq2 HourLossPct = %v, want 100 (merged pass, m-6)", s2.HourLossPct)
	}
	// The batched path matches the per-sensor path.
	g1, g2 := pw.GetStats("bq1"), pw.GetStats("bq2")
	if g1 == nil || g2 == nil {
		t.Fatal("GetStats returned nil for a seeded series")
	}
	if g1.Total != s1.Total || g1.LostCount != s1.LostCount ||
		g2.Total != s2.Total || g2.LostCount != s2.LostCount {
		t.Fatalf("batch vs single mismatch: bq1 %+v/%+v bq2 %+v/%+v", s1, g1, s2, g2)
	}
	if g1.HourLossPct != s1.HourLossPct || g2.HourLossPct != s2.HourLossPct {
		t.Fatal("batch vs single HourLossPct mismatch (merged pass, m-6)")
	}
}

// ---- consolidated from batch_r_test.go ----
// batch_r_test.go — batch-R regression pins (m9-m16, external review).
// One file per batch; each finding's pin names its DECISIONS slug.
func TestLoadListenerCfgErrCtxSurfacesDBError(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSettingCtx(context.Background(), "listener_https_port", "8443"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadListenerCfgErrCtx(context.Background(), db)
	if err != nil || cfg.httpsPort != 8443 {
		t.Fatalf("stored port: got (%+v, %v), want (httpsPort 8443, nil)", cfg, err)
	}
	// Absent key (fresh store): the documented default, NOT an error.
	db2 := newTestDB(t)
	cfg2, err := loadListenerCfgErrCtx(context.Background(), db2)
	if err != nil || cfg2.httpsPort != defaultHTTPSPort {
		t.Fatalf("absent key: got (%+v, %v), want (httpsPort %d, nil)", cfg2, err, defaultHTTPSPort)
	}
	// A CLOSED handle: the read must fail loud (the old swallow reported
	// 443 and the handler tripped the root-port conflict path).
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := loadListenerCfgErrCtx(context.Background(), db); err == nil {
		t.Fatal("closed DB: loadListenerCfgErrCtx = nil error, want the read failure surfaced")
	}
	_ = db2.Close()
}

// TestTLSSettingsCfgReadIsFailLoudSourceShape pins the CALL SITES: no
// swallowing loadListenerCfg(s.db) may remain in the TLS mutation
// handlers — every read goes through the Err variant.
func TestTLSSettingsCfgReadIsFailLoudSourceShape(t *testing.T) {
	src := readSource(t, "tls_settings.go")
	if strings.Contains(src, "loadListenerCfg(s.db)") {
		t.Fatal("tls_settings.go still calls the swallowing loadListenerCfg(s.db)")
	}
	if n := strings.Count(src, "loadListenerCfgErrCtx(r.Context(), s.db)"); n != 3 {
		t.Fatalf("loadListenerCfgErrCtx call sites = %d, want 3 (PUT pre-lock, PUT in-lock, DELETE)", n)
	}
}

// ---- m9.3: the rollback restores atomically ----

// TestTLSRollbackPairAtomicRestore: the restore lands the exact old
// bytes with NO temp residue (an in-place write can leave a half-written
// pair on crash/ENOSPC — the diverged state rollback exists to undo).
func TestTLSRollbackPairAtomicRestore(t *testing.T) {
	dir := t.TempDir()
	// The "current" (bad) pair on disk, the "old" pair to restore.
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("NEW-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte("NEW-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsRollbackPair(dir, []byte("OLD-CERT"), true, []byte("OLD-KEY"), true)
	for name, want := range map[string]string{"cert.pem": "OLD-CERT", "key.pem": "OLD-KEY"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s = (%q, %v), want %q", name, got, err, want)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp residue left behind: %s", e.Name())
		}
	}
	// The had=false arm still removes (key-first contract unchanged).
	tlsRollbackPair(dir, nil, false, nil, false)
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("had=false must remove cert.pem, stat err = %v", err)
	}
}

// TestTLSRollbackPairNoInPlaceWriteSourceShape: the restore path is
// temp+Sync+rename — a bare in-place WriteFile on the restore arm would
// defeat the atomicity the behavior pin cannot observe.
func TestTLSRollbackPairNoInPlaceWriteSourceShape(t *testing.T) {
	src := readSource(t, "tls_settings.go")
	i := strings.Index(src, "func tlsRollbackFile(")
	if i < 0 {
		t.Fatal("tlsRollbackFile not found")
	}
	body := src[i:]
	if j := strings.Index(body[:len(body)-1], "\nfunc "); j >= 0 {
		body = body[:j]
	}
	if strings.Contains(body, "os.WriteFile") {
		t.Fatal("tlsRollbackFile restores via in-place os.WriteFile — not atomic")
	}
	if !strings.Contains(body, "tlsCreateTemp") || !strings.Contains(body, ".Sync()") || !strings.Contains(body, "os.Rename") {
		t.Fatal("tlsRollbackFile restore is not temp+Sync+rename")
	}
}

// ---- m10.1: SMTP from/to join the field cap ----

// TestSmtpFromToFieldCapped: a 257-byte from/to is refused at validation
// (the m12 entry capped chat_id/username/password; the addresses were
// uncapped up to the 1 MiB body limit). 256 bytes passes.
func TestSmtpFromToFieldCapped(t *testing.T) {
	big := strings.Repeat("a", 257)
	for _, k := range []string{"from", "to"} {
		err := validateProviderUpdateInternal(context.Background(), "smtp", nil, nil,
			map[string]string{k: big}, nil, false)
		if err == nil || !strings.Contains(err.Error(), "too long") {
			t.Fatalf("smtp %s 257 bytes: got (%v), want a too-long refusal", k, err)
		}
	}
	// Boundary: exactly maxProviderFieldLen passes the cap (the address
	// must also be a valid bare address — "@b.co" is 5 bytes, so the
	// local part gets 251 to land exactly on 256).
	addr := strings.Repeat("a", maxProviderFieldLen-5) + "@b.co"
	if err := validateProviderUpdateInternal(context.Background(), "smtp", nil, nil,
		map[string]string{"from": addr}, nil, false); err != nil {
		t.Fatalf("boundary-length from: unexpected error: %v", err)
	}
}

// ---- m10.2: canary_target is trimmed, mapped-form refused, and visible ----

// TestCanaryTargetTrimMappedVisible: the PUT trims to the stored form,
// refuses the IPv4-mapped IPv6 shape (netip.Is4 — To4() let it through),
// and the GET payload reads it back.
func TestCanaryTargetTrimMappedVisible(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	// The valid PUT below warms the new target off the request path
	// (canary-warm-on-target-change): stub the ping seam so the warm
	// cannot reach the real engine and latch EngineDead() for the
	// rest of the suite on a runner where ICMP cannot open.
	pw := NewProbeWorker(db)
	t.Cleanup(pw.stopCancel)
	pw.canaryPing = func(ctx context.Context, ip net.IP) bool { return true }
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	put := func(body string) int {
		req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings",
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Mapped form: refused (was stored — an IPv6 literal the canary would
	// dial as a mapped address).
	if got := put(`{"canary_target":"::ffff:10.0.0.1"}`); got != http.StatusBadRequest {
		t.Fatalf("mapped canary_target: status = %d, want 400", got)
	}
	if got := db.GetSetting("canary_target"); got != "" {
		t.Fatalf("refused PUT still wrote canary_target = %q", got)
	}
	// Padded form: trimmed and stored.
	if got := put(`{"canary_target":" 10.0.0.1 "}`); got != http.StatusOK {
		t.Fatalf("padded canary_target: status = %d, want 200", got)
	}
	if got := db.GetSetting("canary_target"); got != "10.0.0.1" {
		t.Fatalf("stored canary_target = %q, want the trimmed form", got)
	}
	pw.DrainAlerts(2 * time.Second) // join the warm before the DB closes
	// Read-back: the GET payload carries it (was write-only).
	payload, err := srv.settingsPayload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if payload["canary_target"] != "10.0.0.1" {
		t.Fatalf("settingsPayload canary_target = %v, want %q", payload["canary_target"], "10.0.0.1")
	}
}

// ---- m10.3: unknown tls_mode fails permanent BEFORE the dial ----

// TestSmtpUnknownTLSModePreDialPermanent: sendSMTPWith classifies an
// out-of-domain tls_mode as a permanent config error up front — the old
// post-dial default arm burned a connect + banner + the retry ladder.
func TestSmtpUnknownTLSModePreDialPermanent(t *testing.T) {
	pw := &ProbeWorker{}
	cfg := smtpConfig{Host: "127.0.0.1", Port: 1, From: "a@b.co", To: "c@d.co", TLS: "bogus-mode"}
	err := pw.sendSMTPWith(context.Background(), cfg, "s", "b")
	if err == nil {
		t.Fatal("unknown tls_mode: got nil error, want a refusal")
	}
	if !errors.Is(err, errSMTPPermanentConfig) {
		t.Fatalf("unknown tls_mode error not classified permanent: %v", err)
	}
	// Domain values still reach the dial path (a closed port dials and
	// fails on connect — NOT on the mode check).
	cfg.TLS = "auto"
	err = pw.sendSMTPWith(context.Background(), cfg, "s", "b")
	if err != nil && strings.Contains(err.Error(), "unknown tls_mode") {
		t.Fatalf("tls_mode=auto wrongly refused pre-dial: %v", err)
	}
}

// ---- m12: ghost alertMem entry + nested URL redaction ----

// TestRedactErrUnwrapsNestedURLError: every *url.Error layer is unwrapped —
// a nested wrapper keeps its own URL (with the credential) in Error(), so
// returning the outer .Err alone would still leak. The old single-As shape
// returns the mid layer here and fails this pin.
func TestRedactErrUnwrapsNestedURLError(t *testing.T) {
	inner := errors.New("boom")
	mid := &url.Error{Op: "Post", URL: "https://mid-secret.example/hook", Err: inner}
	outer := &url.Error{Op: "Get", URL: "https://outer-secret.example/hook", Err: mid}
	got := redactErr(fmt.Errorf("deliver: %w", outer))
	if got != inner {
		t.Fatalf("redactErr returned %v (%T), want the innermost error", got, got)
	}
	if strings.Contains(got.Error(), "secret") {
		t.Fatalf("redacted error still leaks a URL: %v", got)
	}
	// Single layer: unchanged contract.
	single := &url.Error{Op: "Get", URL: "https://one.example", Err: inner}
	if got := redactErr(single); got != inner {
		t.Fatalf("single-layer redactErr = %v, want %v", got, inner)
	}
	// Non-url error: returned as-is.
	plain := errors.New("plain")
	if got := redactErr(plain); got != plain {
		t.Fatalf("non-url error changed: %v", got)
	}
}

// TestMaybeRealertMissStampGuardSourceShape: the miss-path alertMem write
// is guarded by ctx.Err() == nil (the cancelled-ctx race cannot be driven
// behaviorally — a dead ctx fails the SELECT before the write — so the
// guard is pinned by shape; the live-ctx stamp path is covered by the
// existing realert tests, which fail if the guard is overbroad).
func TestMaybeRealertMissStampGuardSourceShape(t *testing.T) {
	src := readSource(t, "alerts_state.go")
	anchor := "pw.alertMem[c.id] = alertMemEntry{status: ls, ts: t}"
	i := strings.Index(src, anchor)
	if i < 0 {
		t.Fatal("miss-path stamp write not found in alerts_state.go")
	}
	pre := src[max(0, i-220):i]
	if !strings.Contains(pre, "ctx.Err() == nil") {
		t.Fatal("miss-path stamp write is not guarded by ctx.Err() — a concurrent Remove(id) entry can be resurrected")
	}
}

// ---- m13: ops/packaging short-circuits ----

// TestDetectRestartSystemdSkipsWithoutMarker: the systemd-marker guard
// comes BEFORE the is-active probes — a non-systemd host (the Docker
// healthcheck's every-30s path) must answer "" with zero spawns. The
// marker is a DIRECTORY on systemd hosts, so the guard must use the
// dir predicate (fileExists's !IsDir answer is false for it and would
// permanently disable detection); the behavioral arm proves a real
// marker directory does not trip the guard.
func TestDetectRestartSystemdSkipsWithoutMarker(t *testing.T) {
	src := readSource(t, "update_cli.go")
	i := strings.Index(src, "func detectRestartSystemd() string {")
	if i < 0 {
		t.Fatal("detectRestartSystemd not found")
	}
	body := src[i:]
	if j := strings.Index(body[1:], "\nfunc ") + 1; j > 0 {
		body = body[:j]
	}
	guard := strings.Index(body, `dirExists("/run/systemd/system")`)
	probe := strings.Index(body, "systemctlActive(")
	if guard < 0 {
		t.Fatal(`no dirExists("/run/systemd/system") guard — the fileExists predicate answers false for the marker DIRECTORY and would permanently disable systemd detection`)
	}
	if probe < 0 || guard > probe {
		t.Fatal("marker guard must precede the is-active probes")
	}

	// Behavioral discriminator: with a REAL marker directory and a live
	// (stubbed) service, detection must answer the bus — the pre-fix
	// fileExists guard answered "" for the marker directory on every
	// systemd host.
	if runtime.GOOS != "linux" {
		t.Skip("behavioral arm: the fake systemctl is a POSIX sh script (Linux gate only); the source needle above pins the fix everywhere")
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		t.Skip("host has no sd_booted marker directory — the non-skip path cannot be exercised here (stat checked directly, independent of the production predicate)")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	oldSP := systemctlPath
	systemctlPath = func() string { return fake }
	t.Cleanup(func() { systemctlPath = oldSP })
	if got := detectRestartSystemd(); got != "user" {
		t.Fatalf("detectRestartSystemd() = %q with a live user bus and a real marker directory, want \"user\" (the marker guard must not trip on a directory)", got)
	}
}

// TestDirExistsPredicate pins the directory stat predicate: true only for
// an existing directory — the sd_booted marker shape. fileExists answers
// false for it, and a bare os.Stat-error check would answer true for a
// marker FILE shape too.
func TestDirExistsPredicate(t *testing.T) {
	dir := t.TempDir()
	if !dirExists(dir) {
		t.Fatal("dirExists(directory) = false, want true")
	}
	f := filepath.Join(dir, "regular")
	if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if dirExists(f) {
		t.Fatal("dirExists(regular file) = true, want false")
	}
	if dirExists(filepath.Join(dir, "missing")) {
		t.Fatal("dirExists(missing path) = true, want false")
	}
}

// TestInstallerHealthzProbesNativeBinary: HealthzAlive execs the
// installed pulsemon.exe -healthz-http (TLS-aware) — the old plain-HTTP
// probe of localhost:9299 always failed on TLS installs, stalling the
// dashboard and stranding pulsemon.db.preupdate (DB secrets) forever.
func TestInstallerHealthzProbesNativeBinary(t *testing.T) {
	src := readSource(t, "installer/pulsemon.iss")
	i := strings.Index(src, "function HealthzAlive(): Boolean;")
	if i < 0 {
		t.Fatal("HealthzAlive not found")
	}
	body := src[i:]
	if j := strings.Index(body[1:], "\nend;") + 1; j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "{app}\\pulsemon.exe") || !strings.Contains(body, "-healthz-http") {
		t.Fatal("HealthzAlive does not probe the native -healthz-http binary")
	}
	if strings.Contains(body, "Invoke-WebRequest") || strings.Contains(body, "9299") {
		t.Fatal("HealthzAlive still carries the plain-HTTP 9299 probe")
	}
}

// TestWindowsReleaseGatesInstallerExitCode: the pinned Inno Setup install
// is -PassThru'd and its exit code gated — a silent failure used to fall
// through to the runner's preinstalled (unpinned) ISCC.
func TestWindowsReleaseGatesInstallerExitCode(t *testing.T) {
	src := readSource(t, ".github/workflows/windows-release.yml")
	i := strings.Index(src, `Start-Process -FilePath "innosetup-`)
	if i < 0 {
		t.Fatal("pinned installer Start-Process not found")
	}
	seg := src[i:min(len(src), i+600)]
	if !strings.Contains(seg, "-PassThru") {
		t.Fatal("installer Start-Process is not -PassThru'd")
	}
	if !strings.Contains(seg, "ExitCode") || !strings.Contains(seg, "throw") {
		t.Fatal("installer exit code is not gated with a throw")
	}
}

// ---- m14: watchdog zombie + SCM stop checkpoints ----

// TestWatchdogStopperReapsChild: the plain-detach stopper reaps the killed
// child — Kill without Wait leaves a <defunct> zombie for the life of the
// updater process (the stopper runs exactly when the parent lives on,
// after a failed performRestart).
func TestWatchdogStopperReapsChild(t *testing.T) {
	src := readSource(t, "update_watchdog.go")
	i := strings.Index(src, "Plain detach: no unit to stop")
	if i < 0 {
		t.Fatal("plain-detach stopper not found")
	}
	seg := src[i:min(len(src), i+700)]
	if !strings.Contains(seg, "cmd.Process.Kill()") {
		t.Fatal("plain-detach stopper no longer kills")
	}
	if !strings.Contains(seg, "cmd.Wait()") {
		t.Fatal("plain-detach stopper kills without reaping — zombie child")
	}
}

// TestScmStopDrainCheckpoints: startup and Running drain arms wait through
// waitDrain, which ticks CheckPoint with the hint re-armed — the drain (25s)
// + final hygiene (30s) can reach 55s, past a single 40s hint (Error 1053).
// main_windows.go is //go:build windows; pinned at SOURCE level (the
// house pattern for the Windows service pins).
func TestScmStopDrainCheckpoints(t *testing.T) {
	src := readSource(t, "main_windows.go")
	if n := strings.Count(src, "waitDrain()"); n != 4 {
		t.Fatalf("waitDrain() call sites = %d, want 4 (two startup stop arms + two Running arms)", n)
	}
	i := strings.Index(src, "waitDrain := func()")
	if i < 0 {
		t.Fatal("waitDrain closure not found")
	}
	startup := strings.Index(src, "for !readyFired")
	running := strings.Index(src, "s <- svc.Status{State: svc.Running")
	if startup < 0 || running < 0 || running < startup || i > startup {
		t.Fatal("waitDrain must be declared before the startup loop")
	}
	if strings.Contains(src, "stopRequested") {
		t.Fatal("startup stop branches must drain directly; stopRequested is obsolete")
	}
	if n := strings.Count(src[startup:running], "waitDrain()"); n != 2 {
		t.Fatalf("startup waitDrain() call sites = %d, want 2 (Stop/Shutdown and SCM-channel-close)", n)
	}
	seg := src[i:min(len(src), i+500)]
	if !strings.Contains(seg, "CheckPoint: cp") || !strings.Contains(seg, "WaitHint: 40000") {
		t.Fatal("waitDrain does not tick CheckPoint with the hint re-armed")
	}
	if !strings.Contains(seg, "NewTicker") {
		t.Fatal("waitDrain has no checkpoint ticker")
	}
}

// ---- m15: loud fetch, 404-before-405, strict IPv4 targets ----

// TestFetchSensorsReturnsErrorLoud: a failed read surfaces the error (the
// handler logs via respondInternal) — the old nil sentinel 500'd with zero
// log trace.
func TestFetchSensorsReturnsErrorLoud(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.fetchSensors(context.Background()); err == nil {
		t.Fatal("fetchSensors on a closed DB: got nil error, want the read failure returned")
	}
	src := readSource(t, "api_sensors.go")
	if !strings.Contains(src, `respondInternal(w, "read sensors", err)`) {
		t.Fatal("handleSensors does not log the fetch failure via respondInternal")
	}
}

// TestStaticApiUnknownPathIs404Not405: an unknown /api/ path 404s for ANY
// method (the endpoint does not exist); the method gate still 405s
// non-GET/HEAD on real static paths.
func TestStaticApiUnknownPathIs404Not405(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	rr := httptest.NewRecorder()
	srv.handleStatic(rr, httptest.NewRequest(http.MethodPost, "/api/nonexistent", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("POST /api/nonexistent = %d, want 404", rr.Code)
	}
	rr2 := httptest.NewRecorder()
	srv.handleStatic(rr2, httptest.NewRequest(http.MethodPost, "/index.html", nil))
	if rr2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /index.html = %d, want 405 (method gate intact for static paths)", rr2.Code)
	}
}

// TestValidTargetRejectsMappedIPv6: the IPv4-MAPPED IPv6 literal is an
// IPv6 target — netip.Is4 refuses it (To4() let it through).
func TestValidTargetRejectsMappedIPv6(t *testing.T) {
	if validTarget("::ffff:10.0.0.1") {
		t.Fatal("IPv4-mapped IPv6 target accepted — IPv4-only validators must refuse it")
	}
	if !validTarget("10.0.0.1") {
		t.Fatal("plain IPv4 target rejected")
	}
	if validTarget("2001:db8::1") {
		t.Fatal("IPv6 target accepted")
	}
}

// ---- consolidated from batch_s_test.go ----
// batch_s_test.go — batch-S (NIT batch) regression pins, package main.
// One file per batch; each pin names its DECISIONS slug.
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

// ---- consolidated from protocol_edges_test.go ----
func TestCertHostKeyNormalizesDefaultPort(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://Example.COM", "https://example.com:443"},
		{"https://example.com:443", "https://example.com:443"},
		{"http://example.com", "http://example.com:80"},
		{"http://example.com:80", "http://example.com:80"},
		{"https://example.com:8443", "https://example.com:8443"},
		{"https://[::1]", "https://[::1]:443"},
	}
	for _, tc := range tests {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		if got := certHostKey(u); got != tc.want {
			t.Errorf("certHostKey(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestProbeHTTPDrainExactCapReusesConn(t *testing.T) {
	body := bytes.Repeat([]byte("x"), drainBodyCap)
	if len(body) != drainBodyCap {
		t.Fatal("fixture must be exactly drainBodyCap bytes")
	}
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush() // force a chunked response (ContentLength = -1)
		}
		_, _ = w.Write(body)
		if fl != nil {
			fl.Flush()
		}
		// Keep EOF pending after the exact-cap bytes. A cap-only drain stops
		// before this read; cap+1 observes EOF and permits connection reuse.
		time.Sleep(100 * time.Millisecond)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	t.Cleanup(func() {
		rt := httpClient.Transport.(uaRoundTripper)
		rt.base.(*http.Transport).CloseIdleConnections()
		rt.fresh.(*http.Transport).CloseIdleConnections()
	})

	ct := newCertTracker()
	for i := 0; i < 2; i++ {
		if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe %d lost: %v", i+1, res.Err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("server saw %d new connections over two exact-cap probes, want 1 (the second must reuse the drained connection)", got)
	}
}

func TestCanaryTargetRejectsMappedIPv6(t *testing.T) {
	f := newCanaryFixture(t, false)
	for _, mapped := range []string{"::ffff:192.0.2.1", "::ffff:c000:201"} {
		if err := f.db.SetSetting(canaryTargetSetting, mapped); err != nil {
			t.Fatal(err)
		}
		if got := f.pw.canaryTarget(context.Background()); got == nil || got.String() != "192.168.1.1" {
			t.Errorf("canaryTarget with %q = %v, want derived gateway 192.168.1.1", mapped, got)
		}
	}
	if err := f.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	if got := f.pw.canaryTarget(context.Background()); got == nil || got.String() != "10.9.8.7" {
		t.Fatalf("valid IPv4 canary target = %v, want 10.9.8.7", got)
	}
}

func TestParseVerPrereleaseStrict(t *testing.T) {
	bad := []string{
		"v1.2.3-",
		"v1.2.3-alpha..1",
		"v1.2.3-.alpha",
		"v1.2.3--1",
		"v1.2.3-+1",
		"v1.2.3-alpha.+build",
		"v1.2.3-alpha_beta",
	}
	for _, s := range bad {
		if v := parseVer(s); v.ok {
			t.Errorf("parseVer(%q) accepted as %+v", s, v)
		}
	}
	for _, s := range []string{"v1.2.3-beta", "v1.2.3-alpha-beta", "v1.2.3-rc.1", "v1.2.3+build5", "v1.2.3-rc1+build5"} {
		if v := parseVer(s); !v.ok {
			t.Errorf("parseVer(%q) rejected a valid control", s)
		}
	}
}

func TestComparePreReleaseStrict(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"-1", "2", 1}, // signed identifiers are alphanumeric, not numeric
		{"+1", "2", 1},
		{"99999999999999999999", "100000000000000000000", -1}, // no int64 overflow fallback
		{"2", "10", -1},
		{"alpha", "beta", -1},
		{"rc.1", "rc.2", -1},
		{"alpha", "alpha.1", -1},
		{"1", "1", 0},
	}
	for _, tc := range tests {
		if got := comparePreRelease(tc.a, tc.b); got != tc.want {
			t.Errorf("comparePreRelease(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
