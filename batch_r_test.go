// batch_r_test.go — batch-R regression pins (m9-m16, external review).
// One file per batch; each finding's pin names its DECISIONS slug.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---- m9.2: the TLS mutation config read is fail-loud ----

// TestLoadListenerCfgErrCtxSurfacesDBError pins the new read: a live DB
// answers the stored port (and the 443 default for an absent key), a
// FAILED read surfaces the error instead of the phantom default.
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
	srv := NewServer(db, NewProbeWorker(db))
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
