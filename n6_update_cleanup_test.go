// N6 updater & CLI cleanup pins. Behavioral where the function is reachable
// on the test platform (healthzPayloadOK, unitEnvVar); source-shape for the
// signature-level and platform-specific fixes (downloadAsset's dropped client
// param, the sel.sha ToLower normalization, tryFlock's EINTR retry, the
// Windows processGone ACCESS_DENIED case, and handleUpdate's post-install
// write-deadline refresh).

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- downloadAsset: the dead client param is gone ---

func TestDownloadAssetNoDeadClientParam(t *testing.T) {
	src := readSource(t, "update_verify.go")
	if !strings.Contains(src, "func downloadAsset(ctx context.Context, url, dir string)") {
		t.Fatal("downloadAsset signature should be (url, dir string) — the dead client param was removed")
	}
	if strings.Contains(src, "func downloadAsset(ctx context.Context, client") {
		t.Fatal("downloadAsset still carries a client param")
	}
}

// --- sel.sha is ToLower-normalized on the API-digest path ---

func TestVerifySHANormalizedToLower(t *testing.T) {
	src := readSource(t, "update_verify.go")
	if !strings.Contains(src, "strings.ToLower(strings.TrimPrefix(sel.sha") {
		t.Fatal("verifyDownloadedAsset must ToLower-normalize sel.sha: the GitHub-API-digest path skipped the ToLower the sidecar path applies, so an uppercase published digest produced a false SHA-256 MISMATCH")
	}
}

// --- tryFlock retries unix.EINTR ---

func TestTryFlockRetriesEINTR(t *testing.T) {
	src := readSource(t, "update_lock_unix.go")
	if !strings.Contains(src, "errors.Is(err, unix.EINTR)") {
		t.Fatal("tryFlock must retry on unix.EINTR (async-preemption SIGURG can interrupt the raw flock syscall)")
	}
	if !strings.Contains(src, "continue") {
		t.Fatal("tryFlock's EINTR branch must continue the retry loop")
	}
}

// --- Windows processGone: ERROR_ACCESS_DENIED means EXISTS, not gone ---

func TestWindowsProcessGoneAccessDenied(t *testing.T) {
	src := stripGoComments(readSource(t, "update_detach_windows.go"))
	body, ok := funcBody(src, "processGone")
	if !ok {
		t.Fatal("processGone not found in update_detach_windows.go")
	}
	adIdx := strings.Index(body, "ERROR_ACCESS_DENIED")
	if adIdx < 0 {
		t.Fatal("processGone must special-case ERROR_ACCESS_DENIED (process exists, owned by another user / protected) to mirror Linux's EPERM case")
	}
	// The ACCESS_DENIED branch must return false (exists); a `return true`
	// (gone) before any `return false` would re-introduce the double-spawn.
	seg := body[adIdx:]
	end := strings.Index(seg, "return true")
	if end < 0 || !strings.Contains(seg[:end], "return false") {
		t.Fatal("ERROR_ACCESS_DENIED branch must return false (exists), not true (gone)")
	}
}

// --- handleUpdate refreshes the write deadline AFTER the install work ---

func TestHandleUpdateRefreshesWriteDeadline(t *testing.T) {
	src := readSource(t, "update_api.go")
	if n := strings.Count(src, "SetWriteDeadline"); n < 2 {
		t.Fatalf("handleUpdate must refresh the write deadline after install (found %d SetWriteDeadline calls, want >=2: entry + post-install)", n)
	}
	installIdx := strings.Index(src, "installBinary(")
	if installIdx < 0 {
		t.Fatal("installBinary call not found in update_api.go")
	}
	if last := strings.LastIndex(src, "SetWriteDeadline"); last < installIdx {
		t.Fatal("the write-deadline refresh must come after installBinary (the long-running work), not only at handler entry")
	}
}

// --- healthzPayloadOK: JSON parse + sensors presence ---

func TestHealthzPayloadOKRequiresSensors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"ok with sensors", `{"status":"ok","sensors":5,"probing":2,"time":"x"}`, true},
		{"degraded with sensors", `{"status":"degraded","sensors":0,"icmp_mode":"unavailable"}`, true},
		{"ok without sensors (reverse proxy)", `{"status":"ok"}`, false},
		{"null sensors", `{"status":"ok","sensors":null}`, false},
		{"wrong status", `{"status":"error","sensors":5}`, false},
		{"non-JSON", `not json at all`, false},
		{"HTML error page", `<html><body>502 Bad Gateway</body></html>`, false},
	}
	for _, c := range cases {
		if got := healthzPayloadOK(c.body); got != c.want {
			t.Errorf("%s: healthzPayloadOK(%q) = %v, want %v", c.name, c.body, got, c.want)
		}
	}
}

// --- unitEnvVar helpers: isolated user unit dir under a temp HOME ---

// stubUnitEnvBus pins the unit-env scope probe (the detectRestart var
// convention — a unit test must NEVER run systemctl against the host it
// runs on). "" = no active bus detectable = the full-scan fallback
// ([m17]#1's deterministic shape for tests that plant fake unit files).
func stubUnitEnvBus(t *testing.T, bus string) {
	t.Helper()
	old := detectRestart
	detectRestart = func() string { return bus }
	t.Cleanup(func() { detectRestart = old })
}

func writeTestUnit(t *testing.T, unitBody string) {
	t.Helper()
	stubUnitEnvBus(t, "") // [m17]#1: full-scan fallback (deterministic under scoping)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows os.UserHomeDir source (M17 Windows CI job)
	u := filepath.Join(home, ".config/systemd/user")
	if err := os.MkdirAll(u, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u, "pulsemon.service"), []byte(unitBody), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUnitEnvVarQuotedValueWithSpaces(t *testing.T) {
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB=\"/opt/my db/app.db\"\n")
	if got := unitEnvVar("PULSEMON_DB"); got != "/opt/my db/app.db" {
		t.Errorf("unitEnvVar = %q, want %q (a quoted value containing spaces must survive intact; strings.Fields tore it apart)", got, "/opt/my db/app.db")
	}
}

func TestUnitEnvVarLastWins(t *testing.T) {
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB=/first.db\nEnvironment=PULSEMON_DB=/second.db\n")
	if got := unitEnvVar("PULSEMON_DB"); got != "/second.db" {
		t.Errorf("unitEnvVar = %q, want %q (the last Environment= line wins, matching systemd)", got, "/second.db")
	}
}

func TestUnitEnvVarDropInOverride(t *testing.T) {
	stubUnitEnvBus(t, "") // [m17]#1: full-scan fallback (deterministic under scoping)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows os.UserHomeDir source (M17 Windows CI job)
	u := filepath.Join(home, ".config/systemd/user")
	d := filepath.Join(u, "pulsemon.service.d")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u, "pulsemon.service"), []byte("[Service]\nEnvironment=PULSEMON_DB=/main.db\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "override.conf"), []byte("[Service]\nEnvironment=PULSEMON_DB=/dropin.db\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := unitEnvVar("PULSEMON_DB"); got != "/dropin.db" {
		t.Errorf("unitEnvVar = %q, want %q (a drop-in override must win over the main unit)", got, "/dropin.db")
	}
}
