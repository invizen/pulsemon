package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestM17UnitEnvVarScopedToActiveBus pins review [m17]#1: the unit-env scan
// stops at the ACTIVE unit's bus. detectRestartSystemd prefers "user"
// (install.sh's default) over "system" when both buses report a live
// pulsemon; the old flat last-wins scan across BOTH scopes let a system
// unit's Environment= silently override the user unit the restart actually
// targets (the priority inversion n6's last-wins change introduced).
func TestM17UnitEnvVarScopedToActiveBus(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows os.UserHomeDir source (M17 Windows CI job)
	u := filepath.Join(home, ".config/systemd/user")
	if err := os.MkdirAll(u, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u, "pulsemon.service"), []byte("[Service]\nEnvironment=PULSEMON_DB=/user.db\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := t.TempDir()
	oldSysDir := systemUnitDir
	systemUnitDir = sys
	t.Cleanup(func() { systemUnitDir = oldSysDir })
	if err := os.WriteFile(filepath.Join(sys, "pulsemon.service"), []byte("[Service]\nEnvironment=PULSEMON_DB=/system.db\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stubUnitEnvBus(t, "user")
	if got := unitEnvVar("PULSEMON_DB"); got != "/user.db" {
		t.Errorf("bus=user: unitEnvVar = %q, want /user.db (the user unit the restart targets must win over the system unit)", got)
	}
	stubUnitEnvBus(t, "system")
	if got := unitEnvVar("PULSEMON_DB"); got != "/system.db" {
		t.Errorf("bus=system: unitEnvVar = %q, want /system.db (the system scope must not see the user unit)", got)
	}
	stubUnitEnvBus(t, "")
	if got := unitEnvVar("PULSEMON_DB"); got != "/system.db" {
		t.Errorf("bus='' (no active service): unitEnvVar = %q, want /system.db (full-scan fallback, last-wins across scopes — the pre-m17 behavior)", got)
	}
}

// TestM17ReleaseShPushesTagBeforeReleaseCreate pins review [m17]#3: the
// annotated tag must be pushed BEFORE `gh release create` — gh would
// otherwise create a remote LIGHTWEIGHT tag at the default branch's HEAD
// (windows-release.yml would then build main's HEAD under the version
// label — supply-chain drift) and the later annotated push would be
// rejected. windows-release.yml's upload retry loop makes the new ordering
// safe (the workflow tolerates the release not existing yet).
func TestM17ReleaseShPushesTagBeforeReleaseCreate(t *testing.T) {
	sh := readSource(t, "release.sh")
	tagIdx := strings.Index(sh, `git tag -a "$VERSION"`)
	pushIdx := strings.Index(sh, `git push origin "$VERSION"`)
	createIdx := strings.Index(sh, `gh release create "$VERSION"`)
	if tagIdx < 0 || pushIdx < 0 || createIdx < 0 {
		t.Fatalf("release.sh must tag, push the tag, then create the release (idx: %d, %d, %d)", tagIdx, pushIdx, createIdx)
	}
	if tagIdx > pushIdx || pushIdx > createIdx {
		t.Errorf("release.sh order must be tag (%d) -> push (%d) -> gh release create (%d): pushing after create lets gh mint a remote lightweight tag at main's HEAD and rejects the annotated push", tagIdx, pushIdx, createIdx)
	}
}

// TestM17LegacyRawBytesSigningRemoved pins review [m17]#4: the legacy
// 2-arg raw-bytes SIGN form is gone — verifyReleaseSignature refuses legacy
// signatures, so a legacy-signed release was uninstallable by every current
// client (the form could only produce broken releases). The 2-arg `sign
// verify` legacy CHECK stays: it verifies OLD artifacts (pinned by
// TestSignVerifyLegacyModeAcceptsRawSig); it creates none.
func TestM17LegacyRawBytesSigningRemoved(t *testing.T) {
	goSrc := readSource(t, "update.go")
	if strings.Contains(goSrc, `form := "legacy raw-bytes"`) {
		t.Error("runSignRelease must not retain the legacy raw-bytes SIGN form")
	}
	if strings.Contains(goSrc, `usage: pulsemon sign release <file> <keyfile> [tag asset-name]`) {
		t.Error("runSignRelease usage must require the manifest form's tag + asset-name args, not the optional legacy form")
	}
	if !strings.Contains(goSrc, `usage: pulsemon sign release <file> <keyfile> <tag> <asset-name>`) {
		t.Error("runSignRelease must document the manifest-only usage")
	}
	sh := readSource(t, "release.sh")
	if strings.Contains(sh, `SIGN_FORMAT="${RELEASE_SIGN_FORMAT:-manifest}"`) || strings.Contains(sh, `[[ "$SIGN_FORMAT" ==`) {
		t.Error("release.sh must not retain the RELEASE_SIGN_FORMAT=legacy escape hatch (it can only produce uninstallable releases)")
	}
}

// TestM17InstallShAddrValidationAndHTTPSHealth pins review [m17]#5:
// PULSEMON_ADDR is validated (allowlist, whole-string match) BEFORE the
// unit file interpolates it into Environment= (unquoted heredoc), and the
// health probe tries https too — an http-only probe false-warned "not
// answering" on TLS installs.
func TestM17InstallShAddrValidationAndHTTPSHealth(t *testing.T) {
	sh := readSource(t, "install.sh")
	valIdx := strings.Index(sh, `grep -qzE '^[]0-9A-Za-z.:[-]+$'`)
	unitIdx := strings.Index(sh, `Environment="PULSEMON_ADDR=$PULSEMON_ADDR"`)
	if valIdx < 0 || unitIdx < 0 {
		t.Fatalf("install.sh must validate PULSEMON_ADDR before the unit file interpolates it (idx: %d, %d)", valIdx, unitIdx)
	}
	if valIdx > unitIdx {
		t.Errorf("the PULSEMON_ADDR allowlist check (%d) must run BEFORE the unit file write (%d) — an invalid value must fail before any file is written", valIdx, unitIdx)
	}
	httpIdx := strings.Index(sh, `curl -sf -g "http://$HOST:$PORT/api/healthz"`)
	httpsIdx := strings.Index(sh, `curl -sfk -g "https://$HOST:$PORT/api/healthz"`)
	warnIdx := strings.Index(sh, "is answering yet")
	if httpIdx < 0 || httpsIdx < 0 || warnIdx < 0 {
		t.Fatalf("the health probe must try http, then https, then warn (idx: %d, %d, %d)", httpIdx, httpsIdx, warnIdx)
	}
	if httpIdx > httpsIdx || httpsIdx > warnIdx {
		t.Errorf("health probe order must be http (%d) -> https (%d) -> warning (%d) — an http-only probe false-warns on TLS installs", httpIdx, httpsIdx, warnIdx)
	}
}
