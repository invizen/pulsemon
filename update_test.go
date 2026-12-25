package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"pulsemon/internal/store"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tempLeakBefore() map[string]bool {
	entries, _ := os.ReadDir(os.TempDir())
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pulsemon-update-") {
			seen[e.Name()] = true
		}
	}
	return seen
}

// tempLeakAfter reports any pulsemon-update-* file not present in before.
func tempLeakAfter(before map[string]bool) []string {
	entries, _ := os.ReadDir(os.TempDir())
	var leaked []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pulsemon-update-") && !before[e.Name()] {
			leaked = append(leaked, e.Name())
		}
	}
	return leaked
}

// signFixture signs bin's release MANIFEST (tag + asset + sha256 of bin)
// with a fresh ed25519 test key, points the embedded trusted-key set
// (releasePubkeys) at that key for the test's duration (restored in
// t.Cleanup), and returns the hex signature. Inline fixtures that build their
// own release (rather than using serveRelease) use this to satisfy the
// fail-closed authenticity gate in verifyDownloadedAsset. tag and asset MUST
// match the releaseSelection the update path verifies against — a manifest
// signature binds to one (tag, asset, sha) triple, so a mismatch is a refusal.
func signFixture(t *testing.T, bin []byte, tag, asset string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test signing key: %v", err)
	}
	oldPubkeys := releasePubkeys
	releasePubkeys = []byte(hex.EncodeToString(pub) + "\n")
	t.Cleanup(func() { releasePubkeys = oldPubkeys })
	sum := sha256.Sum256(bin)
	return hex.EncodeToString(ed25519.Sign(priv, releaseManifestMessage(tag, asset, hex.EncodeToString(sum[:]))))
}

// serveRelease spins up a fake GitHub releases API that hands out one asset.
// digest is the advertised sha256 (with or without the "sha256:" prefix); when
// it's empty the asset carries no digest, forcing the sidecar path. It returns
// the releases base URL (to point releaseBase at — fetchRelease appends
// "/latest") and the real sha256 of the served binary bytes.
//
// Every fixture is SIGNED: the payload is signed with a fresh ed25519 test key
// and the embedded trusted-key set (releasePubkeys) is pointed at that key for
// the test's duration. This satisfies the fail-closed authenticity gate in
// verifyDownloadedAsset so the tests exercise the update flow (sidecar
// resolution, user-agent, mismatch, install) now that a release without a valid
// .sig is refused. Tests that specifically want the UNSIGNED-refusal behavior
// use the dedicated sig tests in update_sig_test.go.
func serveRelease(t *testing.T, tag, digest string) (string, string) {
	t.Helper()
	// The release fixtures point their assets at the local httptest server
	// (http://127.0.0.1:port), which the production releaseURLAllowed allowlist
	// (https + GitHub hosts only) correctly refuses — C1's initial-URL guard.
	// Stub it here so the download path is exercised; the C1 security pin tests
	// the REAL allowlist directly (selectAssets with http:// / metadata / evil
	// hosts), not via this helper, so the guard stays pinned.
	stubReleaseURLAllowed(t)
	bin := []byte("fake pulsemon binary payload\n")
	real := sha256.Sum256(bin)
	realHex := hex.EncodeToString(real[:])

	// Sign the payload (see signFixture) so the authenticity gate passes.
	sigHex := signFixture(t, bin, tag, targetAsset())

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: tag,
			Assets: []releaseAsset{
				{
					Name: targetAsset(),
					// r.Host carries the 127.0.0.1:port of the test server.
					BrowserDownloadURL: "http://" + r.Host + "/releases/bin",
					Digest:             digest,
				},
				{
					Name:               targetAsset() + ".sig",
					BrowserDownloadURL: "http://" + r.Host + "/releases/bin.sig",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/releases/bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bin)
	})
	mux.HandleFunc("/releases/bin.sig", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(sigHex))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/releases", realHex
}

// serveReleaseVerified is serveRelease with the advertised digest set to the
// payload's REAL sha256, so verification passes and the install path is
// exercised. Returns the releases base URL and the real digest.
func serveReleaseVerified(t *testing.T, tag string) (string, string) {
	t.Helper()
	bin := []byte("fake pulsemon binary payload\n")
	real := sha256.Sum256(bin)
	realHex := hex.EncodeToString(real[:])
	base, _ := serveRelease(t, tag, "sha256:"+realHex)
	return base, realHex
}

// TestRunUpdateCheckOnlyNoLeak pins the check-only contract: `pulsemon update
// check` reports a newer release with exit code 2 WITHOUT downloading or
// installing anything, so no temp file may be left behind.
func TestRunUpdateCheckOnlyNoLeak(t *testing.T) {
	stubReleaseURLAllowed(t)
	base, _ := serveRelease(t, "v9.9.9", "")
	oldBase := releaseBase
	releaseBase = base
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	if got := runUpdate([]string{"check"}); got != 2 {
		t.Fatalf("runUpdate(check) = %d, want 2 (newer available)", got)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("check-only run orphaned temp files: %v", leaked)
	}
}

// TestRunUpdateSHARefusedNoLeak is the direct regression for the os.Exit bug:
// a download that verifies against the WRONG sha256 must be refused (exit 1)
// and its multi-megabyte temp binary must not be orphaned. Before the fix this
// path called os.Exit(1), skipping the deferred os.Remove and leaking the file.
func TestRunUpdateSHARefusedNoLeak(t *testing.T) {
	stubReleaseURLAllowed(t)
	// Advertise a digest that is valid 64-hex but does not match the payload,
	// so verification fails and the install is refused.
	base, _ := serveRelease(t, "v9.9.9", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	oldBase := releaseBase
	releaseBase = base
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	if got := runUpdate([]string{}); got != 1 {
		t.Fatalf("runUpdate on sha mismatch = %d, want 1 (refused)", got)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("sha-mismatch run orphaned temp files: %v", leaked)
	}
}

// TestRunUpdateUpToDate pins the already-current path: a release no newer than
// the running version is a no-op with exit 0 and no download.
func TestRunUpdateUpToDate(t *testing.T) {
	stubReleaseURLAllowed(t)
	// Advertise a digest matching nothing is fine — we never download here.
	base, _ := serveRelease(t, "v9.9.9", "")
	oldBase := releaseBase
	releaseBase = base
	oldVer := Version
	Version = "v9.9.9" // same as the release → not newer
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	if got := runUpdate([]string{}); got != 0 {
		t.Fatalf("runUpdate up to date = %d, want 0", got)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("up-to-date run orphaned temp files: %v", leaked)
	}
}

// TestRunUpdateMissingAsset pins the "release has no matching asset" failure:
// it must return 1, not panic or leak.
func TestRunUpdateMissingAsset(t *testing.T) {
	stubReleaseURLAllowed(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{{Name: "pulsemon-windows-amd64"}}}
		json.NewEncoder(w).Encode(rel)
	}))
	t.Cleanup(srv.Close)
	oldBase := releaseBase
	releaseBase = srv.URL
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	if got := runUpdate([]string{}); got != 1 {
		t.Fatalf("runUpdate missing asset = %d, want 1", got)
	}
}

// TestRunUpdateHelpNoLeak pins that -h/--help prints usage and returns 0
// without doing any network or filesystem work.
func TestRunUpdateHelpNoLeak(t *testing.T) {
	stubReleaseURLAllowed(t)
	before := tempLeakBefore()
	if got := runUpdate([]string{"--help"}); got != 0 {
		t.Fatalf("runUpdate(--help) = %d, want 0", got)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("help run orphaned temp files: %v", leaked)
	}
}

// TestInstallBinarySuccess pins the happy path: content round-trips, the
// destination ends up 0755, and no .pulsemon-swap-* file is left in the dir.
func TestInstallBinarySuccess(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "newbin")
	dst := filepath.Join(dir, "oldbin")
	payload := []byte("new binary bytes\n")
	if err := os.WriteFile(src, payload, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old binary bytes\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installBinary(src, dst, ""); err != nil {
		t.Fatalf("installBinary: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("dst content = %q, want the source payload", got)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Contract change: dst mode is PRESERVED (forced
	// 0755 widened e.g. 0750), with owner-exec always guaranteed — this
	// legacy 0600 dst comes back as 0700, not 0755. POSIX-only: Windows
	// stat carries no permission bits (M17 Windows CI job).
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
		t.Fatalf("dst mode = %o, want 0600 preserved to 0700", fi.Mode().Perm())
	}
	for _, e := range entries(dir, t) {
		if strings.HasPrefix(e, ".pulsemon-swap-") {
			t.Fatalf("leftover swap file %q in %s", e, dir)
		}
	}
}

func entries(dir string, t *testing.T) []string {
	t.Helper()
	ls, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ls {
		out = append(out, e.Name())
	}
	return out
}

// TestInstallBinaryBadSource pins the old mustOpen failure mode: an
// unreadable/nonexistent source must surface a formatted error — not a panic
// (raw runtime trace) — and leave the destination untouched.
func TestInstallBinaryBadSource(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "bin")
	original := []byte("original\n")
	if err := os.WriteFile(dst, original, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "does-not-exist")

	err := installBinary(src, dst, "")
	if err == nil {
		t.Fatal("installBinary with missing source: want error, got nil")
	}
	if !strings.Contains(err.Error(), "open source binary") {
		t.Fatalf("error = %q, want it to carry the formatted 'open source binary' prefix", err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(original) {
		t.Fatalf("dst modified on failed install: %q", got)
	}
	for _, e := range entries(dir, t) {
		if strings.HasPrefix(e, ".pulsemon-swap-") {
			t.Fatalf("failed install left swap file %q", e)
		}
	}
}

// captureOutput runs fn with os.Stdout and os.Stderr captured and returns
// its exit code plus everything it printed (uInfo -> stdout; uWarn/uErr ->
// stderr).
func captureOutput(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	code := fn()
	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, rOut)
	rOut.Close()
	_, _ = io.Copy(&buf, rErr)
	rErr.Close()
	return code, buf.String()
}

// captureStderr is a thin alias kept for the earlier tests that only care
// about stderr; it captures both streams (uInfo happens to write stdout).
func captureStderr(t *testing.T, fn func() int) (int, string) {
	return captureOutput(t, fn)
}

// TestRunUpdateSidecarViaAPIURL pins the fix for the fragile sidecar URL:
// a release whose binary asset carries no browser_download_url (so the
// binary URL is the API endpoint ".../assets/N" — which never ends with the
// asset name) and no API digest must still resolve the sidecar by looking it
// up in rel.Assets. The old string-munged URL
// (".../assets/N" + "pulsemon-linux-amd64.sha256") 404'd and the update was
// refused with "no trusted SHA-256" — so the test asserts the run got PAST
// sidecar resolution all the way to the SHA-256 mismatch (the served sidecar
// deliberately advertises a wrong digest).
func TestRunUpdateSidecarViaAPIURL(t *testing.T) {
	stubReleaseURLAllowed(t)
	bin := "sidecar-path binary payload\n"
	sigHex := signFixture(t, []byte(bin), "v9.9.9", targetAsset())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			// Binary asset: no BrowserDownloadURL → assetURL falls back to
			// a.URL (no asset name in it, like a real ".../assets/N").
			json.NewEncoder(w).Encode(ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
				{Name: targetAsset(), URL: "http://" + r.Host + "/releases/bin"},
				{Name: targetAsset() + ".sha256", URL: "http://" + r.Host + "/releases/sum"},
				{Name: targetAsset() + ".sig", URL: "http://" + r.Host + "/releases/bin.sig"},
			}})
		case strings.HasSuffix(r.URL.Path, "/releases/sum"):
			// Valid 64-hex but wrong on purpose: verification must fail
			// with a MISMATCH, which proves the sidecar was found.
			io.WriteString(w, "0000000000000000000000000000000000000000000000000000000000000000")
		case strings.HasSuffix(r.URL.Path, "/releases/bin.sig"):
			io.WriteString(w, sigHex)
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, bin)
		}
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	code, out := captureStderr(t, func() int { return runUpdate([]string{}) })
	if code != 1 {
		t.Fatalf("runUpdate = %d, want 1 (mismatch refusal): %s", code, out)
	}
	if !strings.Contains(out, "SHA-256 MISMATCH") {
		t.Fatalf("stderr did not reach the mismatch check (sidecar not resolved?): %s", out)
	}
	if strings.Contains(out, "no trusted SHA-256") {
		t.Fatalf("stderr shows the old refusal path: %s", out)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("sidecar path run orphaned temp files: %v", leaked)
	}
}

// TestRunUpdateNoSidecarRefused pins the "no sidecar asset at all" refusal:
// exit 1 with a formatted diagnostic naming the missing sidecar asset — not
// the old "sidecar fetch failed: HTTP 404" from a munged URL.
func TestRunUpdateNoSidecarRefused(t *testing.T) {
	stubReleaseURLAllowed(t)
	sigHex := signFixture(t, []byte("payload\n"), "v9.9.9", targetAsset())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases/latest") {
			json.NewEncoder(w).Encode(ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
				{Name: targetAsset(), URL: "http://" + r.Host + "/releases/bin"},
				{Name: targetAsset() + ".sig", URL: "http://" + r.Host + "/releases/bin.sig"},
			}})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/releases/bin.sig") {
			io.WriteString(w, sigHex)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, "payload\n")
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	code, out := captureStderr(t, func() int { return runUpdate([]string{}) })
	if code != 1 {
		t.Fatalf("runUpdate = %d, want 1 (refused): %s", code, out)
	}
	if !strings.Contains(out, "no trusted SHA-256 sidecar asset found") {
		t.Fatalf("stderr missing the missing-sidecar diagnostic: %s", out)
	}
}

// TestRunUpdateOlderPinCheck pins the check-semantics fix: running v0.1.16
// and checking against an explicit OLDER pin (v0.1.5) must report "target
// version ... is not newer" and exit 0 — NOT "new version available" (exit
// 2), which would mislead automation into treating a downgrade as an update.
func TestRunUpdateOlderPinCheck(t *testing.T) {
	stubReleaseURLAllowed(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tags/v0.1.5") {
			json.NewEncoder(w).Encode(ghRelease{TagName: "v0.1.5", Assets: []releaseAsset{
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin"},
			}})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, "payload\n")
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL
	oldVer := Version
	Version = "v0.1.16" // running a NEWER version than the pin
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	code, out := captureStderr(t, func() int { return runUpdate([]string{"check", "v0.1.5"}) })
	if code != 0 {
		t.Fatalf("check older pin = %d, want 0 (not an update): %s", code, out)
	}
	if strings.Contains(out, "new version available") {
		t.Fatalf("older pin wrongly advertised as an available update: %s", out)
	}
	if !strings.Contains(out, "is not newer than running") {
		t.Fatalf("stderr missing the not-newer diagnostic: %s", out)
	}
}

// TestRunUpdateNewerPinCheck pins the positive side: checking an explicit
// pin that IS newer than the running version still exits 2 with the
// "new version available" warning.
func TestRunUpdateNewerPinCheck(t *testing.T) {
	stubReleaseURLAllowed(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tags/v9.9.9") {
			json.NewEncoder(w).Encode(ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin"},
			}})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, "payload\n")
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	code, out := captureStderr(t, func() int { return runUpdate([]string{"check", "v9.9.9"}) })
	if code != 2 {
		t.Fatalf("check newer pin = %d, want 2: %s", code, out)
	}
	if !strings.Contains(out, "new version available") {
		t.Fatalf("stderr missing the new-version warning: %s", out)
	}
}

// TestTargetAssetFollowsRuntime pins that the asset name is derived from the
// running platform (pulsemon-<GOOS>-<GOARCH>) instead of being hardcoded to
// linux-amd64 — otherwise pulsemon update on an ARM SBC (Pi 4/5, RK3588) fails
// with "release has no pulsemon-linux-amd64 asset" or, worse, would fetch the
// wrong architecture. The override is the DEDICATED PULSEMON_UPDATE_ARCH
// ([m17]#2) — ambient GOARCH (a stray export in a server/CI shell) must NOT
// redirect the asset.
func TestTargetAssetFollowsRuntime(t *testing.T) {
	t.Setenv("PULSEMON_UPDATE_ARCH", "")
	if got, want := targetAsset(), targetAssetName(runtime.GOOS, runtime.GOARCH); got != want {
		t.Fatalf("targetAsset() = %q, want %q", got, want)
	}
	t.Setenv("PULSEMON_UPDATE_ARCH", "arm64")
	if got, want := targetAsset(), targetAssetName(runtime.GOOS, "arm64"); got != want {
		t.Fatalf("targetAsset() with PULSEMON_UPDATE_ARCH=arm64 = %q, want %q", got, want)
	}
	// [m17]#2: ambient GOARCH is IGNORED — only the dedicated var redirects
	// the asset (a stray GOARCH in the server's env used to fetch and
	// install a wrong-arch binary that passes the SHA check).
	t.Setenv("PULSEMON_UPDATE_ARCH", "")
	t.Setenv("GOARCH", "arm64")
	if got, want := targetAsset(), targetAssetName(runtime.GOOS, runtime.GOARCH); got != want {
		t.Fatalf("targetAsset() with ambient GOARCH=arm64 = %q, want the runtime asset %q (ambient GOARCH must not redirect)", got, want)
	}
}

// TestTargetAssetNameWindowsExe pins the asset-name contract: Windows release
// assets carry the .exe extension (the workflow uploads
// pulsemon-windows-amd64.exe + .exe.sha256), so the updater must request
// that exact name. The old bare os/arch join made the first real Windows
// self-update (zendev) fail with "release has no pulsemon-windows-amd64
// asset" even though the asset was on the release.
func TestTargetAssetNameWindowsExe(t *testing.T) {
	if got := targetAssetName("windows", "amd64"); got != "pulsemon-windows-amd64.exe" {
		t.Errorf("windows/amd64 = %q, want pulsemon-windows-amd64.exe", got)
	}
	if got := targetAssetName("linux", "arm64"); got != "pulsemon-linux-arm64" {
		t.Errorf("linux/arm64 = %q, want pulsemon-linux-arm64", got)
	}
}

// TestSelectAssetsARM64 pins the end-to-end selection: with the release
// publishing BOTH amd64 and arm64 assets, PULSEMON_UPDATE_ARCH=arm64 must
// select the arm64 binary AND arm64 sidecar — not the hardcoded amd64 ones.
// The old code looked for "pulsemon-linux-amd64" unconditionally, so on an
// ARM SBC the lookup missed and the update was refused with "release has no
// ... asset".
func TestSelectAssetsARM64(t *testing.T) {
	t.Setenv("PULSEMON_UPDATE_ARCH", "arm64")
	// Windows release assets carry a .exe suffix (targetAssetName); the
	// fixture must name them the way the release does, or the selection
	// lookup misses on Windows and the pin reddens for the fixture, not
	// the selection (first real test-windows run: assetURL = "").
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	amdName := "pulsemon-" + runtime.GOOS + "-amd64" + exe
	armName := "pulsemon-" + runtime.GOOS + "-arm64" + exe
	rel := &ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
		{Name: amdName, BrowserDownloadURL: "https://objects.githubusercontent.com/x/amd64", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Name: amdName + ".sha256", BrowserDownloadURL: "https://objects.githubusercontent.com/x/amd64.sha256"},
		{Name: armName, BrowserDownloadURL: "https://objects.githubusercontent.com/x/arm64", Digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{Name: armName + ".sha256", BrowserDownloadURL: "https://objects.githubusercontent.com/x/arm64.sha256"},
	}}

	sel := selectAssets(rel)
	if sel.assetURL != "https://objects.githubusercontent.com/x/arm64" {
		t.Fatalf("assetURL = %q, want the arm64 binary URL", sel.assetURL)
	}
	if sel.sha != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("sha = %q, want the arm64 digest", sel.sha)
	}
	if sel.sidecarURL != "https://objects.githubusercontent.com/x/arm64.sha256" {
		t.Fatalf("sidecarURL = %q, want the arm64 sidecar URL", sel.sidecarURL)
	}
}

// TestSelectAssetsMissing reports when the platform's asset is absent from
// the release (e.g. an arm64 host and an amd64-only release) so runUpdate can
// surface a clear diagnostic instead of downloading the wrong binary.
func TestSelectAssetsMissing(t *testing.T) {
	t.Setenv("PULSEMON_UPDATE_ARCH", "arm64")
	// .exe-suffixed like the real Windows release (see TestSelectAssetsARM64):
	// the release carries the amd64 asset, the arm64 lookup must miss it.
	amdName := "pulsemon-" + runtime.GOOS + "-amd64"
	if runtime.GOOS == "windows" {
		amdName += ".exe"
	}
	rel := &ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
		{Name: amdName, BrowserDownloadURL: "https://objects.githubusercontent.com/x/amd64"},
	}}
	sel := selectAssets(rel)
	if sel.assetURL != "" {
		t.Fatalf("assetURL = %q, want empty for a release missing the arm64 asset", sel.assetURL)
	}
}

// TestFetchReleaseSendsUserAgent pins the GitHub API etiquette fix: the
// releases lookup must carry an app-specific User-Agent, not the stdlib
// default (Go-http-client/1.1), which GitHub throttles/403s aggressively.
func TestFetchReleaseSendsUserAgent(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ghRelease{TagName: "v9.9.9"})
	}))
	t.Cleanup(srv.Close)
	oldBase := releaseBase
	releaseBase = srv.URL
	oldVer := Version
	Version = "v1.2.3"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	if _, err := fetchRelease(context.Background(), srv.Client(), "latest"); err != nil {
		t.Fatalf("fetchRelease: %v", err)
	}
	if gotUA != "pulsemon-updater/v1.2.3" {
		t.Fatalf("User-Agent = %q, want %q (got %q means the stdlib default or no header)", gotUA, "pulsemon-updater/v1.2.3", gotUA)
	}
}

// TestRunUpdateSendsUserAgentOnAllRequests pins that EVERY outbound request
// on a real update path (the releases lookup AND the asset download) carries
// the app-specific User-Agent — not just the API call. The run goes through
// the SHA-mismatch refusal (exit 1), which is the last network step before
// install, so both request sites are exercised.
func TestRunUpdateSendsUserAgentOnAllRequests(t *testing.T) {
	stubReleaseURLAllowed(t)
	var mu sync.Mutex
	seenUA := map[string]string{} // path -> User-Agent
	sigHex := signFixture(t, []byte("binary bytes\n"), "v9.9.9", targetAsset())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUA[r.URL.Path] = r.Header.Get("User-Agent")
		mu.Unlock()
		switch r.URL.Path {
		case "/releases/latest":
			// No digest on the asset -> forces the sidecar path too, so
			// fetchChecksumSidecar's request is covered as well.
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(ghRelease{
				TagName: "v9.9.9",
				Assets: []releaseAsset{
					{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/bin"},
					{Name: targetAsset() + ".sha256", BrowserDownloadURL: "http://" + r.Host + "/bin.sha256"},
					{Name: targetAsset() + ".sig", BrowserDownloadURL: "http://" + r.Host + "/bin.sig"},
				},
			})
		case "/bin":
			// Wrong payload so verification fails -> exit 1 after the download.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("binary bytes\n"))
		case "/bin.sha256":
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  pulsemon\n"))
		case "/bin.sig":
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(sigHex))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	if got := runUpdate([]string{}); got != 1 {
		t.Fatalf("runUpdate = %d, want 1 (sha mismatch)", got)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("orphaned temp files: %v", leaked)
	}

	want := "pulsemon-updater/v0.0.1"
	mu.Lock()
	defer mu.Unlock()
	for path, ua := range seenUA {
		if ua != want {
			t.Errorf("request %s sent User-Agent %q, want %q", path, ua, want)
		}
	}
	for _, path := range []string{"/releases/latest", "/bin", "/bin.sha256", "/bin.sig"} {
		if _, ok := seenUA[path]; !ok {
			t.Errorf("expected request to %s was not observed", path)
		}
	}
}

// TestFetchChecksumSidecarHexCase pins the strict-lowercase fix: an
// uppercase (or mixed-case) 64-hex digest must be accepted and returned
// normalized to lowercase; non-hex or wrong-length digests are still
// refused. Cases: lowercase; uppercase; mixed-case; uppercase in
// sha256sum format ("digest  name"); a digest containing 'g' (not hex);
// 63 chars; 65 chars; empty body.
func TestFetchChecksumSidecarHexCase(t *testing.T) {
	const lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	const mixed = "0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf"
	cases := []struct {
		body   string
		want   string
		errore bool
	}{
		{lower + "\n", lower, false},
		{upper + "\n", lower, false},
		{mixed + "\n", lower, false},
		{upper + "  pulsemon-linux-amd64\n", lower, false},
		{"0123456789abcdefg123456789abcdef0123456789abcdef0123456789abcdef\n", "", true},
		{lower[:63] + "\n", "", true},
		{lower + "0\n", "", true},
		{"\n", "", true},
	}
	for i, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, tc.body)
		}))
		got, err := fetchChecksumSidecar(context.Background(), srv.Client(), srv.URL)
		srv.Close()
		if tc.errore {
			if err == nil {
				t.Errorf("case %d (%q): got digest %q, want error", i, tc.body, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d (%q): error = %v", i, tc.body, err)
			continue
		}
		if got != tc.want {
			t.Errorf("case %d (%q): digest = %q, want %q", i, tc.body, got, tc.want)
		}
	}
}

// TestRunUpdateUppercaseSidecarAccepted pins the uppercase sidecar
// end-to-end: a sidecar
// asset whose digest is the correct 64-hex length but uppercase must be
// accepted, normalized, and used for verification. Rejecting it
// ("not lowercase hex") would refuse the update with
// "no trusted SHA-256 available" — the run never reaching the
// mismatch check. The same run must reach "SHA-256 MISMATCH" with
// the expected digest printed in lowercase (the sidecar's normalized value).
// The sidecar digest is the uppercase hash of a DIFFERENT payload, so the
// mismatch fires before any install happens.
func TestRunUpdateUppercaseSidecarAccepted(t *testing.T) {
	stubReleaseURLAllowed(t)
	bin := "uppercase sidecar binary payload\n"
	other := sha256.Sum256([]byte("some other payload\n"))
	upperHex := strings.ToUpper(hex.EncodeToString(other[:]))
	sigHex := signFixture(t, []byte(bin), "v9.9.9", targetAsset())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			json.NewEncoder(w).Encode(ghRelease{TagName: "v9.9.9", Assets: []releaseAsset{
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/bin"},
				{Name: targetAsset() + ".sha256", BrowserDownloadURL: "http://" + r.Host + "/bin.sha256"},
				{Name: targetAsset() + ".sig", BrowserDownloadURL: "http://" + r.Host + "/bin.sig"},
			}})
		case "/bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, bin)
		case "/bin.sha256":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, upperHex+"\n")
		case "/bin.sig":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, sigHex)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	oldVer := Version
	Version = "v0.0.1"
	t.Cleanup(func() {
		releaseBase = oldBase
		Version = oldVer
	})

	before := tempLeakBefore()
	code, out := captureStderr(t, func() int { return runUpdate([]string{}) })
	if code != 1 {
		t.Fatalf("runUpdate = %d, want 1 (mismatch refusal): %s", code, out)
	}
	if strings.Contains(out, "no trusted SHA-256") {
		t.Fatalf("uppercase sidecar was refused instead of accepted: %s", out)
	}
	if !strings.Contains(out, "SHA-256 MISMATCH") {
		t.Fatalf("run did not reach the mismatch check: %s", out)
	}
	// The mismatch line prints "expected <digest>" — it must be the
	// sidecar's digest normalized to lowercase.
	wantLine := "expected " + hex.EncodeToString(other[:])
	if !strings.Contains(out, wantLine) {
		t.Fatalf("mismatch did not use the normalized uppercase sidecar: %s", out)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("orphaned temp files: %v", leaked)
	}
}

// TestUnitEnvVarFakeUnit pins the fake-unit fallback: with an
// empty shell env, the CLI reads PULSEMON_ADDR / PULSEMON_DB from the
// pulsemon unit's Environment= lines (user unit first), and shell env still
// wins when set.
func TestUnitEnvVarFakeUnit(t *testing.T) {
	stubUnitEnvBus(t, "") // [m17]#1: full-scan fallback (deterministic under scoping)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows os.UserHomeDir source (M17 Windows CI job)
	t.Setenv("PULSEMON_ADDR", "")
	t.Setenv("PULSEMON_DB", "")

	u := filepath.Join(home, ".config/systemd/user")
	if err := os.MkdirAll(u, 0o755); err != nil {
		t.Fatal(err)
	}
	unit := "[Unit]\nDescription=pulsemon\n[Service]\nEnvironment=\"PULSEMON_ADDR=:9333\"\nEnvironment=PULSEMON_DB=/tmp/pm/fake.db OTHER=1\nExecStart=/usr/bin/pulsemon\n"
	if err := os.WriteFile(filepath.Join(u, "pulsemon.service"), []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := unitEnvVar("PULSEMON_ADDR"); got != ":9333" {
		t.Errorf("unitEnvVar(PULSEMON_ADDR) = %q, want %q (quoted form)", got, ":9333")
	}
	if got := unitEnvVar("PULSEMON_DB"); got != "/tmp/pm/fake.db" {
		t.Errorf("unitEnvVar(PULSEMON_DB) = %q, want %q (space-separated list)", got, "/tmp/pm/fake.db")
	}
	if got := unitEnvVar("OTHER"); got != "1" {
		t.Errorf("unitEnvVar(OTHER) = %q, want %q", got, "1")
	}

	// healthzHostPort must reflect the unit's port when the shell env is empty.
	if h, p := healthzHostPort(); h != "localhost" || p != "9333" {
		t.Errorf("healthzHostPort = (%q, %q), want (localhost, 9333)", h, p)
	}

	// Shell env wins over the unit.
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:9444")
	if h, p := healthzHostPort(); h != "127.0.0.1" || p != "9444" {
		t.Errorf("shell-env precedence broken: (%q, %q)", h, p)
	}

	// healthzDBPath: unit fallback when the shell env is empty.
	if got := healthzDBPath(); got != "/tmp/pm/fake.db" {
		t.Errorf("healthzDBPath = %q, want the unit's path", got)
	}
}

// TestNewerReleasePreReleaseOrdering pins the F17 semver ordering: a final
// release is newer than its own pre-release, pre-releases order among
// themselves, and plain version ordering is unchanged.
func TestNewerReleasePreReleaseOrdering(t *testing.T) {
	cases := []struct {
		release, running string
		want             bool
	}{
		{"v0.4.0", "v0.4.0-rc1", true},  // final beats its own rc (the F17 bug)
		{"v0.4.0-rc1", "v0.3.19", true}, // rc is still newer than the prior release
		{"v0.4.0-rc1", "v0.4.0", false}, // never a "newer" downgrade
		{"v0.4.0-rc2", "v0.4.0-rc1", true},
		{"v0.4.0-rc1", "v0.4.0-rc2", false},
		{"v0.4.0-beta.2", "v0.4.0-beta.10", false}, // numeric ids compare as integers
		{"v0.4.0-alpha", "v0.4.0-1", true},         // numeric sorts below alphanumeric
		{"v0.4.1", "v0.4.0-rc9", true},
		{"v0.4.0", "v0.4.0", false},
		{"v0.4.0", "dev", true},
		{"v0.4.0", "not-a-version", true},
	}
	for _, c := range cases {
		if got := newerRelease(c.release, c.running); got != c.want {
			t.Errorf("newerRelease(%q, %q) = %v, want %v", c.release, c.running, got, c.want)
		}
	}
}

// TestUpdateLockSecondAcquireRejected pins F19: the cross-process update
// lock is exclusive — a second acquire (another process, or a second
// in-process handle) gets errUpdateLockHeld, and releasing the first
// allows the next acquire.
func TestUpdateLockSecondAcquireRejected(t *testing.T) {
	t.Setenv("PULSEMON_DB", filepath.Join(t.TempDir(), "pulsemon.db"))

	f1, err := acquireUpdateLock()
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	_, err = acquireUpdateLock()
	if !errors.Is(err, errUpdateLockHeld) {
		t.Fatalf("second acquire = %v, want errUpdateLockHeld", err)
	}
	f1.Close()

	f2, err := acquireUpdateLock()
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	f2.Close()
}

// TestWatchdogRestoresPrevOnUnhealthy pins I2: with no healthy service
// answering, the watchdog restores <prev> over <dst>.
func TestWatchdogRestoresPrevOnUnhealthy(t *testing.T) {
	stubReleaseURLAllowed(t)
	tmp := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(tmp, "x.db"))
	// Port 1 is closed: every healthz candidate fails fast.
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1")

	prev := filepath.Join(tmp, "pulsemon.prev")
	dst := filepath.Join(tmp, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}

	oD, oP := detectRestart, performRestart
	detectRestart = func() string { return "" } // no live service in the test
	performRestart = func(string, bool) error { return nil }
	defer func() { detectRestart, performRestart = oD, oP }()

	code := runWatchdog(prev, dst, "", 2*time.Second, 0)
	if code != 0 {
		t.Fatalf("runWatchdog exit = %d, want 0 (rollback succeeded)", code)
	}
	b, _ := os.ReadFile(dst)
	if string(b) != "OLD" {
		t.Errorf("dst = %q, want the previous binary (OLD) restored", b)
	}
}

// TestWatchdogNoopWhenHealthy pins I2's success path: a healthy service
// means the watchdog leaves the new binary in place.
func TestWatchdogNoopWhenHealthy(t *testing.T) {
	stubReleaseURLAllowed(t)
	tmp := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(tmp, "x.db"))

	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","sensors":1,"version":"v9.9.9"}`))
	}))
	defer hz.Close()
	t.Setenv("PULSEMON_ADDR", strings.TrimPrefix(hz.URL, "http://"))

	prev := filepath.Join(tmp, "pulsemon.prev")
	dst := filepath.Join(tmp, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}

	oD := detectRestart
	detectRestart = func() string { return "" }
	defer func() { detectRestart = oD }()

	code := runWatchdog(prev, dst, "", 3*time.Second, 0)
	if code != 0 {
		t.Fatalf("runWatchdog exit = %d, want 0 (healthy)", code)
	}
	b, _ := os.ReadFile(dst)
	if string(b) != "NEW" {
		t.Errorf("dst = %q, want the new binary untouched (NEW)", b)
	}
}

// ---- consolidated from checksum_test.go ----

// refChecksum is an INDEPENDENT RFC 1071 one's-complement internet checksum:
// the canonical reference form — byte-by-byte big-endian 16-bit accumulation
// (no binary.Uint16, no shared code with icmpChecksum), odd-length trailing
// byte placed in the HIGH-order position (b[n-1] << 8), then a two-step
// carry fold. If icmpChecksum's odd-length padding or byte handling were
// wrong or architecture-dependent, it would disagree with this reference.
func refChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		sum += w
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	return ^uint16(sum)
}

// TestIcmpChecksumMatchesReference locks icmpChecksum against the
// independent RFC 1071 reference across every length 0..128 (both parities,
// including the 8-byte header / 32-byte message used in practice) plus
// large buffers, with pseudo-random byte values covering the whole 0..255
// range. This is the direct check on the "byte casting bug" claim: a wrong
// odd-length padding would show up here as a mismatch on odd lengths.
func TestIcmpChecksumMatchesReference(t *testing.T) {
	seed := make([]byte, 1000)
	for i := range seed {
		seed[i] = byte(i*37+11) ^ (byte(i>>3) + 1)
	}
	for n := 0; n <= 128; n++ {
		msg := seed[:n]
		if got, want := icmpChecksum(msg), refChecksum(msg); got != want {
			t.Errorf("icmpChecksum(%d bytes) = 0x%04x, reference = 0x%04x", n, got, want)
		}
	}
	for _, n := range []int{255, 256, 1000} {
		msg := seed[:n]
		if got, want := icmpChecksum(msg), refChecksum(msg); got != want {
			t.Errorf("icmpChecksum(%d bytes) = 0x%04x, reference = 0x%04x", n, got, want)
		}
	}
}

// TestIcmpChecksumOddLengthPadding pins the odd-length path specifically:
// a trailing lone byte must be summed as the high-order half-word. Hand-
// computable cases lock the semantics explicitly (not just
// implementation-vs-implementation).
func TestIcmpChecksumOddLengthPadding(t *testing.T) {
	// {0x12}: one half-word 0x1200; ^uint16(0x1200) = 0xedff.
	if got, want := icmpChecksum([]byte{0x12}), uint16(0xedff); got != want {
		t.Errorf("icmpChecksum({0x12}) = 0x%04x, want 0x%04x (trailing byte must be high-order)", got, want)
	}
	// {0x00, 0x12, 0x34}: first 16-bit word 0x0012, trailing odd byte 0x34 in
	// high order (0x3400); sum 0x3412; ^uint16(0x3412) = 0xcbed.
	if got, want := icmpChecksum([]byte{0x00, 0x12, 0x34}), uint16(0xcbed); got != want {
		t.Errorf("icmpChecksum({0x00,0x12,0x34}) = 0x%04x, want 0x%04x", got, want)
	}
	// The real 32-byte probe message (8 header + 24 payload) is even length
	// and its checksum must equal the reference — the exact message every
	// outgoing datagram ping carries.
	hdr := make([]byte, 8)
	msg := append(hdr, probePayload...)
	if got, want := icmpChecksum(msg), refChecksum(msg); got != want {
		t.Errorf("real 32-byte probe message: got 0x%04x want 0x%04x", got, want)
	}
}

// ---- consolidated from knowngood_revoke_test.go ----

// KnownGood-revocation pins: the knownGood (30-day) exemption must not let a
// bucket-sharer (NAT / Docker bridge / VPN gateway collapses clients into
// one throttleKey bucket) pace the per-IP 7/60s cap — 6 guesses / 61s ≈
// 8,500 guesses/day — past the account's 30/hr budget. knownGood is
// revoked after knownGoodRevokeFails failed checks from the bucket
// itself.

// lockAccountFromBurns the account's hourly budget from a NON-exempt
// bucket so the difference between "exempt" and "not exempt" is observable
// through checkUserLock. beginUserAttempt reserves each attempt BEFORE the
// KDF (C3); the 30th crosses the hourly budget and locks the account.
func lockAccountFromBurns(t *testing.T, a *AuthState, user, bucket string) {
	t.Helper()
	for i := 0; i < loginHourFailMax; i++ {
		a.beginUserAttempt(user, bucket)
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock[user]
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatalf("setup: account not locked after %d fails from %s", loginHourFailMax, bucket)
	}
}

// TestKnownGoodRevokedAfterBucketFails: the core security property. With
// the account locked (burned from another bucket), an exempt bucket passes
// — and after knownGoodRevokeFails failed checks from THAT bucket, the
// exemption is gone and the bucket sees the account lockout like any other
// attacker. An unrevoked exemption would run the full knownGoodTTL (30 days)
// no
// matter how many failures the bucket itself produced.
func TestKnownGoodRevokedAfterBucketFails(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// The operator's known-good pair (admin, 10.1.1.5).
	a.loginSuccess("admin", "10.1.1.5")
	// The account budget is burned by an attacker in ANOTHER bucket.
	lockAccountFromBurns(t, a, "admin", "10.2.2.2")

	// While the exemption is active, the exempt bucket passes despite the
	// account lockout; a fresh bucket is locked.
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); !ok {
		t.Fatal("exempt bucket must pass while knownGood is active")
	}
	if ok, _ := a.checkUserLock("admin", "10.2.2.2"); ok {
		t.Fatal("non-exempt bucket must be locked by the account budget")
	}
	// knownGoodRevokeFails failed checks from the exempt bucket itself →
	// the exemption is revoked. m-7: the charge rides ADMISSION
	// (beginUserAttempt kind 2, pre-KDF); recordUserFail only enforces.
	for i := 0; i < knownGoodRevokeFails; i++ {
		if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 2 {
			t.Fatalf("exempt-bucket admission failed (ok=%v kind=%d)", ok, kind)
		}
		a.recordUserFail("admin", "10.1.1.5")
	}
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); ok {
		t.Fatal("bucket must lose the knownGood exemption after N fails of its own")
	}
}

// TestKnownGoodReMintResetsFailCount: the revocation count is "since
// mint" — a successful login (re-mint) resets it, so an operator who typos
// N-1 times, logs in, and typos N-1 more times keeps the exemption.
func TestKnownGoodReMintResetsFailCount(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	a.loginSuccess("admin", "10.1.1.5")
	// m-7: charge rides admission (kind 2), not recordUserFail.
	for i := 0; i < knownGoodRevokeFails-1; i++ {
		if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 2 {
			t.Fatalf("exempt-bucket admission failed (ok=%v kind=%d)", ok, kind)
		}
		a.recordUserFail("admin", "10.1.1.5")
	}
	// Operator logs in again: the exemption re-mints, the count resets.
	a.loginSuccess("admin", "10.1.1.5")
	for i := 0; i < knownGoodRevokeFails-1; i++ {
		if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 2 {
			t.Fatalf("exempt-bucket admission failed (ok=%v kind=%d)", ok, kind)
		}
		a.recordUserFail("admin", "10.1.1.5")
	}
	a.loginThrottle.Lock()
	_, exempt := a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")]
	count := a.loginThrottle.knownGoodFails[knownGoodKey("admin", "10.1.1.5")]
	a.loginThrottle.Unlock()
	if !exempt {
		t.Fatal("re-mint must reset the revocation count — the exemption is gone")
	}
	if count != knownGoodRevokeFails-1 {
		t.Fatalf("revocation count = %d, want %d (reset by the re-mint)", count, knownGoodRevokeFails-1)
	}
}

// TestKnownGoodRevocationScopedToPair: revoking (admin, bucketA) must not
// touch (admin, bucketB) — the exemption is keyed per pair, and a blanket
// per-user revoke would drop the operator's exemption in every other bucket
// (VPN home + office) on one bad stretch in one of them.
func TestKnownGoodRevocationScopedToPair(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	a.loginSuccess("admin", "10.1.1.5")
	a.loginSuccess("admin", "10.1.2.5")
	a.loginThrottle.userLock["admin"] = time.Now().Add(time.Hour)

	// m-7: charge rides admission (kind 2), not recordUserFail.
	for i := 0; i < knownGoodRevokeFails; i++ {
		if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 2 {
			t.Fatalf("exempt-bucket admission failed (ok=%v kind=%d)", ok, kind)
		}
		a.recordUserFail("admin", "10.1.1.5")
	}
	a.loginThrottle.Lock()
	_, aExempt := a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")]
	_, bExempt := a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.2.5")]
	a.loginThrottle.Unlock()
	if aExempt {
		t.Fatal("bucket A's exemption must be revoked after N fails")
	}
	if !bExempt {
		t.Fatal("bucket B's exemption must survive bucket A's revocation")
	}
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); ok {
		t.Fatal("revoked bucket A must see the account lockout")
	}
	if ok, _ := a.checkUserLock("admin", "10.1.2.5"); !ok {
		t.Fatal("bucket B must stay exempt from the account lockout")
	}
}

// TestKnownGoodFailsNotMintedWithoutExemption: the revocation counter must
// stay bounded by knownGood's key space — fails for a pair with NO active
// exemption mint no counter entry (a username-rotation spray must not grow
// knownGoodFails unboundedly).
func TestKnownGoodFailsNotMintedWithoutExemption(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	for i := 0; i < knownGoodRevokeFails+5; i++ {
		a.recordUserFail("admin", "10.9.9.9")
	}
	a.loginThrottle.Lock()
	n := len(a.loginThrottle.knownGoodFails)
	a.loginThrottle.Unlock()
	if n != 0 {
		t.Fatalf("knownGoodFails grew to %d for a non-exempt pair; want 0", n)
	}
}

// ---- consolidated from m10_download_budget_test.go ----

// downloadAsset/fetchRelease must not (a) remove the
// temp file while f is still open (Windows sharing violation strands the temp),
// (b) leave an unchecked f.Close() error, or (c) decode an unbounded body.

func TestFetchReleaseBodyLimitRejected(t *testing.T) {
	body := `{"tag_name":"v9.9.9","assets":[],"padding":"` + strings.Repeat("x", 3<<20) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	defer srv.Close()
	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })
	client := newUpdaterClient(30 * time.Second)
	_, err := fetchRelease(context.Background(), client, "latest")
	if err == nil {
		t.Fatal("fetchRelease accepted a 3 MiB release payload — body must be capped (2 MiB)")
	}
}

func TestDownloadAssetErrorLeavesNoTempFile(t *testing.T) {
	// Deliberately lie about Content-Length: body is 50 bytes, header says 100.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.Write([]byte(strings.Repeat("y", 50)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	_, err := downloadAsset(context.Background(), srv.URL+"/asset", dir)
	if err == nil {
		t.Fatal("downloadAsset must fail on the Content-Length mismatch")
	}
	matches, err := filepath.Glob(filepath.Join(dir, "pulsemon-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("after error, temp files left behind: %v", matches)
	}
}

func TestDownloadAssetCreatesStagedFile(t *testing.T) {
	payload := []byte("m10-ok-payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		w.Write(payload)
	}))
	defer srv.Close()
	dir := t.TempDir()
	got, err := downloadAsset(context.Background(), srv.URL+"/asset", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got)
	if filepath.Dir(got) != dir {
		t.Fatalf("staged in %s; want %s", filepath.Dir(got), dir)
	}
	b, err := os.ReadFile(got)
	if err != nil || string(b) != string(payload) {
		t.Fatalf("staged content = %q (err=%v); want the payload", b, err)
	}
}

func TestDownloadAssetClosesBeforeRemove_SourceShape(t *testing.T) {
	// Every os.Remove(f.Name()) in downloadAsset must be preceded by a
	// f.Close() so the handle is not open at remove time (Windows sharing).
	src, err := os.ReadFile("update_verify.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "func downloadAsset(ctx context.Context, ")
	end := strings.Index(text[start:], "\nfunc ")
	if start < 0 || end < 0 {
		t.Fatal("downloadAsset not found")
	}
	fn := text[start : start+end]
	// every line with os.Remove(f.Name()) must have a f.Close() within the
	// preceding 3 lines.
	lines := strings.Split(fn, "\n")
	for i, ln := range lines {
		if strings.Contains(ln, "os.Remove(f.Name())") {
			window := ""
			for j := i - 3; j < i; j++ {
				if j >= 0 {
					window += lines[j] + "\n"
				}
			}
			if !strings.Contains(window, "f.Close()") {
				t.Errorf("line %d: os.Remove without a preceding f.Close() in the window:\n%s", i+1, window+"  "+ln)
			}
		}
	}
	if !strings.Contains(fn, "if err := f.Close(); err != nil") {
		t.Error("downloadAsset must check f.Close()'s error on the success path")
	}
}

// ---- consolidated from m11_updater_locks_preupdate_test.go ----

// M11 regression pins: the update locks must survive a --no-block restart
// dispatch until the spawning process dies, and the watchdog must never
// silently strand pulsemon.db.preupdate — the unhealthy path restores it
// (or KEEPS it 0600 when a restore is impossible: the manual-restore
// anchor, R1 follow-up adjudication), its early exits drop it, and the
// verifier's restore/rollback failures exit 1.
//
// The defect shape (2026-12-10 review, M11): handleUpdate deferred
// updateMu.Unlock()/lockFile.Close() at handler return — milliseconds
// after performRestart(d, true) returned, while the old server was still
// alive — releasing both locks and inviting a concurrent update to
// overwrite <exe>.prev (the unverified NEW binary) while the watchdog
// still needed it. And the watchdog's unhealthy path rolled back only the
// BINARY: pulsemon.db.preupdate (a full plaintext DB copy) was never
// restored nor deleted, its early exits stranded it, and
// verifySensorsIntactWatchdog had no return value, so a failed restore
// exited 0.
//
// Behavioral pins run on the gate box via the existing runWatchdog
// fixtures (unhealthyWatchdogFixture + the stubbed detectRestart/
// performRestart/serviceStateFn/stopForRestoreFn seams).

// m11Backup writes a fake pre-update backup at the fixture's DB path.
func m11Backup(t *testing.T) string {
	t.Helper()
	bkp := preUpdateBackupPath()
	if err := os.WriteFile(bkp, []byte("PREUPDATE-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	return bkp
}

// TestM11UnhealthyPathRestoresPreUpdateDB: the unhealthy path with a
// backup and a confirmed-stopped service must restore the DB from the
// backup, drop the (now redundant) backup, roll the binary back, and
// restart on the spawn-time bus — exit 0.
func TestM11UnhealthyPathRestoresPreUpdateDB(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)

	var restarted []string
	oD, oP := detectRestart, performRestart
	oS, oStop := serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	stopForRestoreFn = func(string) error {
		t.Error("stopForRestoreFn must not run for a confirmed-stopped service")
		return nil
	}
	t.Cleanup(func() {
		detectRestart, performRestart = oD, oP
		serviceStateFn, stopForRestoreFn = oS, oStop
	})

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (restore + rollback + restart all succeeded)", code)
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "PREUPDATE-DATA" {
		t.Errorf("live DB = %q, want the restored pre-update snapshot", b)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("backup should be dropped after a successful restore (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 1 || restarted[0] != "user" {
		t.Errorf("restarted = %v, want [user] (the spawn-time bus)", restarted)
	}
}

// TestM11UnhealthyPathKeepsBackupWhenRestoreImpossible: the service
// cannot be confirmed stopped (stop denied — the Windows VSA shape) —
// the backup must be KEPT (tightened to 0600) as the manual-restore
// anchor, the live DB untouched, and the binary rollback + restart still
// run. The incomplete DB restore exits 1 so the supervisor reports that
// manual recovery is required.
//
// R1 follow-up (2026-12-10) inverted this pin's contract (was DROPPED):
// dropping interacted with M14's refuse-newer-schema guard — the binary
// rollback lands an OLD binary over a possibly forward-migrated DB, and
// with the backup gone the crash-loop has no recovery artifact. The kept
// copy adds no new exposure class (the live DB holds the same secrets in
// the same directory under the same ACL); 0600 keeps it owner-only.
func TestM11UnhealthyPathKeepsBackupWhenRestoreImpossible(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)
	// Discriminator for the tighten-to-0600: start from a LOOSER mode so
	// the pin reds when the chmod is removed (the fixture writes 0600,
	// which would make a missing chmod invisible).
	if err := os.Chmod(bkp, 0o644); err != nil {
		t.Fatal(err)
	}

	var restarted []string
	oD, oP := detectRestart, performRestart
	oS, oStop := serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	serviceStateFn = func(string) (string, error) { return "running", nil }
	stopForRestoreFn = func(string) error { return errors.New("stop denied (VSA integrity)") }
	t.Cleanup(func() {
		detectRestart, performRestart = oD, oP
		serviceStateFn, stopForRestoreFn = oS, oStop
	})

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (the DB restore was impossible; the binary rollback + restart still run)", code)
	}
	st, err := os.Stat(bkp)
	if err != nil {
		t.Fatalf("backup must be KEPT as the manual-restore anchor when the restore is impossible (stat err = %v)", err)
	}
	// The 0600 tighten is a POSIX contract: Go's os.Chmod on Windows maps
	// only the read-only bit, so stat reports 0666 regardless (Windows
	// secrets protection rides the ACL/icacls layer, out of this pin's
	// scope). The KEEP contract itself is platform-independent and is
	// asserted above (windows-triage-wave-2).
	if runtime.GOOS != "windows" {
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("kept backup mode = %o, want 0600 (the plaintext-secrets copy stays owner-only)", perm)
		}
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "LIVE-DB" {
		t.Errorf("live DB = %q, want LIVE-DB untouched (no restore under a live writer)", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 1 {
		t.Errorf("restarted = %v, want one restart attempt", restarted)
	}
}

// TestM11UnhealthyPathRestoreFailureExits1KeepsBackup: the service is
// confirmed stopped but restoreDatabaseFile fails (a non-empty dir at
// the -wal path — the m16 fail-before-rename trick): exit 1 (the box
// needs a human), the backup KEPT (the manual-restore anchor), the
// binary still rolled back.
func TestM11UnhealthyPathRestoreFailureExits1KeepsBackup(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)
	walDir := dbPath + "-wal"
	if err := os.Mkdir(walDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(walDir, "frame"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	oD, oP := detectRestart, performRestart
	oS := serviceStateFn
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	t.Cleanup(func() { detectRestart, performRestart = oD, oP; serviceStateFn = oS })

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (restore failed — the box needs a human)", code)
	}
	if _, err := os.Stat(bkp); err != nil {
		t.Errorf("backup must be KEPT for manual restore (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (the binary rollback still runs)", b)
	}
}

// TestM11EarlyExitDropsPreUpdateBackup: the old-PID wait times out (the
// spawning server never died — the exact shape a failed performRestart
// produces): exit 1, the stranded backup dropped, the binary untouched
// (its health is not the new one's).
func TestM11EarlyExitDropsPreUpdateBackup(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	bkp := m11Backup(t)
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn sleep: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	oT := wdOldProcTimeout
	wdOldProcTimeout = 150 * time.Millisecond
	t.Cleanup(func() { wdOldProcTimeout = oT })

	code := runWatchdog(prev, dst, "user", time.Second, cmd.Process.Pid)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (old server still alive)", code)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("early exit must drop the stranded backup (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched (the early exit never touches the binary)", b)
	}
}

// TestM11HandleUpdateKeepsLocksUntilRestartSucceeds pins the handler
// side at source level (handleUpdate is an HTTP handler wired to the
// full install machinery — the behavioral surface is the watchdog, and
// the lock invariant it depends on is the contract): keepLocks must
// flip on a successful restart dispatch, the deferred unlocks must be
// guarded by it, and the FAILED-restart branch must drop the safety
// copy (this server keeps serving — no watchdog can ever run).
func TestM11HandleUpdateKeepsLocksUntilRestartSucceeds(t *testing.T) {
	api := readSource(t, "update_api.go")
	if !strings.Contains(api, "keepLocks = true") {
		t.Error("handleUpdate must set keepLocks = true after a successful performRestart dispatch")
	}
	if n := strings.Count(api, "if !keepLocks"); n != 1 {
		t.Errorf("the deferred lockFile close must be guarded by keepLocks exactly once (found %d guards, want 1 — the flock; updateMu is released at handler return because the flock already blocks every re-entry path)", n)
	}
	if strings.Contains(api, "defer lockFile.Close()") {
		t.Error("update_api.go still defers a bare lockFile.Close() — the flock must survive a --no-block dispatch until process exit (M11)")
	}
	iFail := strings.Index(api, "update restart failed after install")
	if iFail < 0 {
		t.Fatal("performRestart-failure branch not found")
	}
	// Clamp the window at EOF: the anchor sits near the end
	// of update_api.go, so a comment-length change before the anchor can
	// push the raw slice past the end and panic the test. The window's
	// intent (the backup drop lives in the failed-restart branch, not
	// somewhere later in the file) survives the clamp. m26 inserted
	// stopWatchdog() + its comment between the anchor and the drop,
	// pushing it past the old 700-byte window — widened to 1200.
	end := iFail + 1200
	if end > len(api) {
		end = len(api)
	}
	if seg := api[iFail:end]; !strings.Contains(seg, "removeStalePreUpdateBackup()") {
		t.Error("the failed-restart branch must drop the stranded safety copy (M11)")
	}
}

// TestHandleUpdateRetainsLockFileForGC pins the mechanism that makes
// keepLocks real (v1.4.0 re-review C2): skipping the deferred Close is
// not enough — an unreachable *os.File is collected, its finalizer
// closes the fd, and the flock dies mid-drain (probe-verified on the
// gate box: GC released the flock within seconds of unreachability; a
// retained reference kept it held). The success branch must store
// lockFile in a package-level slot so it stays reachable until process
// exit. Source-level like the M11 pin (handleUpdate is wired to the
// full install machinery — the behavioral surface is the watchdog).
func TestHandleUpdateRetainsLockFileForGC(t *testing.T) {
	api := readSource(t, "update_api.go")
	if !strings.Contains(api, "heldUpdateLockFile *os.File") {
		t.Error("update_api.go must declare the package-level retention slot for the flock's *os.File (an unreachable file's finalizer closes the fd and releases the flock)")
	}
	i := strings.Index(api, "keepLocks = true")
	if i < 0 {
		t.Fatal("keepLocks = true success branch not found")
	}
	end := i + 700
	if end > len(api) {
		end = len(api)
	}
	if seg := api[i:end]; !strings.Contains(seg, "heldUpdateLockFile = lockFile") {
		t.Error("the keepLocks success branch must retain lockFile in the package-level slot — without it GC finalizes the unreachable *os.File, closes the fd, and releases the flock while this process still drains (the watchdog's guard order waits for this process's exit)")
	}
}

// TestM11VerifierOutcomeGatesExitCode pins the verifier's bool return
// and its call-site gate: a restore/rollback failure must exit 1, every
// failure path must return false, and both early exits must drop the
// stranded backup.
func TestM11VerifierOutcomeGatesExitCode(t *testing.T) {
	wdb := readSource(t, "update_watchdog.go")
	if !strings.Contains(wdb, "func verifySensorsIntactWatchdog(db *store.Store, prevBin, dstBin, bus string, liveCount int) bool") {
		t.Error("verifySensorsIntactWatchdog must return bool (M11)")
	}
	if !strings.Contains(wdb, "if !verifySensorsIntactWatchdog(db, prev, dst, bus, liveCount)") {
		t.Error("runWatchdog must gate its exit code on the verifier's outcome (M11)")
	}
	for _, anchor := range []string{"still alive after", "watchdog: update lock:"} {
		i := strings.Index(wdb, anchor)
		if i < 0 {
			t.Fatalf("early-exit anchor %q not found", anchor)
		}
		if seg := wdb[i : i+500]; !strings.Contains(seg, "removeStalePreUpdateBackup()") {
			t.Errorf("early exit %q does not drop the stranded backup (M11)", anchor)
		}
	}
	for _, anchor := range []string{
		`logLine("cannot stop the running service`,
		`logLine("refusing DB restore`,
		`logLine("DATABASE RESTORE FAILED`,
		`logLine("BINARY ROLLBACK FAILED`,
	} {
		i := strings.Index(wdb, anchor)
		if i < 0 {
			t.Fatalf("verifier failure anchor %q not found", anchor)
		}
		if seg := wdb[i : i+400]; !strings.Contains(seg, "return false") {
			t.Errorf("verifier failure path %q does not return false (M11)", anchor)
		}
	}
}

// ---- M17 (batch P) updater & rollback pins ----

// TestM17WatchdogUnitStopperUsesSystemctlPath pins M17.1: the watchdog's
// unit stopper must resolve systemctl via systemctlPath() — a bare
// "systemctl" bypasses the resolveSystemctl $PATH-hijack protection and
// lets a test's fake-systemctl seam be shadowed by a host binary.
func TestM17WatchdogUnitStopperUsesSystemctlPath(t *testing.T) {
	wdb := stripGoComments(readSource(t, "update_watchdog.go"))
	i := strings.Index(wdb, "func watchdogUnitStopper(")
	if i < 0 {
		t.Fatal("watchdogUnitStopper not found")
	}
	rest := wdb[i:]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		end = len(rest)
	}
	body := rest[:end]
	if strings.Contains(body, `exec.CommandContext(ctx, "systemctl"`) {
		t.Error("watchdogUnitStopper must not invoke a bare \"systemctl\" (M17.1)")
	}
	if !strings.Contains(body, "systemctlPath()") {
		t.Error("watchdogUnitStopper must resolve systemctl via systemctlPath() (M17.1)")
	}
}

// TestM17WatchdogRetriesBusyOpenHealthzDB pins M17.4's two watchdog
// mechanics at source level: the BUSY-family openHealthzDB retry (a
// nil-DB fallback there loses the custom listener_https_port and falsely
// rolls back a healthy custom-port TLS update) and the combined
// waitSensorCount poll replacing the double-poll.
func TestM17WatchdogRetriesBusyOpenHealthzDB(t *testing.T) {
	wdb := stripGoComments(readSource(t, "update_watchdog.go"))
	if !strings.Contains(wdb, "isSqliteBusyErr(dbErr)") {
		t.Error("runWatchdog must retry BUSY-family openHealthzDB failures (M17.4)")
	}
	if !strings.Contains(wdb, "liveCount, ok, detail := restartSensorWait(db, timeout)") {
		t.Error("runWatchdog must use the combined waitSensorCount poll (M17.4)")
	}
}

// TestM17WatchdogDeadServiceBetweenPollsRollsBack pins M17.4's defect
// end-to-end: a service dead at the healthz+count poll must land in the
// unhealthy branch (restore + rollback). The OLD double-poll shape passed
// waitHealthyWithTimeout here (the live server answers) and then the
// verifier's SECOND poll — stubbed dead below, standing in for a service
// that died between the two — returned "the unhealthy path owns it" PAST
// the unhealthy branch: exit 0 with the binary still NEW and .preupdate
// stranded.
func TestM17WatchdogDeadServiceBetweenPollsRollsBack(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	bkp := m11Backup(t)
	// A LIVE healthz server stands in for "the first poll succeeded".
	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","sensors":1,"version":"v9.9.9"}`))
	}))
	defer hz.Close()
	setHealthzTarget(t, hz)
	// PULSEMON_DB is the fixture's nonexistent path — openHealthzDB
	// returns (nil, nil), so the BUSY retry does not engage.

	oD, oP := detectRestart, performRestart
	oS, oStop := serviceStateFn, stopForRestoreFn
	oWait := restartSensorWait
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	stopForRestoreFn = func(string) error { return nil }
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) {
		return 0, false, "service died between polls"
	}
	t.Cleanup(func() {
		detectRestart, performRestart = oD, oP
		serviceStateFn, stopForRestoreFn = oS, oStop
		restartSensorWait = oWait
	})

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (rollback succeeded)", code)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD — a service dead at the combined poll must roll back (the old double-poll exited 0 with the NEW binary in place)", b)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf(".preupdate must be consumed by the unhealthy path (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(os.Getenv("PULSEMON_DB")); string(b) != "PREUPDATE-DATA" {
		t.Errorf("live DB = %q, want the restored pre-update snapshot", b)
	}
}

// TestM17RestartFailureRollsBack pins M17.2: performRestart failing (the
// old service stopped, the new binary in place — Windows StartService on
// a broken/wrong-arch exe, Linux ENOEXEC) must roll the pair back. The
// old shape returned 1 immediately and skipped the rollback entirely.
func TestM17RestartFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1") // dead: the post-rollback poll fails fast
	prev := filepath.Join(dir, "pulsemon.prev")
	dst := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &restartHarness{detectBus: "user", restartErr: errForTest}
	withRestart(t, h)
	oldHT := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oldHT })

	code, out := captureOutput(t, func() int { return handleRestart(dst, true) })
	if code != 1 {
		t.Fatalf("handleRestart = %d, want 1: %s", code, out)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD — a failed restart must roll the binary back (M17.2)", b)
	}
	if !strings.Contains(out, "rolling back to the previous binary") {
		t.Errorf("output missing the rollback line: %s", out)
	}
}

// TestM17RestartPathConsumesPreUpdateDB pins M17.3's success side: a
// successful --restart removes the .preupdate safety copy it wrote — a
// kept copy is a second copy of every DB secret and a stale restore
// baseline.
func TestM17RestartPathConsumesPreUpdateDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	st, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	prev := filepath.Join(dir, "pulsemon.prev")
	dst := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &restartHarness{detectBus: "user"}
	withRestart(t, h)
	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","sensors":0}`))
	}))
	defer hz.Close()
	setHealthzTarget(t, hz)

	code, out := captureOutput(t, func() int { return handleRestart(dst, true) })
	if code != 0 {
		t.Fatalf("handleRestart = %d, want 0: %s", code, out)
	}
	if _, err := os.Stat(preUpdateBackupPath()); !os.IsNotExist(err) {
		t.Errorf(".preupdate must be consumed after a successful update (stat err = %v)", err)
	}
}

// TestM17RestartFailureKeepsCreatedBackupWhenRestoreImpossible pins
// M17.3's failure side AND the creation side at once: --restart writes
// the .preupdate snapshot BEFORE the restart (a forward schema migration
// + binary-only rollback would brick the old binary on
// ver > schemaVersionHead), and when the restore is impossible the
// snapshot is KEPT (0600) as the manual anchor while the binary rollback
// still runs. The old shape never wrote a backup at all.
func TestM17RestartFailureKeepsCreatedBackupWhenRestoreImpossible(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	st, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	prev := filepath.Join(dir, "pulsemon.prev")
	dst := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &restartHarness{detectBus: "user"}
	withRestart(t, h)
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1") // dead healthz → waitHealthy fails
	oldHT := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oldHT })
	// The restore is impossible: the service cannot be confirmed stopped.
	oS, oStop := serviceStateFn, stopForRestoreFn
	serviceStateFn = func(string) (string, error) { return "running", nil }
	stopForRestoreFn = func(string) error { return errors.New("stop denied") }
	t.Cleanup(func() { serviceStateFn, stopForRestoreFn = oS, oStop })

	code, out := captureOutput(t, func() int { return handleRestart(dst, true) })
	if code != 1 {
		t.Fatalf("handleRestart = %d, want 1: %s", code, out)
	}
	bkp := preUpdateBackupPath()
	if _, err := os.Stat(bkp); err != nil {
		t.Fatalf(".preupdate must be KEPT as the manual-restore anchor when the restore is impossible — and handleRestart must have CREATED it (the old shape never wrote one): %v", err)
	}
	if !strings.Contains(out, "KEPT the pre-update backup") {
		t.Errorf("output missing the kept-backup diagnostic: %s", out)
	}
	// The binary rollback still runs (the watchdog's adjudication: the
	// known-good binary is the best available state).
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (the binary rollback runs even when the DB restore is impossible)", b)
	}
}

// TestM17WindowsLockedPrevIsRestartPending pins M17.5 at source level
// (the locked-image behavior is Windows-only; the gate runs GOOS=windows
// vet/build): a locked .prev from a previous staged update must surface
// as errUpdateRestartPending mapped to a 409, not a generic 500.
func TestM17WindowsLockedPrevIsRestartPending(t *testing.T) {
	w := readSource(t, "update_windows.go")
	if !strings.Contains(w, "errUpdateRestartPending") {
		t.Error("backupBinary must return errUpdateRestartPending on a locked .prev (M17.5: the old shape failed with HTTP 500 ERROR_ACCESS_DENIED)")
	}
	api := readSource(t, "update_api.go")
	if !strings.Contains(api, "errors.Is(err, errUpdateRestartPending)") {
		t.Error("handleUpdate must map errUpdateRestartPending (M17.5)")
	}
	if !strings.Contains(api, "http.StatusConflict") {
		t.Error("the restart-pending mapping must answer 409 Conflict (M17.5)")
	}
}

// ---- consolidated from m16_updater_hardening_test.go ----

// Pins for the m16 updater/backup hardening: WAL/shm removal failure
// blocks the DB restore before the rename; the sidecar/signature
// fetchers send the octet-stream Accept; fetchRelease validates the
// response tag; the watchdog spawn runs systemd-run synchronously;
// the pre-update backup is not stranded on dead ends; BackupTo stages
// in a private dir; the Windows seams (stop sentinel, CLI rollback
// helper) are guarded.

func TestRestoreFailsBeforeRenameWhenWalRemovalFails(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.WriteFile(live, []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("BACKUP"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory at the -wal path makes os.Remove fail
	// (ENOTEMPTY) — the fail-before-rename contract (m16).
	walDir := live + "-wal"
	if err := os.Mkdir(walDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(walDir, "frame"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := restoreDatabaseFile(backup, live)
	if err == nil {
		t.Fatal("restoreDatabaseFile succeeded despite the -wal removal failure")
	}
	if !strings.Contains(err.Error(), "-wal") {
		t.Fatalf("error = %v, want it to name the -wal sidecar", err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != "ORIGINAL" {
		t.Fatalf("live DB = %q, want ORIGINAL — the rename must not run after a failed sidecar removal", got)
	}
}

func TestFetchChecksumSidecarSendsOctetStreamAccept(t *testing.T) {
	var gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		// The empty-string SHA-256: a real 64-hex token — the sidecar
		// parser rejects anything shorter (m16 pin fixture).
		_, _ = w.Write([]byte("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  pulsemon-linux-amd64\n"))
	}))
	defer srv.Close()
	digest, err := fetchChecksumSidecar(context.Background(), srv.Client(), srv.URL+"/asset.sha256")
	if err != nil {
		t.Fatalf("fetchChecksumSidecar: %v", err)
	}
	if gotAccept != "application/octet-stream" {
		t.Fatalf("Accept = %q, want application/octet-stream (the API asset endpoint serves JSON without it)", gotAccept)
	}
	if digest != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("digest = %q, want the 64-hex token", digest)
	}
}

func TestFetchReleaseSignatureSendsOctetStreamAccept(t *testing.T) {
	var gotAccept string
	sig := strings.Repeat("ab", 64) // 128 hex chars = 64-byte signature
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte(sig + "\n"))
	}))
	defer srv.Close()
	got, err := fetchReleaseSignature(context.Background(), srv.Client(), srv.URL+"/asset.sig")
	if err != nil {
		t.Fatalf("fetchReleaseSignature: %v", err)
	}
	if gotAccept != "application/octet-stream" {
		t.Fatalf("Accept = %q, want application/octet-stream", gotAccept)
	}
	if len(got) != 64 {
		t.Fatalf("signature length = %d, want 64 bytes", len(got))
	}
}

func TestFetchReleaseValidatesTagName(t *testing.T) {
	cases := []struct {
		name    string
		tagJSON string
		version string
		wantErr bool
	}{
		{"empty tag rejected", `{"tag_name":"","assets":[]}`, "latest", true},
		{"control-char tag rejected", `{"tag_name":"v1.\u0002.3","assets":[]}`, "latest", true},
		{"pinned version must match", `{"tag_name":"v9.9.9","assets":[]}`, "v1.2.3", true},
		{"matching pin accepted", `{"tag_name":"v1.2.3","assets":[]}`, "v1.2.3", false},
		{"latest accepts any valid tag", `{"tag_name":"v2.0.0-rc1","assets":[]}`, "latest", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.tagJSON))
			}))
			defer srv.Close()
			oldBase := releaseBase
			releaseBase = srv.URL + "/releases"
			t.Cleanup(func() { releaseBase = oldBase })
			_, err := fetchRelease(context.Background(), srv.Client(), tc.version)
			if tc.wantErr && err == nil {
				t.Fatal("fetchRelease accepted the release")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("fetchRelease rejected a valid release: %v", err)
			}
		})
	}
}

func TestSpawnWatchdogRunsSystemdRunSynchronously(t *testing.T) {
	src := readSource(t, "update_watchdog.go")
	if !strings.Contains(src, "cmd.Run()") {
		t.Fatal("spawnUpdateWatchdog no longer runs the systemd-run command synchronously (m16)")
	}
	// m26: the plain path still detaches via detachSpawn, but returns a
	// kill-stopper instead of the bare detach error — the systemd path
	// returns the unit stopper.
	if !strings.Contains(src, "detachSpawn(cmd)") {
		t.Fatal("the plain (non-systemd) watchdog path must stay detached")
	}
	if !strings.Contains(src, "cmd.Process.Kill()") {
		t.Fatal("the plain-path stopper is gone — a failed restart cannot reap the orphan (m26)")
	}
	if strings.Index(src, "cmd.Run()") > strings.Index(src, "detachSpawn(cmd)") {
		t.Fatal("the synchronous Run must gate the systemd-run path before the detach fallback")
	}
}

func TestPreUpdateBackupNotStrandedOnDeadEnds(t *testing.T) {
	api := readSource(t, "update_api.go")
	iSpawn := strings.Index(api, "watchdog spawn failed")
	if iSpawn < 0 {
		t.Fatal("spawn-failure branch not found")
	}
	if seg := api[iSpawn : iSpawn+800]; !strings.Contains(seg, "removeStalePreUpdateBackup()") {
		t.Fatal("the spawn-failure branch does not remove the stranded pre-update backup (m16)")
	}
	// M11 added the second call site: the performRestart-FAILURE branch
	// (this server keeps serving — no watchdog can ever run against a
	// process that never died — so the safety copy must not be
	// stranded). Both sites are dead ends with no consumer; a successful
	// spawn still keeps the backup for the watchdog.
	if n := strings.Count(api, "removeStalePreUpdateBackup()"); n != 2 {
		t.Fatalf("removeStalePreUpdateBackup appears %d times in update_api.go, want exactly 2 (spawn-failure + restart-failure branches — a successful spawn keeps the backup for the watchdog)", n)
	}
	wdb := readSource(t, "update_watchdog.go")
	iWant := strings.Index(wdb, "nothing to verify")
	if iWant < 0 {
		t.Fatal("want==0 branch not found")
	}
	if seg := wdb[iWant : iWant+600]; !strings.Contains(seg, "os.Remove(backup)") {
		t.Fatal("the want==0 healthy path does not remove the unused backup (m16)")
	}
}

func TestBackupToStagesInPrivateDir(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	iMk := strings.Index(src, "os.MkdirTemp(filepath.Dir(dst)")
	if iMk < 0 {
		t.Fatal("BackupTo does not stage inside a private MkdirTemp dir (m16)")
	}
	// The doc comment ABOVE BackupTo mentions VACUUM INTO before the
	// function body — search for the Exec call after the staging line,
	// not the first mention in the file.
	if strings.Index(src[iMk:], `s.Exec("VACUUM INTO ?"`) < 0 {
		t.Fatal("BackupTo must stage inside the private dir before VACUUM INTO (m16)")
	}
}

func TestWindowsSeamHardening(t *testing.T) {
	w := readSource(t, "update_windows.go")
	if !strings.Contains(w, "if err != windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL {") {
		t.Fatal("stopWindowsServiceFn does not treat CANNOT_ACCEPT_CTRL as stop-already-in-progress (m16)")
	}
	c := readSource(t, "update_cli.go")
	if !strings.Contains(c, `rollbackBinaryFile(exe+".prev", exe)`) {
		t.Fatal("the CLI auto-rollback does not use the platform rollback helper (m16)")
	}
}

// ---- consolidated from m17_updater_cli_edge_test.go ----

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
	// Needle follows the s-install-addr-underscore widening of the class
	// (the underscore the comment above the gate always promised).
	valIdx := strings.Index(sh, `grep -qzE '^[]0-9A-Za-z._:[-]+$'`)
	unitIdx := strings.Index(sh, `Environment="PULSEMON_ADDR=$PULSEMON_ADDR"`)
	if valIdx < 0 || unitIdx < 0 {
		t.Fatalf("install.sh must validate PULSEMON_ADDR before the unit file interpolates it (idx: %d, %d)", valIdx, unitIdx)
	}
	if valIdx > unitIdx {
		t.Errorf("the PULSEMON_ADDR allowlist check (%d) must run BEFORE the unit file write (%d) — an invalid value must fail before any file is written", valIdx, unitIdx)
	}
	httpIdx := strings.Index(sh, `curl -sf --max-time 5 -g "http://$HOST:$PORT/api/healthz"`)
	httpsIdx := strings.Index(sh, `curl -sfk --max-time 5 -g "https://$HOST:$PORT/api/healthz"`)
	warnIdx := strings.Index(sh, "is answering yet")
	if httpIdx < 0 || httpsIdx < 0 || warnIdx < 0 {
		t.Fatalf("the health probe must try http, then https, then warn (idx: %d, %d, %d)", httpIdx, httpsIdx, warnIdx)
	}
	if httpIdx > httpsIdx || httpsIdx > warnIdx {
		t.Errorf("health probe order must be http (%d) -> https (%d) -> warning (%d) — an http-only probe false-warns on TLS installs", httpIdx, httpsIdx, warnIdx)
	}
}

// ---- consolidated from n6_update_cleanup_test.go ----

// N6 updater & CLI cleanup pins. Behavioral where the function is reachable
// on the test platform (healthzPayloadOK, unitEnvVar); source-shape for the
// signature-level and platform-specific fixes (downloadAsset's dropped client
// param, the sel.sha ToLower normalization, tryFlock's EINTR retry, the
// Windows processGone ACCESS_DENIED case, and handleUpdate's post-install
// write-deadline refresh).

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

// ---- consolidated from review_m12_lifecycle_test.go ----

// review-m12 (2026-12-10 external review batch, updater lifecycle): the
// updater's HTTP fetches ran on context.Background() — a SIGTERM mid-update
// closed the store while the handler's download/install kept running;
// hotReloadCert started cold although tlsKeyPairOK had already validated the
// pair (a renewal mid-write at the first handshake failed the client);
// startListener didn't report whether the port bound (the Windows SCM reported
// Running for an unbound socket); and PULSEMON_RESTARTING leaked into every
// child process. These pins lock all four fixes.

// --- 1. request-context propagation -----------------------------------------

// TestReviewM12FetchReleaseHonorsCtx: a cancelled request context must abort
// the release fetch. Pre-review-m12, fetchRelease built its request on
// context.Background(), so a shutdown could not stop an in-flight fetch —
// the handler kept downloading/installing after the DB closed.
func TestReviewM12FetchReleaseHonorsCtx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hold the response until the client gives up (5s is the test guard).
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()

	oldBase := releaseBase
	releaseBase = srv.URL
	t.Cleanup(func() { releaseBase = oldBase })

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	_, err := fetchRelease(ctx, newUpdaterClient(5*time.Second), "latest")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("fetchRelease with a cancelled ctx = %v, want context.Canceled — the fetch must honour the request context (review-m12)", err)
	}
}

// TestReviewM12UpdaterFetchesThreadCtx: source pin — the API handler threads
// the request context into every updater fetch, and the fetch helpers build
// their requests with NewRequestWithContext (no context-free request left in
// the fetch path).
func TestReviewM12UpdaterFetchesThreadCtx(t *testing.T) {
	api := readSource(t, "update_api.go")
	for _, want := range []string{
		"fetchRelease(r.Context(), client, version)",
		"downloadAsset(r.Context(), sel.assetURL",
		"verifyDownloadedAsset(r.Context(), client, sel, tmp)",
	} {
		if !strings.Contains(api, want) {
			t.Errorf("update_api.go no longer threads the request context: missing %q (review-m12)", want)
		}
	}

	src := readSource(t, "update_verify.go")
	if n := strings.Count(src, "http.NewRequestWithContext(ctx,"); n != 4 {
		t.Errorf("update_verify.go: %d NewRequestWithContext(ctx, ...) sites, want 4 (fetchRelease, fetchChecksumSidecar, downloadAsset, fetchReleaseSignature) (review-m12)", n)
	}
	if strings.Contains(src, "http.NewRequest(") {
		t.Error("update_verify.go still builds a context-free request with http.NewRequest (review-m12)")
	}
}

// --- 2. hot-reload seed ------------------------------------------------------

// TestReviewM12HotReloadCertSeedServesFirstHandshake: tlsKeyPairOK validates
// the pair at startup and DISCARDED it, so hotReloadCert started cold — a
// renewal mid-write when the first client connects failed the handshake even
// though a validated pair was right there. The seed must serve the first
// handshake from the validated pair.
func TestReviewM12HotReloadCertSeedServesFirstHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pulsemon-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// What tlsKeyPairOK does at startup: load + validate the pair.
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load validated pair: %v", err)
	}

	// Renewal mid-write: both files half-written AFTER validation.
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE\nhalf-written"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("half-written"), 0o600); err != nil {
		t.Fatal(err)
	}

	get := hotReloadCert(certPath, keyPath, &pair)
	cert, err := get(&tls.ClientHelloInfo{ServerName: "pulsemon-test"})
	if err != nil {
		t.Fatalf("first handshake on a seeded hotReloadCert = %v, want the validated pair served (review-m12)", err)
	}
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatal("first handshake returned no certificate (review-m12)")
	}
	if !bytes.Equal(cert.Certificate[0], der) {
		t.Error("first handshake served a different certificate than the seeded pair (review-m12)")
	}
}

// --- 3. bound reporting ------------------------------------------------------

// TestReviewM12StartListenerReportsUnboundOnStop: shutdown lands before the
// first bind — startListener must report false so the Windows SCM's onReady
// does not report Running for a socket that never bound.
func TestReviewM12StartListenerReportsUnboundOnStop(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12unbound.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	close(stop) // shutdown already landed — nothing can bind

	if bound := startListener(srv, db, stop); bound {
		t.Error("startListener reported bound although shutdown landed before the first bind (review-m12)")
	}
}

// TestReviewM12RestartingEnvUnsetAfterRead: PULSEMON_RESTARTING marks a
// re-exec child; leaving it set leaks it into every child the process spawns
// (and accumulates across further re-execs). startListener must unset it
// right after reading.
func TestReviewM12RestartingEnvUnsetAfterRead(t *testing.T) {
	t.Setenv("PULSEMON_RESTARTING", "1")

	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12env.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	close(stop)
	startListener(srv, db, stop)

	if v := os.Getenv("PULSEMON_RESTARTING"); v != "" {
		t.Errorf("PULSEMON_RESTARTING = %q after startListener read it, want unset (review-m12)", v)
	}
}

// TestReviewM12OnReadyGatedOnBound: source pin — the SCM's onReady fires only
// for a port that actually bound, and the lifecycle seams stay in place.
func TestReviewM12OnReadyGatedOnBound(t *testing.T) {
	mg := readSource(t, "main.go")
	if !strings.Contains(mg, "bound := startBoundListener(setup, ln)") {
		t.Error("main.go no longer captures startBoundListener's bound report (review-m12)")
	}
	if !strings.Contains(mg, "if bound && onReady != nil {") {
		t.Error("main.go no longer gates onReady on a successful bind (review-m12)")
	}
	if !strings.Contains(mg, `os.Unsetenv("PULSEMON_RESTARTING")`) {
		t.Error(`main.go no longer unsets PULSEMON_RESTARTING after reading it (review-m12)`)
	}
	if !strings.Contains(mg, "func startListener(srv *http.Server, db *store.Store, stop <-chan struct{}) bool {") {
		t.Error("startListener no longer returns the bound report (review-m12)")
	}
	if !strings.Contains(mg, "GetCertificate: hotReloadCert(cfg.certPath, cfg.keyPath, pair)") {
		t.Error("main.go no longer seeds hotReloadCert with the validated pair (review-m12)")
	}
}

// ---- consolidated from selfupdater_test.go ----

// --- Self-updater pins ---
//
// Three defects: (1) installBinary hardlinked the running binary to .prev
// on EVERY platform — on Windows NTFS that link succeeds on a running
// .exe, leaving dst mapped, so swapBinary's rename-over failed with
// ERROR_ACCESS_DENIED and every Windows live update died; the backup is
// now platform-specific (Linux hardlinks, Windows renames). (2) The
// /api/update-check failure backoff was dead code: the suppression window
// was compared against the age of the last SUCCESS (always ≥ TTL after
// expiry) instead of the last ATTEMPT, and cold-cache failures never set
// the failure flag — hammering api.github.com on every 5s poll during
// outages. (3) `sign verify <file> <tag> <asset>` fell through to the
// legacy raw-bytes check when the manifest check failed, letting an
// uninstallable or tag-replayed .sig pass release CI.

// TestBackupBinaryLinuxHardlinks: on Linux the backup must be a HARDLINK —
// after backupBinary BOTH dst and prev exist and point at the same inode.
// A rename (the Windows scheme) would leave dst missing, re-opening the
// power-loss window in which the install boots with NO binary.
func TestBackupBinaryLinuxHardlinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only pin: the hardlink backup scheme is Linux's (update_linux.go). Windows backupBinary renames by design (update_windows.go), which leaves dst missing — the test's own stated premise. The Linux gate still enforces this pin.")
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "bin")
	prev := dst + ".prev"
	if err := os.WriteFile(dst, []byte("old\n"), 0755); err != nil {
		t.Fatal(err)
	}
	// A stale .prev must be replaced, not fatal.
	if err := os.WriteFile(prev, []byte("stale\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := backupBinary(dst, prev); err != nil {
		t.Fatalf("backupBinary: %v", err)
	}
	dfi, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("dst missing after backup (%v) — a rename scheme would do that; Linux must hardlink", err)
	}
	pfi, err := os.Stat(prev)
	if err != nil {
		t.Fatalf("prev missing after backup: %v", err)
	}
	if !os.SameFile(dfi, pfi) {
		t.Fatal("dst and prev are different inodes — the backup is not a hardlink (dst would disappear if this were a rename)")
	}
	content, err := os.ReadFile(prev)
	if err != nil || string(content) != "old\n" {
		t.Fatalf("prev content = %q (err %v), want the OLD binary (stale .prev replaced)", content, err)
	}
}

// updateCheckPollTest scaffolds handleUpdateCheck against a fake GitHub
// that fails every request, with the check-state vars swapped and
// restored.
func updateCheckPollTest(t *testing.T, gh http.Handler) (get func(refresh bool) int, hits func() int) {
	t.Helper()
	var hitCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		gh.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })

	oldCache, oldAt, oldAttempt, oldFailed := updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed
	oldTTL, oldFailTTL := updateCheckTTL, updateCheckFailTTL
	t.Cleanup(func() {
		updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed = oldCache, oldAt, oldAttempt, oldFailed
		updateCheckTTL, updateCheckFailTTL = oldTTL, oldFailTTL
	})
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckAt, updateCheckAttemptAt = time.Time{}, time.Time{}

	db := newTestDB(t)
	s := NewServer(db, NewProbeWorker(db))
	return func(refresh bool) int {
		u := "/api/update-check"
		if refresh {
			u += "?refresh=1"
		}
		req := httptest.NewRequest("GET", u, nil)
		rec := httptest.NewRecorder()
		s.handleUpdateCheck(rec, req)
		return rec.Code
	}, func() int { return hitCount }
}

// TestUpdateCheckColdCacheFailureBackoff: with NO cached result, a failed
// upstream must 503 — and the NEXT poll within the failure window must
// 503 WITHOUT re-fetching. Cold-cache failures that never set
// updateCheckFailed would make every 5s dashboard poll re-hit api.github.com
// during an outage from first boot.
func TestUpdateCheckColdCacheFailureBackoff(t *testing.T) {
	get, hits := updateCheckPollTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))

	if code := get(false); code != http.StatusServiceUnavailable {
		t.Fatalf("cold failure: code=%d, want 503", code)
	}
	if hits() != 1 {
		t.Fatalf("cold failure hit upstream %d times, want 1", hits())
	}
	// Second poll inside updateCheckFailTTL: suppressed, NO upstream hit.
	if code := get(false); code != http.StatusServiceUnavailable {
		t.Fatalf("suppressed cold failure: code=%d, want 503", code)
	}
	if hits() != 1 {
		t.Fatalf("suppressed cold failure hit upstream %d times, want still 1 (the flag must be set on cold failures too)", hits())
	}
}

// TestUpdateCheckFailureBackoffAfterStaleCache: the dead-code killer. The
// failed attempt happens AFTER the cached success has aged past
// updateCheckFailTTL — the exact production shape (30m-old cache, 1m
// failure window). Testing the SUCCESS age for suppression
// would never fire the branch in this shape (the success age is always ≥
// failTTL) and the next poll would re-fetch. The contract measures from the ATTEMPT.
func TestUpdateCheckFailureBackoffAfterStaleCache(t *testing.T) {
	var firstOnly int
	gh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstOnly++
		if firstOnly > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	})
	get, hits := updateCheckPollTest(t, gh)
	updateCheckTTL = time.Millisecond // cache expires immediately
	updateCheckFailTTL = 20 * time.Millisecond

	if code := get(false); code != http.StatusOK {
		t.Fatalf("first check: code=%d, want 200", code)
	}
	// Let the cached success age PAST the failure window.
	time.Sleep(30 * time.Millisecond)
	// Cache is stale: the poll fetches, the fetch FAILS, and the stale
	// result is served. The attempt timestamp is NOW.
	if code := get(false); code != http.StatusOK {
		t.Fatalf("stale-serve check: code=%d, want 200 (stale cached result)", code)
	}
	if hits() != 2 {
		t.Fatalf("upstream hit %d times, want 2 (success + one failed probe)", hits())
	}
	// The killer poll: the success is now ≥ failTTL old (an age-tested
	// suppression would refetch), but the attempt is fresh (suppressed).
	if code := get(false); code != http.StatusOK {
		t.Fatalf("suppressed check: code=%d, want 200 stale", code)
	}
	if hits() != 2 {
		t.Fatalf("suppressed check hit upstream %d times, want still 2 (the backoff must measure from the ATTEMPT, not the success)", hits())
	}
}

// signVerifyFiles stages a release binary + detached .sig in a temp dir
// and returns the binary path.
func signVerifyFiles(t *testing.T, binBytes, sig []byte) string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "pulsemon-linux-amd64")
	if err := os.WriteFile(file, binBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".sig", []byte(hex.EncodeToString(sig)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return file
}

// TestSignVerifyManifestModeRejectsLegacySig: a 4-arg (manifest) verify
// must NOT fall through to the raw-bytes check. A legacy raw-bytes .sig
// is uninstallable by the manifest client and unbound to the tag/asset —
// a fallback to the raw-bytes check would let it pass release CI.
func TestSignVerifyManifestModeRejectsLegacySig(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	file := signVerifyFiles(t, binBytes, ed25519.Sign(priv, binBytes)) // raw-bytes sig
	if rc := runSignRelease([]string{"verify", file, "v0.4.5", "pulsemon-linux-amd64"}); rc != 1 {
		t.Fatalf("legacy raw-bytes .sig passed 4-arg manifest verify (rc=%d) — the fall-through lets unbindable signatures ship", rc)
	}
}

// TestSignVerifyManifestModeAcceptsManifestSig: the happy path — a
// manifest-bound signature verifies in 4-arg mode.
func TestSignVerifyManifestModeAcceptsManifestSig(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	file := signVerifyFiles(t, binBytes, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
	if rc := runSignRelease([]string{"verify", file, "v0.4.5", "pulsemon-linux-amd64"}); rc != 0 {
		t.Fatalf("valid manifest signature rejected in 4-arg mode (rc=%d)", rc)
	}
}

// TestSignVerifyTagReplayRejected: a manifest signature bound to tag
// v0.4.4 must not verify for tag v0.4.5 — the tag/asset binding is the
// point of manifest mode.
func TestSignVerifyTagReplayRejected(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	file := signVerifyFiles(t, binBytes, signManifest(t, priv, "v0.4.4", "pulsemon-linux-amd64", binBytes))
	if rc := runSignRelease([]string{"verify", file, "v0.4.5", "pulsemon-linux-amd64"}); rc != 1 {
		t.Fatalf("tag-replayed signature accepted (rc=%d), want rejected", rc)
	}
}

// TestSignVerifyLegacyModeAcceptsRawSig: 2-arg (legacy) mode keeps the
// raw-bytes check — pre-manifest releases must still verify.
func TestSignVerifyLegacyModeAcceptsRawSig(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	file := signVerifyFiles(t, binBytes, ed25519.Sign(priv, binBytes))
	if rc := runSignRelease([]string{"verify", file}); rc != 0 {
		t.Fatalf("legacy raw-bytes .sig rejected in 2-arg mode (rc=%d) — pre-manifest releases must still verify", rc)
	}
}

// ---- consolidated from update_api_test.go ----

// updateHarness saves and restores every seam the endpoint touches and
// records the restart — the same discipline as restartHarness in
// update_restart_test.go: a unit test must NEVER run systemctl against the
// host it runs on, and the install path must swap a fake binary in a temp
// dir, never the cached test binary.
//
// container selects the Docker-image path (isContainerInstall); the fake
// on-disk binary lives at exePath and starts as "old binary".
type updateHarness struct {
	detectBus string
	restarted []string
	// restartNoBlock records the noBlock argument of each performRestart
	// call, in order (M8: the in-process API path must pass true).
	restartNoBlock []bool
	restartErr     error
	exePath        string
}

func setupUpdateHarness(t *testing.T, container bool) *updateHarness {
	t.Helper()
	h := &updateHarness{}
	dir := t.TempDir()
	h.exePath = filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(h.exePath, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}

	oldContainer := isContainerInstall
	oldExe := runningExecutable
	oldDetect := detectRestart
	oldPerform := performRestart
	t.Cleanup(func() {
		isContainerInstall = oldContainer
		runningExecutable = oldExe
		detectRestart = oldDetect
		performRestart = oldPerform
	})
	isContainerInstall = func() bool { return container }
	runningExecutable = func() (string, error) { return h.exePath, nil }
	detectRestart = func() string { return h.detectBus }
	performRestart = func(bus string, noBlock bool) error {
		h.restarted = append(h.restarted, bus)
		h.restartNoBlock = append(h.restartNoBlock, noBlock)
		return h.restartErr
	}
	return h
}

// updateServer builds a Server with authentication ENABLED (one account):
// the required shape for the update endpoint (it is 403 while auth is
// disabled — TestUpdateRefusedWhenAuthDisabled).
func updateServer(t *testing.T) *Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "update-test-password-1"); err != nil {
		t.Fatal(err)
	}
	return srv
}

func postUpdate(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest("POST", "/api/update", nil)
	} else {
		req = httptest.NewRequest("POST", "/api/update", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.handleUpdate(rec, req)
	return rec
}

func decodeUpdate(t *testing.T, rec *httptest.ResponseRecorder) updateResponse {
	t.Helper()
	var res updateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("response is not updateResponse JSON: %v: %s", err, rec.Body.String())
	}
	return res
}

// TestUpdateContainerMode pins the Docker contract: the endpoint never
// downloads or installs in a container — it answers with the operator
// command (generic default, PULSEMON_UPDATE_CMD override).
func TestUpdateContainerMode(t *testing.T) {
	srv := updateServer(t)

	t.Run("default command", func(t *testing.T) {
		_ = setupUpdateHarness(t, true)
		rec := postUpdate(t, srv, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		res := decodeUpdate(t, rec)
		if res.Status != "container" || res.Command != containerUpdateCommand {
			t.Fatalf("res = %+v, want container + %q", res, containerUpdateCommand)
		}
	})
	t.Run("env override", func(t *testing.T) {
		_ = setupUpdateHarness(t, true)
		t.Setenv("PULSEMON_UPDATE_CMD", "make update && docker compose up -d")
		rec := postUpdate(t, srv, "")
		res := decodeUpdate(t, rec)
		if res.Status != "container" || res.Command != "make update && docker compose up -d" {
			t.Fatalf("res = %+v, want container + overridden command", res)
		}
	})
}

// TestUpdateUpToDate pins the ordering rule: a release not newer than the
// running version is a no-op (200, nothing installed, no restart).
func TestUpdateUpToDate(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	base, _ := serveRelease(t, "v1.0.0", "")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v9.9.9"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if res := decodeUpdate(t, rec); res.Status != "up-to-date" {
		t.Fatalf("res = %+v, want up-to-date", res)
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on an up-to-date check: %q", got)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want none", h.restarted)
	}
}

// TestUpdateMissingPlatformAsset pins the 409 path: a release without an
// asset for this platform installs nothing.
func TestUpdateMissingPlatformAsset(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","assets":[{"name":"pulsemon-sunos-amd64","browser_download_url":"http://127.0.0.1:1/bin"}]}`))
	}))
	defer gh.Close()
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = gh.URL+"/releases", "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	srv := updateServer(t)
	h := setupUpdateHarness(t, false)

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("code = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a missing-asset refusal: %q", got)
	}
}

// TestUpdateHappyPathRestart is the full native path: verified download,
// binary swap, 202 "restarting" with the service restart issued exactly
// once. The 202 must be written BEFORE performRestart (the process dies
// when systemd restarts it), so the recorder must carry the full response.
func TestUpdateHappyPathRestart(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	h.detectBus = "user"
	base, _ := serveReleaseVerified(t, "v9.9.9")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if runtime.GOOS == "windows" {
		// Documented Windows contract (apiAutoRestart=false,
		// update_windows.go): the service's VSA cannot restart its own
		// service, so the in-dashboard update stages the verified binary
		// and answers 200 {status:"installed", hint} — there is NO
		// in-process restart on this platform. Pin the staged contract
		// (the 202+restarting shape below is systemd-only).
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, want 200 (Windows staged-update contract): %s", rec.Code, rec.Body.String())
		}
		res := decodeUpdate(t, rec)
		if res.Status != "installed" || res.Target != "v9.9.9" {
			t.Fatalf("res = %+v, want installed/v9.9.9", res)
		}
		if len(h.restarted) != 0 {
			t.Fatalf("restarted = %v, want none — the Windows in-dashboard update must not attempt an in-process restart", h.restarted)
		}
	} else {
		if rec.Code != http.StatusAccepted {
			t.Fatalf("code = %d, want 202: %s", rec.Code, rec.Body.String())
		}
		res := decodeUpdate(t, rec)
		if res.Status != "restarting" || res.Target != "v9.9.9" || res.Bus != "user" {
			t.Fatalf("res = %+v, want restarting/v9.9.9/user", res)
		}
		if len(h.restarted) != 1 || h.restarted[0] != "user" {
			t.Fatalf("restarted = %v, want [user]", h.restarted)
		}
	}
	// The binary swap itself is platform-independent.
	got, err := os.ReadFile(h.exePath)
	if err != nil || !bytes.Contains(got, []byte("fake pulsemon binary payload")) {
		t.Fatalf("binary not swapped: %v %q", err, got)
	}
}

// TestUpdateInstalledNoService pins the CLI parity rule: with no live
// systemd service the binary is installed but the endpoint must NOT
// auto-restart — it reports "installed" with a manual hint.
func TestUpdateInstalledNoService(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false) // detectBus = ""
	base, _ := serveReleaseVerified(t, "v9.9.9")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	res := decodeUpdate(t, rec)
	if res.Status != "installed" || res.Hint == "" {
		t.Fatalf("res = %+v, want installed + hint", res)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want none (no live service detected)", h.restarted)
	}
	got, _ := os.ReadFile(h.exePath)
	if !bytes.Contains(got, []byte("fake pulsemon binary payload")) {
		t.Fatalf("binary not swapped: %q", got)
	}
}

// TestUpdateStagedWhenAutoRestartDisabled pins the Windows contract at the
// seam Windows init() sets (update_windows.go: apiAutoRestart = false):
// when the platform refuses the in-process auto-restart, a live-service
// update must land in 200 {status:"installed", hint} — the binary IS
// swapped, but NO restart is issued and no 202 is sent. The operator
// restarts the service (the VSA cannot, see windows-update-staged).
func TestUpdateStagedWhenAutoRestartDisabled(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	h.detectBus = "windows-service" // a live service IS detected
	oldAuto := apiAutoRestart
	apiAutoRestart = false // the Windows override
	t.Cleanup(func() { apiAutoRestart = oldAuto })
	base, _ := serveReleaseVerified(t, "v9.9.9")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 (staged, no auto-restart): %s", rec.Code, rec.Body.String())
	}
	res := decodeUpdate(t, rec)
	if res.Status != "installed" || res.Hint == "" {
		t.Fatalf("res = %+v, want installed + hint", res)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want none (the operator restarts the service)", h.restarted)
	}
	got, _ := os.ReadFile(h.exePath)
	if !bytes.Contains(got, []byte("fake pulsemon binary payload")) {
		t.Fatalf("binary not swapped: %q", got)
	}
}

// TestUpdateSHARefused is the endpoint twin of TestRunUpdateSHARefusedNoLeak:
// a download that verifies against the wrong SHA-256 is refused (502) and
// nothing is installed or restarted.
func TestUpdateSHARefused(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	h.detectBus = "user"
	base, _ := serveRelease(t, "v9.9.9", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a sha refusal: %q", got)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want none", h.restarted)
	}
}

// TestUpdateBadVersion pins the pre-validation: a malformed version pin is a
// 400 before any network call (no path traversal into the releases URL).
func TestUpdateBadVersion(t *testing.T) {
	srv := updateServer(t)
	rec := postUpdate(t, srv, `{"version":"../evil"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	rec = postUpdate(t, srv, `{"version":"v bad tag"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

// TestUpdateMethodNotAllowed pins the 405 on non-POST.
func TestUpdateMethodNotAllowed(t *testing.T) {
	srv := updateServer(t)
	rec := httptest.NewRecorder()
	srv.handleUpdate(rec, httptest.NewRequest("GET", "/api/update", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("code = %d, want 405", rec.Code)
	}
}

// TestUpdateRefusedWhenAuthDisabled pins the auth-off refusal: on
// an install where the operator disabled authentication (bootstrapped, zero
// users), POST /api/update must be 403. The self-update path downloads a
// binary, overwrites the running one, and restarts the service, so it is not
// part of the "auth off = fully open" surface: any LAN host could otherwise
// trigger a restart loop, and a compromised upstream release would
// auto-install on every auth-off box. Setup mode (never bootstrapped) is
// already 403 at the auth gate; the CLI (`pulsemon update`) remains the
// operator path in both states.
func TestUpdateRefusedWhenAuthDisabled(t *testing.T) {
	db := newTestDB(t)
	// Bootstrapped with zero users = "auth disabled by the operator"
	// (distinct from fresh-install setup mode, which the gate blocks).
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

// TestUpdateAllowedWhenAuthDisabledAndOptIn pins the opt-in that lifts the
// M1 403: on an operator-disabled (auth-off) install, setting
// allow_unauth_update re-opens POST /api/update without an account — for
// trusted-LAN boxes that deliberately run without authentication. The gate
// is passed (the request reaches the version check and answers up-to-date)
// rather than the M1 403, and nothing is installed.
func TestUpdateAllowedWhenAuthDisabledAndOptIn(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("allow_unauth_update", "1"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	h := setupUpdateHarness(t, false) // native install → reaches the auth gate
	base, _ := serveRelease(t, "v1.0.0", "")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v9.9.9"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 (gate passed, up-to-date): %s", rec.Code, rec.Body.String())
	}
	if res := decodeUpdate(t, rec); res.Status != "up-to-date" {
		t.Fatalf("res = %+v, want up-to-date", res)
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on an up-to-date check: %q", got)
	}
}

// ---- consolidated from update_check_realistic_ttl_test.go ----

// Realistic update-check outage backoff: in production updateCheckTTL (30m,
// the success freshness) > updateCheckFailTTL (1m, the failure suppression).
// The existing TestUpdateCheckStaleOnFailure uses the INVERSE (TTL=1ms,
// FailTTL=1h) to stay fast, which hides the real interaction at stake
// for: after a success that is OLDER than the success TTL, the first failure
// probe must NOT be suppressed by the success's own age (the dead-code
// `time.Since(updateCheckAt) < updateCheckFailTTL` bug), and the failure is
// backoff'd by the SHORTER FailTTL measured from the ATTEMPT (not the success).
// This test pins the realistic ordering by manipulating the timestamps
// directly (no 30m sleep).

func TestUpdateCheckTTLExceedsFailTTLOutageBackoff(t *testing.T) {
	var hits int32
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError) // outage: always fails
	}))
	defer gh.Close()

	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })

	oldCache, oldAt, oldAttempt, oldFailed := updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed
	oldTTL, oldFailTTL := updateCheckTTL, updateCheckFailTTL
	t.Cleanup(func() {
		updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed = oldCache, oldAt, oldAttempt, oldFailed
		updateCheckTTL, updateCheckFailTTL = oldTTL, oldFailTTL
	})
	// Realistic production ratio: success freshness (30m) > failure suppression (1m).
	updateCheckTTL = 30 * time.Minute
	updateCheckFailTTL = 1 * time.Minute

	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	get := func() (int, updateCheckResult) {
		req := httptest.NewRequest("GET", "/api/update-check", nil)
		rec := httptest.NewRecorder()
		srv.handleUpdateCheck(rec, req)
		var res updateCheckResult
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	// Seed a cached success that is OLDER than the success TTL (31m > 30m):
	// the next poll must PROBE upstream (the stale success is not served fresh).
	updateCheckCached = &updateCheckResult{Latest: "v9.9.9"}
	updateCheckAt = time.Now().Add(-31 * time.Minute)
	updateCheckAttemptAt = time.Now().Add(-31 * time.Minute)
	updateCheckFailed = false

	// 1. Expired success + outage: probes upstream, fails, serves stale. The
	//    first failure must NOT be suppressed by the success's own age —
	//    hits goes 0 -> 1.
	code, res := get()
	if code != http.StatusOK || res.Latest != "v9.9.9" || !res.Cached {
		t.Fatalf("expired-success outage: code=%d res=%+v, want 200 stale cached:true", code, res)
	}
	if h := atomic.LoadInt32(&hits); h != 1 {
		t.Fatalf("after the first (expired) failure: hits=%d, want 1 (the first failure must probe, not be suppressed by the success age)", h)
	}

	// 2. Within FailTTL of the attempt: suppressed, NO new upstream hit. This
	//    is the discriminator: the suppression is measured from
	//    updateCheckAttemptAt (fresh), so it holds. The dead-code version
	//    measured from updateCheckAt (31m old) and would NOT suppress here.
	code, res = get()
	if code != http.StatusOK || !res.Cached {
		t.Fatalf("suppressed outage: code=%d res=%+v, want 200 stale cached:true", code, res)
	}
	if h := atomic.LoadInt32(&hits); h != 1 {
		t.Fatalf("within FailTTL: hits=%d, want still 1 (the failure backoff must suppress the retry; measuring from the success time re-opens the outage hammer)", h)
	}

	// 3. After FailTTL elapses (advance the attempt timestamp past 1m): a
	//    retry is attempted.
	updateCheckMu.Lock()
	updateCheckAttemptAt = time.Now().Add(-2 * time.Minute)
	updateCheckMu.Unlock()
	code, res = get()
	if code != http.StatusOK || !res.Cached {
		t.Fatalf("post-FailTTL outage: code=%d res=%+v, want 200 stale cached:true", code, res)
	}
	if h := atomic.LoadInt32(&hits); h != 2 {
		t.Fatalf("after FailTTL: hits=%d, want 2 (the backoff must expire and retry)", h)
	}
}

// ---- consolidated from update_check_test.go ----

// /api/update-check negative caching: a failing GitHub lookup serves the stale
// result (cached:true) and suppresses repeats; ?refresh=1 is throttled.

// TestUpdateCheckStaleOnFailure pins the negative-caching behavior: once a
// good result is cached, a failing GitHub lookup serves the stale result
// with cached:true instead of 503, and the failure is suppressed for
// updateCheckFailTTL (no repeated upstream hits).
func TestUpdateCheckStaleOnFailure(t *testing.T) {
	// Point releaseBase at a server that succeeds once, then fails.
	var hits int
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	}))
	defer gh.Close()

	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })

	oldCache, oldAt, oldFailed := updateCheckCached, updateCheckAt, updateCheckFailed
	oldTTL, oldFailTTL := updateCheckTTL, updateCheckFailTTL
	t.Cleanup(func() {
		updateCheckCached, updateCheckAt, updateCheckFailed = oldCache, oldAt, oldFailed
		updateCheckTTL, updateCheckFailTTL = oldTTL, oldFailTTL
	})
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckTTL = time.Millisecond // force upstream on first call
	updateCheckFailTTL = time.Hour    // failure suppression window for the test

	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	get := func() (int, updateCheckResult) {
		req := httptest.NewRequest("GET", "/api/update-check", nil)
		rec := httptest.NewRecorder()
		srv.handleUpdateCheck(rec, req)
		var res updateCheckResult
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	code, res := get() // hit 1: success, cached fresh
	if code != 200 || res.Latest != "v9.9.9" || res.Cached {
		t.Fatalf("first check: code=%d res=%+v", code, res)
	}

	time.Sleep(2 * time.Millisecond) // let updateCheckTTL expire
	code, res = get()                // upstream attempted, fails -> stale served
	if code != 200 || res.Latest != "v9.9.9" || !res.Cached {
		t.Fatalf("failure path: code=%d res=%+v, want 200 stale cached:true", code, res)
	}
	if hits != 2 {
		t.Fatalf("upstream hit %d times, want 2 (success + one failed probe)", hits)
	}

	code, res = get() // failure suppressed within updateCheckFailTTL: no upstream hit
	if code != 200 || res.Latest != "v9.9.9" || !res.Cached {
		t.Fatalf("suppressed path: code=%d res=%+v, want 200 stale cached:true", code, res)
	}
	if hits != 2 {
		t.Fatalf("upstream hit %d times during failure suppression, want still 2", hits)
	}
}

// TestUpdateCheckRefreshThrottled pins the ?refresh=1 throttle: a refresh
// younger than updateCheckRefreshMinInterval since the last fetch attempt is
// ignored and served from the cache (no new upstream hit), so the endpoint
// can't be used to hammer the GitHub API by repeated refreshes. A refresh
// once the interval has elapsed DOES force a fresh fetch. Without the
// throttle, every ?refresh=1 would bypass the cache and force a
// fetchRelease.
func TestUpdateCheckRefreshThrottled(t *testing.T) {
	var hits int
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	}))
	defer gh.Close()

	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })

	oldCache, oldAt, oldAttempt, oldFailed := updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed
	oldTTL, oldMinRefresh := updateCheckTTL, updateCheckRefreshMinInterval
	t.Cleanup(func() {
		updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed = oldCache, oldAt, oldAttempt, oldFailed
		updateCheckTTL, updateCheckRefreshMinInterval = oldTTL, oldMinRefresh
	})
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckAt, updateCheckAttemptAt = time.Time{}, time.Time{}
	updateCheckTTL = time.Hour // normal polls served from cache, not re-fetched
	// Hour-scale window: the throttle check measures from the START of the
	// first fetch, so a window shorter than the worst-case fetch time
	// (slow CI under -race) lets the immediate refresh through.
	updateCheckRefreshMinInterval = time.Hour

	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	get := func(refresh bool) (int, updateCheckResult) {
		u := "/api/update-check"
		if refresh {
			u += "?refresh=1"
		}
		req := httptest.NewRequest("GET", u, nil)
		rec := httptest.NewRecorder()
		srv.handleUpdateCheck(rec, req)
		var res updateCheckResult
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	// 1. First check (no refresh): fetches and caches. hits=1.
	code, res := get(false)
	if code != 200 || res.Latest != "v9.9.9" || res.Cached {
		t.Fatalf("first check: code=%d res=%+v", code, res)
	}
	if hits != 1 {
		t.Fatalf("first check hit upstream %d times, want 1", hits)
	}

	// 2. Immediate ?refresh=1 (within the min interval): IGNORED — served from
	//    the fresh cache, NO new upstream hit. Without the throttle, this
	//    would force a fetch (hits would become 2).
	code, res = get(true)
	if code != 200 || res.Cached {
		t.Fatalf("throttled refresh: code=%d res=%+v, want 200 served from fresh cache", code, res)
	}
	if hits != 1 {
		t.Fatalf("throttled refresh hit upstream %d times, want still 1 (a refresh within the min interval must be ignored)", hits)
	}

	// 3. After the min interval elapses: ?refresh=1 forces a fresh fetch.
	// Rewind the attempt timestamp past the interval instead of sleeping —
	// the throttle is a property of the timestamp, and a sleep would make
	// the test duration depend on the window.
	updateCheckMu.Lock()
	updateCheckAttemptAt = time.Now().Add(-2 * time.Hour)
	updateCheckMu.Unlock()
	code, res = get(true)
	if code != 200 || res.Cached {
		t.Fatalf("post-interval refresh: code=%d res=%+v", code, res)
	}
	if hits != 2 {
		t.Fatalf("post-interval refresh hit upstream %d times, want 2", hits)
	}
}

// TestUpdateCheckConcurrentPollsCoalesce pins the single-flight fetch: N
// concurrent pollers on a cold/expired cache must produce exactly ONE
// upstream fetch (a mutex alone would serialize them into N sequential
// fetches, and the throttle read of updateCheckAttemptAt would race its
// write).
// The stale-serve path must also answer concurrently under -race.
func TestUpdateCheckConcurrentPollsCoalesce(t *testing.T) {
	var hits int32
	release := make(chan struct{})
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		<-release // hold the flight open so joiners pile onto it
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	}))
	defer gh.Close()

	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })

	oldCache, oldAt, oldAttempt, oldFailed := updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed
	oldTTL, oldFailTTL, oldMinRefresh := updateCheckTTL, updateCheckFailTTL, updateCheckRefreshMinInterval
	t.Cleanup(func() {
		updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed = oldCache, oldAt, oldAttempt, oldFailed
		updateCheckTTL, updateCheckFailTTL, updateCheckRefreshMinInterval = oldTTL, oldFailTTL, oldMinRefresh
	})
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckAt, updateCheckAttemptAt = time.Time{}, time.Time{}
	updateCheckTTL, updateCheckFailTTL = time.Millisecond, time.Millisecond

	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := "/api/update-check"
			if i%2 == 1 {
				// refresh pollers exercise the throttle read concurrent
				// with the fetch leader's write of the attempt timestamp.
				u += "?refresh=1"
			}
			req := httptest.NewRequest("GET", u, nil)
			rec := httptest.NewRecorder()
			srv.handleUpdateCheck(rec, req)
			codes[i] = rec.Code
		}(i)
	}
	time.Sleep(100 * time.Millisecond) // all pollers are inside the flight now
	close(release)
	wg.Wait()

	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("%d concurrent pollers fired %d upstream fetches, want 1 (single-flight)", n, got)
	}
	for i, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("poller %d got %d, want 200", i, c)
		}
	}

	// Stale path concurrently: expire the fresh entry, upstream now fails;
	// a second concurrent wave must all be served 200 (one fetch + shared
	// stale outcome for the joiners).
	gh.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	var wg2 sync.WaitGroup
	codes2 := make([]int, n)
	for i := 0; i < n; i++ {
		wg2.Add(1)
		go func(i int) {
			defer wg2.Done()
			req := httptest.NewRequest("GET", "/api/update-check", nil)
			rec := httptest.NewRecorder()
			srv.handleUpdateCheck(rec, req)
			codes2[i] = rec.Code
		}(i)
	}
	wg2.Wait()
	for i, c := range codes2 {
		if c != http.StatusOK {
			t.Fatalf("stale-path poller %d got %d, want 200 (stale cached result)", i, c)
		}
	}

	// A slow fetch in flight (forced by refresh) must not stall a normal
	// poll that the fresh cache can serve: holding the mutex across the
	// network call would block the poll for the whole fetch.
	updateCheckMu.Lock()
	updateCheckFailed = false
	updateCheckCached = &updateCheckResult{Latest: "v9.9.9"}
	updateCheckAt = time.Now()
	updateCheckMu.Unlock()
	updateCheckTTL = time.Hour // cache is fresh for this wave
	updateCheckRefreshMinInterval = 0
	slow := make(chan struct{})
	go func() {
		w := httptest.NewRecorder()
		srv.handleUpdateCheck(w, httptest.NewRequest("GET", "/api/update-check?refresh=1", nil))
		close(slow)
	}()
	time.Sleep(50 * time.Millisecond) // the refresh is mid-fetch now
	start := time.Now()
	rec := httptest.NewRecorder()
	srv.handleUpdateCheck(rec, httptest.NewRequest("GET", "/api/update-check", nil))
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("normal poll blocked %v behind an in-flight fetch; cache must be served outside the fetch lock", el)
	}
	<-slow
}

// ---- consolidated from update_client_constructor_test.go ----

// C1 pins: the updater must share ONE client constructor (newUpdaterClient)
// that wires releaseCheckRedirect into every client — the handleUpdate and
// handleUpdateCheck paths would build bare &http.Client{Timeout: ...}
// with no CheckRedirect at all, silently following arbitrary redirects.
// The redirect guard must ALSO cap hops (len(via) >= 10) and selectAssets
// must validate initial asset URLs against the same https+GitHub-host
// allowlist (CheckRedirect does NOT run on the first request).

// stubReleaseURLAllowed lets end-to-end runUpdate tests stub the initial-URL
// allowlist for plain-http httptest servers (they are not GitHub hosts).
// Production never stubs this — only tests that exercise the install flow
// over loopback, with the stub restored via t.Cleanup.
func stubReleaseURLAllowed(t *testing.T) {
	t.Helper()
	old := releaseURLAllowed
	releaseURLAllowed = func(u string) bool { return true }
	t.Cleanup(func() { releaseURLAllowed = old })
}

// TestNewUpdaterClientWiresRedirectGuard: updater clients must route
// through newUpdaterClient (which carries releaseCheckRedirect).
func TestNewUpdaterClientWiresRedirectGuard(t *testing.T) {
	for _, f := range []string{"update.go", "update_api.go", "update_check.go"} {
		src := readSource(t, f)
		if strings.Contains(src, "&http.Client{") && !strings.Contains(src, "newUpdaterClient(") {
			t.Errorf("%s builds a bare &http.Client without CheckRedirect — must use newUpdaterClient", f)
		}
	}
	fn, ok := funcBody(stripGoComments(readSource(t, "update_verify.go")), "newUpdaterClient")
	if !ok {
		t.Fatal("newUpdaterClient not found in update_verify.go")
	}
	if !strings.Contains(fn, "releaseCheckRedirect") {
		t.Error("newUpdaterClient must wire releaseCheckRedirect")
	}
}

// TestReleaseCheckRedirectCapsHops: len(via) >= 10 must be refused even
// between allowed hosts (a redirect loop across permitted hosts).
func TestReleaseCheckRedirectCapsHops(t *testing.T) {
	req, err := http.NewRequest("GET", "https://github.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = req
	}
	if err := releaseCheckRedirect(req, via); err == nil {
		t.Error("releaseCheckRedirect with 10 via hops = nil; want hop-cap refusal")
	}
	if err := releaseCheckRedirect(req, via[:9]); err != nil {
		t.Errorf("releaseCheckRedirect with 9 hops = %v; want nil (positive control)", err)
	}
}

// TestSelectAssetsRejectsInitialURLDowngrade: BrowserDownloadURL/URL from
// the release JSON are validated against the https+GitHub allowlist; an
// http:// or off-GitHub initial URL leaves the field empty (hard failure).
func TestSelectAssetsRejectsInitialURLDowngrade(t *testing.T) {
	asset := targetAsset()
	mk := func(u string) *ghRelease {
		return &ghRelease{
			TagName: "v9.0.0",
			Assets: []releaseAsset{
				{Name: asset, URL: u, BrowserDownloadURL: u, Digest: "sha256:deadbeef"},
			},
		}
	}

	for _, u := range []string{
		"http://github.com/invizen/pulsemon/releases/download/v9.0.0/" + asset,
		"https://169.254.169.254/latest/meta-data",
		"https://evil.example.com/steal",
	} {
		sel := selectAssets(mk(u))
		if sel.assetURL != "" {
			t.Errorf("assetURL = %q; want empty (initial URL must be refused)", sel.assetURL)
		}
	}

	// Positive control: https on a permitted host -> accepted.
	sel := selectAssets(mk("https://objects.githubusercontent.com/assets/123"))
	if sel.assetURL != "https://objects.githubusercontent.com/assets/123" {
		t.Errorf("assetURL = %q; want the permitted URL (positive control)", sel.assetURL)
	}
}

// ---- consolidated from update_container_hint_test.go ----

// A Docker install only ever gets the "run docker compose" hint: nothing is
// fetched or swapped, so it is returned whether or not auth is enabled.
func TestFix_UpdateContainerHintWorksWithAuthOff(t *testing.T) {
	d := newTestDB(t)
	srv := NewServer(d, NewProbeWorker(d)) // no users: auth disabled
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer ts.Close()
	origBase, origC := releaseBase, isContainerInstall
	releaseBase, isContainerInstall = ts.URL, func() bool { return true }
	defer func() { releaseBase, isContainerInstall = origBase, origC }()

	rr := httptest.NewRecorder()
	srv.handleUpdate(rr, httptest.NewRequest(http.MethodPost, "/api/update", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"container"`) || !strings.Contains(rr.Body.String(), "docker compose") {
		t.Fatalf("container install, auth off => %d %s, want 200 container hint", rr.Code, rr.Body.String())
	}
	if hits != 0 {
		t.Errorf("container hint made %d network call(s), want 0", hits)
	}
}

// ---- consolidated from update_downgrade_test.go ----

// floorDB returns a fresh test DB with max_version_seen set to floor
// (empty floor = a fresh install with no recorded history).
func floorDB(t *testing.T, floor string) *store.Store {
	t.Helper()
	db := newTestDB(t)
	if floor != "" {
		if err := db.SetSetting(maxVersionSeenSetting, floor); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// TestDowngradeGuard pins the floor's decision table: below the floor is
// refused, at/above it passes, and bookkeeping gaps (no DB, no floor,
// unparseable values) never block an update.
func TestDowngradeGuard(t *testing.T) {
	cases := []struct {
		name    string
		floor   string
		tag     string
		allow   bool
		wantErr bool
	}{
		{"below floor refused", "v0.4.6", "v0.4.5", false, true},
		{"above floor allowed", "v0.4.6", "v0.4.7", false, false},
		{"equal to floor allowed", "v0.4.6", "v0.4.6", false, false},
		{"allow flag overrides", "v0.4.6", "v0.4.5", true, false},
		{"no floor (fresh install) allowed", "", "v0.4.5", false, false},
		{"unparseable floor never blocks", "garbage", "v0.4.5", false, false},
		{"unparseable tag never blocks", "v0.4.6", "not-a-version", false, false},
		{"pre-release below final refused", "v0.5.0", "v0.5.0-rc1", false, true},
		{"major bump above floor allowed", "v0.4.6", "v1.0.0", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var db *store.Store
			if tc.floor != "" {
				db = floorDB(t, tc.floor)
			}
			err := downgradeGuard(db, tc.tag, tc.allow)
			if (err != nil) != tc.wantErr {
				t.Fatalf("downgradeGuard(floor=%q, tag=%q, allow=%v) = %v, wantErr=%v",
					tc.floor, tc.tag, tc.allow, err, tc.wantErr)
			}
		})
	}
	t.Run("nil db never blocks", func(t *testing.T) {
		if err := downgradeGuard(nil, "v0.4.5", false); err != nil {
			t.Fatalf("nil db: %v", err)
		}
	})
}

// TestBumpMaxVersionSeen pins the boot-time bookkeeping: the floor is
// monotonic (a rolled-back box never lowers it) and dev builds record
// nothing, so an unstamped binary can't poison the floor with "dev".
func TestBumpMaxVersionSeen(t *testing.T) {
	oldVer := Version
	t.Cleanup(func() { Version = oldVer })

	t.Run("dev version records nothing", func(t *testing.T) {
		Version = "dev"
		db := floorDB(t, "")
		bumpMaxVersionSeen(db)
		if got := db.GetSetting(maxVersionSeenSetting); got != "" {
			t.Fatalf("dev boot stored %q, want nothing", got)
		}
	})
	t.Run("higher version raises the floor", func(t *testing.T) {
		Version = "v0.5.0"
		db := floorDB(t, "v0.4.6")
		bumpMaxVersionSeen(db)
		if got := db.GetSetting(maxVersionSeenSetting); got != "v0.5.0" {
			t.Fatalf("floor = %q, want v0.5.0", got)
		}
	})
	t.Run("lower version (rollback) never lowers the floor", func(t *testing.T) {
		Version = "v0.4.4"
		db := floorDB(t, "v0.4.6")
		bumpMaxVersionSeen(db)
		if got := db.GetSetting(maxVersionSeenSetting); got != "v0.4.6" {
			t.Fatalf("floor = %q, want v0.4.6 preserved after rollback", got)
		}
	})
	t.Run("nil db is a no-op", func(t *testing.T) {
		Version = "v0.5.0"
		bumpMaxVersionSeen(nil)
	})
}

// stubHealthzDB points openHealthzDB at a fixed test DB so runUpdate's
// guard reads a controlled floor (restored after the test).
func stubHealthzDB(t *testing.T, db *store.Store) {
	t.Helper()
	old := openHealthzDB
	openHealthzDB = func() (*store.Store, error) { return db, nil }
	t.Cleanup(func() { openHealthzDB = old })
}

// TestRunUpdateRefusesDowngradeBelowMaxSeen is the CLI end-to-end: the
// install has run v0.4.6 (recorded at boot), is currently running v0.4.4
// (post-rollback), and the "latest" release is v0.4.5 — NEWER than the
// running version (the ordering rule passes it) but BELOW the floor (the
// guard refuses it). Nothing is downloaded.
func TestRunUpdateRefusesDowngradeBelowMaxSeen(t *testing.T) {
	stubReleaseURLAllowed(t)
	base, _ := serveRelease(t, "v0.4.5", "")
	oldBase := releaseBase
	releaseBase = base
	oldVer := Version
	Version = "v0.4.4"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })
	stubHealthzDB(t, floorDB(t, "v0.4.6"))

	before := tempLeakBefore()
	code, out := captureOutput(t, func() int { return runUpdate([]string{}) })
	if code != 1 {
		t.Fatalf("runUpdate on a below-floor release = %d, want 1: %s", code, out)
	}
	if !strings.Contains(out, "below the highest version") {
		t.Fatalf("output lacks the downgrade-guard message: %s", out)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("guard refusal orphaned temp files: %v", leaked)
	}
}

// TestRunUpdateAllowDowngradePassesGuard: --allow-downgrade lifts the floor
// for that run. The same release gets PAST the guard all the way to the
// (deliberately broken) SHA check — proving the guard, not the sha, was the
// blocker.
func TestRunUpdateAllowDowngradePassesGuard(t *testing.T) {
	stubReleaseURLAllowed(t)
	base, _ := serveRelease(t, "v0.4.5", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	oldBase := releaseBase
	releaseBase = base
	oldVer := Version
	Version = "v0.4.4"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })
	stubHealthzDB(t, floorDB(t, "v0.4.6"))

	before := tempLeakBefore()
	code, out := captureOutput(t, func() int { return runUpdate([]string{"--allow-downgrade"}) })
	if code != 1 {
		t.Fatalf("runUpdate --allow-downgrade = %d, want 1 (sha mismatch after passing the guard): %s", code, out)
	}
	if strings.Contains(out, "below the highest version") {
		t.Fatalf("--allow-downgrade did not lift the guard: %s", out)
	}
	if !strings.Contains(out, "SHA-256 MISMATCH") {
		t.Fatalf("expected the run to reach the SHA check (guard lifted), got: %s", out)
	}
	if leaked := tempLeakAfter(before); len(leaked) != 0 {
		t.Fatalf("allow-downgrade run orphaned temp files: %v", leaked)
	}
}

// TestUpdateRefusesDowngradeBelowMaxSeen is the dashboard twin: an
// un-pinned "latest" update for a tag below the floor is a 409 and nothing
// is installed.
func TestUpdateRefusesDowngradeBelowMaxSeen(t *testing.T) {
	stubReleaseURLAllowed(t)
	db := newTestDB(t)
	if err := db.SetSetting(maxVersionSeenSetting, "v0.4.6"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "update-test-password-1"); err != nil {
		t.Fatal(err)
	}
	h := setupUpdateHarness(t, false)
	base, _ := serveRelease(t, "v0.4.5", "")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.4.4"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("code = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a downgrade-guard refusal: %q", got)
	}
}

// servePinnedReleaseVerified is serveReleaseVerified for an EXPLICIT version
// pin: it answers /releases/tags/<tag> (the endpoint a pinned update hits)
// with the real digest, so verification passes and the full install path is
// exercised.
func servePinnedReleaseVerified(t *testing.T, tag string) string {
	t.Helper()
	bin := []byte("fake pulsemon binary payload\n")
	real := sha256.Sum256(bin)
	realHex := hex.EncodeToString(real[:])
	sigHex := signFixture(t, bin, tag, targetAsset())

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/tags/"+tag, func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: tag,
			Assets: []releaseAsset{
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin", Digest: "sha256:" + realHex},
				{Name: targetAsset() + ".sig", BrowserDownloadURL: "http://" + r.Host + "/releases/bin.sig"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/releases/bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bin)
	})
	mux.HandleFunc("/releases/bin.sig", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(sigHex))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/releases"
}

// TestUpdateExplicitPinRefusedWithoutOptOut: a version pin is NOT the
// downgrade opt-out (treating version != "latest" as the
// guard's allow would make it so). Post-rollback (running v0.4.4, floor v0.4.6), a pinned
// v0.4.5 is newer than running — the ordering rule passes it — but below
// the floor, so the API must 409 and point at "allow_downgrade".
func TestUpdateExplicitPinRefusedWithoutOptOut(t *testing.T) {
	stubReleaseURLAllowed(t)
	db := newTestDB(t)
	if err := db.SetSetting(maxVersionSeenSetting, "v0.4.6"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "update-test-password-1"); err != nil {
		t.Fatal(err)
	}
	h := setupUpdateHarness(t, false)
	base := servePinnedReleaseVerified(t, "v0.4.5")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.4.4"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, `{"version":"v0.4.5"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("code = %d, want 409 (a pin alone must not lift the floor): %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "allow_downgrade") {
		t.Fatalf("409 must name the explicit opt-out field: %s", rec.Body.String())
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a downgrade-guard refusal: %q", got)
	}
}

// TestUpdateExplicitPinWithAllowDowngradeInstalls: the explicit twin of the
// CLI's --allow-downgrade lifts the floor and runs the full install path.
func TestUpdateExplicitPinWithAllowDowngradeInstalls(t *testing.T) {
	stubReleaseURLAllowed(t)
	db := newTestDB(t)
	if err := db.SetSetting(maxVersionSeenSetting, "v0.4.6"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "update-test-password-1"); err != nil {
		t.Fatal(err)
	}
	h := setupUpdateHarness(t, false)
	base := servePinnedReleaseVerified(t, "v0.4.5")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.4.4"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, `{"version":"v0.4.5","allow_downgrade":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 (installed): %s", rec.Code, rec.Body.String())
	}
	if res := decodeUpdate(t, rec); res.Status != "installed" {
		t.Fatalf("res = %+v, want installed", res)
	}
	if got, _ := os.ReadFile(h.exePath); !strings.Contains(string(got), "fake pulsemon binary payload") {
		t.Fatalf("binary not swapped on an explicit allow_downgrade install: %q", got)
	}
}

// ---- consolidated from update_edge_test.go ----

// Pins for the updater contract (buffering, redaction, request-decode):
//
//   (a) verifyDownloadedAsset streams the digest ONCE via fileSHA256 — a
//     multi-hundred-MiB asset must not be read into RAM (the old code did
//     os.ReadFile + two in-memory sha256.Sum256 passes);
//   (b) a .sig/.sha256 FETCH failure is redacted from the 502 body (the
//     error text embeds upstream asset URLs / DNS / proxy detail —
//     log-only), while verification VERDICTS (SHA mismatch, bad signature)
//     stay surfaced verbatim because they are operator-actionable;
//   (c) the request body is decoded UNCONDITIONALLY — a chunked body
//     (ContentLength -1) is no longer silently dropped, and a malformed
//     body is a 400 BEFORE any field is consulted, so a truncated body can
//     never partially apply allow_downgrade.

// (a) The streaming path must produce the exact digest the in-memory
// reference does. (Peak memory is the implementation contract: fileSHA256
// copies through a 32 KiB buffer, so the fixture size is deliberately
// multi-chunk — a 512 MiB fixture would be absurd in a unit test.)
func TestVerifyDownloadedAsset_StreamsSinglePassDigest(t *testing.T) {
	stubReleaseURLAllowed(t)
	_, priv, _ := sigTestSetup(t)
	payload := make([]byte, 1<<20)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	srv := serveSig(t, signManifest(t, priv, "v9.9.9", targetAsset(), payload))

	got, err := verifyDownloadedAsset(context.Background(), srv.Client(), releaseSelection{
		sigURL: srv.URL, sha: shaHex, tag: "v9.9.9", asset: targetAsset(),
	}, tmp)
	if err != nil {
		t.Fatalf("signed release rejected by the streaming path: %v", err)
	}
	if got != shaHex {
		t.Fatalf("digest = %q, want %q (streamed hash must equal the in-memory reference)", got, shaHex)
	}
}

// (b) The .sig asset is served by a DEAD upstream (connection dropped):
// the fetch error text unavoidably carries the dead server's
// 127.0.0.1:PORT address, which must NOT appear in the 502 body.
func TestUpdateAPIVerifyFetchFailureRedacted(t *testing.T) {
	stubReleaseURLAllowed(t)
	dead := deadUpstream()
	t.Cleanup(dead.Close)
	sigTestSetup(t) // trusted key embedded (irrelevant — the fetch fails first)

	bin := []byte("fake pulsemon binary payload\n")
	real := sha256.Sum256(bin)
	realHex := hex.EncodeToString(real[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: "v9.9.9",
			Assets: []releaseAsset{
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin", Digest: "sha256:" + realHex},
				{Name: targetAsset() + ".sig", BrowserDownloadURL: dead.URL + "/releases/bin.sig"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/releases/bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bin)
	})
	gh := httptest.NewServer(mux)
	t.Cleanup(gh.Close)

	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = gh.URL+"/releases", "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	srv := updateServer(t)
	h := setupUpdateHarness(t, false)

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "127.0.0.1") {
		t.Fatalf("502 body leaks upstream address detail: %q", body)
	}
	if !strings.Contains(body, "signature") {
		t.Fatalf("502 body lost its actionable verdict: %q", body)
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a fetch failure: %q", got)
	}
}

// (b) contrast: a verification VERDICT (signature valid, advertised digest
// wrong) is operator-actionable and must REMAIN visible in the 502 body —
// redaction applies to fetch failures only.
func TestUpdateAPIVerifyVerdictStillSurfaced(t *testing.T) {
	stubReleaseURLAllowed(t)
	srv := updateServer(t)
	_ = setupUpdateHarness(t, false)
	base, _ := serveRelease(t, "v9.9.9", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "SHA-256 MISMATCH") {
		t.Fatalf("SHA verdict no longer surfaced verbatim: %q", rec.Body.String())
	}
}

// (c) A chunked body reports ContentLength -1. The pin v0.0.1 has no
// /releases/tags/v0.0.1 on the fake server, so a DECODED pin is a 502 —
// while the old `ContentLength > 0` gate dropped the body and answered
// up-to-date (200) for the served v1.0.0 latest. The 502 is the proof the
// chunked body was read.
func TestUpdateAPIChunkedBodyHonored(t *testing.T) {
	srv := updateServer(t)
	_ = setupUpdateHarness(t, false)
	base, _ := serveRelease(t, "v1.0.0", "")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v9.9.9"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	req := httptest.NewRequest("POST", "/api/update", strings.NewReader(`{"version":"v0.0.1"}`))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1 // chunked: no Content-Length on the wire
	rec := httptest.NewRecorder()
	srv.handleUpdate(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("chunked pin: code = %d, want 502 (pin decoded; the old gate dropped it and would answer 200 up-to-date): %s",
			rec.Code, rec.Body.String())
	}
}

// (c) Truncated JSON: a decoder that applies fields as it parses would
// leave AllowDowngrade=true behind. It must be a 400 with NOTHING
// consulted — no fetch, no install, no restart.
func TestUpdateAPIMalformedBodyRejectedBeforeFlags(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)

	rec := postUpdate(t, srv, `{"allow_downgrade":true,"version":"v1.2`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed body: code = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "invalid JSON") {
		t.Fatalf("400 body lost its verdict: %q", rec.Body.String())
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a malformed body: %q", got)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want none", h.restarted)
	}
}

// ---- consolidated from update_fetch_redaction_m3_test.go ----

// M3 pins: release-asset fetch failures (sidecar fetch, mid-body read
// resets) must keep the errReleaseFetch chain so handleUpdate's
// errors.Is gate redacts upstream URL/DNS/proxy detail from the 502
// body. Pre-fix, verifyDownloadedAsset formatted the sidecar error with
// %v (chain destroyed) and both io.ReadAll sites returned raw transport
// errors (unwrapped) — all three leaked into "refusing to update: ...".

// resetMidBodyServer answers 200, writes a partial body, then severs the
// connection — io.ReadAll gets a read error mid-body (distinct from
// deadUpstream, which drops before any headers → client.Do error).
func resetMidBodyServer(t *testing.T, prefix string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(prefix)); err != nil {
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker on test response writer")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchChecksumSidecarMidBodyResetWrapsReleaseFetch(t *testing.T) {
	srv := resetMidBodyServer(t, "deadbeef00112233")
	_, err := fetchChecksumSidecar(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("expected a mid-body read error")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("mid-body reset must wrap errReleaseFetch (502 redaction gate): %v", err)
	}
}

func TestFetchReleaseSignatureMidBodyResetWrapsReleaseFetch(t *testing.T) {
	srv := resetMidBodyServer(t, "deadbeef")
	_, err := fetchReleaseSignature(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("expected a mid-body read error")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("mid-body reset must wrap errReleaseFetch (502 redaction gate): %v", err)
	}
}

// End-to-end through verifyDownloadedAsset: signature valid (gate 1
// passes), sidecar fetch fails (gate 2) — the returned error must still
// carry errReleaseFetch (the %v broke the chain pre-fix).
func TestVerifyDownloadedAssetSidecarFetchFailureKeepsChain(t *testing.T) {
	stubReleaseURLAllowed(t)
	_, priv, _ := sigTestSetup(t)
	payload := []byte("fake pulsemon binary payload\n")
	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := serveSig(t, signManifest(t, priv, "v9.9.9", targetAsset(), payload))
	dead := deadUpstream()
	_, err := verifyDownloadedAsset(context.Background(), srv.Client(), releaseSelection{
		sigURL: srv.URL, tag: "v9.9.9", asset: targetAsset(),
		sidecarURL: dead.URL + "/releases/" + targetAsset() + ".sha256",
	}, tmp)
	if err == nil {
		t.Fatal("expected the sidecar fetch to fail")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("sidecar fetch failure must keep the errReleaseFetch chain (handleUpdate redaction gate): %v", err)
	}
}

// API level — the finding's exact leak path: a sidecar FETCH failure must
// produce the generic redacted 502 (no upstream 127.0.0.1:PORT in the
// body). The binary asset carries NO digest so gate 2 takes the sidecar
// path; the .sig is live and valid so gate 1 passes.
func TestUpdateAPISidecarFetchFailureRedacted(t *testing.T) {
	stubReleaseURLAllowed(t)
	_, priv, _ := sigTestSetup(t)
	dead := deadUpstream()
	t.Cleanup(dead.Close)

	bin := []byte("fake pulsemon binary payload\n")
	sig := signManifest(t, priv, "v9.9.9", targetAsset(), bin)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: "v9.9.9",
			Assets: []releaseAsset{
				// No Digest: forces the sidecar path in gate 2.
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin"},
				{Name: targetAsset() + ".sig", BrowserDownloadURL: "http://" + r.Host + "/releases/bin.sig"},
				{Name: targetAsset() + ".sha256", BrowserDownloadURL: dead.URL + "/releases/bin.sha256"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/releases/bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bin)
	})
	mux.HandleFunc("/releases/bin.sig", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(hex.EncodeToString(sig)))
	})
	gh := httptest.NewServer(mux)
	t.Cleanup(gh.Close)

	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = gh.URL+"/releases", "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	srv := updateServer(t)
	h := setupUpdateHarness(t, false)

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "127.0.0.1") {
		t.Fatalf("502 body leaks upstream address detail (sidecar fetch): %q", body)
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a fetch failure: %q", got)
	}
}

// ---- consolidated from update_hardening_test.go ----

// Update-path hardening:
//   (a) installBinary would verify the src PATH and then re-read it, so a
//       swap between verifyDownloadedAsset and the staging copy could install
//       unverified bytes. installBinary now hashes the exact bytes it stages
//       and refuses BEFORE touching dst when they drift from the verified
//       digest.
//   (b) the watchdog health budget was a hardcoded 30s, which rolls back a
//       working-but-slow start on huge DBs; PULSEMON_WATCHDOG_TIMEOUT now
//       overrides it (Go duration, clamped 5s..5m, invalid keeps default).
//   (c) the update-lock TMPDIR fallback must say so — CLI and server under
//       systemd private /tmp silently lose mutual exclusion.

func TestInstallBinaryRefusesHashDrift(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new.bin")
	dst := filepath.Join(dir, "pulsemon.bin")
	good := []byte("good-binary-bytes")
	if err := os.WriteFile(src, good, 0o755); err != nil {
		t.Fatal(err)
	}
	// A wrong wantSHA models the tamper: the bytes staged differ from what
	// was verified at the src path earlier.
	if err := installBinary(src, dst, strings.Repeat("00", 32)); err == nil {
		t.Fatal("installBinary accepted bytes that do not match the verified digest")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("dst was created despite the hash refusal")
	}
	// Correct digest installs normally.
	sum := sha256.Sum256(good)
	if err := installBinary(src, dst, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("installBinary with matching digest: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(good) {
		t.Fatalf("installed content mismatch: %q %v", got, err)
	}
	// Empty wantSHA keeps the legacy no-verify contract (documented).
	if err := installBinary(src, filepath.Join(dir, "legacy.bin"), ""); err != nil {
		t.Fatalf("installBinary wantSHA=\"\": %v", err)
	}
}

func TestWatchdogTimeoutEnv(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("PULSEMON_WATCHDOG_TIMEOUT", "")
		if d := watchdogTimeout(); d != 30*time.Second {
			t.Errorf("default = %v, want 30s", d)
		}
	})
	t.Run("override", func(t *testing.T) {
		t.Setenv("PULSEMON_WATCHDOG_TIMEOUT", "90s")
		if d := watchdogTimeout(); d != 90*time.Second {
			t.Errorf("override = %v, want 90s", d)
		}
	})
	t.Run("below clamp", func(t *testing.T) {
		t.Setenv("PULSEMON_WATCHDOG_TIMEOUT", "1s")
		if d := watchdogTimeout(); d != 30*time.Second {
			t.Errorf("clamped = %v, want 30s default", d)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		t.Setenv("PULSEMON_WATCHDOG_TIMEOUT", "banana")
		if d := watchdogTimeout(); d != 30*time.Second {
			t.Errorf("invalid = %v, want 30s default", d)
		}
	})
}

func TestUpdateLockFallbackWarns(t *testing.T) {
	orig := runningExecutable
	defer func() { runningExecutable = orig }()
	runningExecutable = func() (string, error) { return "", os.ErrNotExist }
	// The warning is a sync.Once for the process; reset it so this test
	// observes its own first fallback regardless of suite ordering.
	lockFallbackOnce = sync.Once{}

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	p1 := updateLockPath()
	if !strings.HasPrefix(filepath.Clean(p1), filepath.Clean(os.TempDir())) {
		t.Fatalf("fallback path %q not under TMPDIR", p1)
	}
	_ = updateLockPath() // must not double-warn
	logs := buf.String()
	if !strings.Contains(logs, "update lock fell back") {
		t.Fatalf("fallback did not warn: %q", logs)
	}
	if strings.Count(logs, "update lock fell back") != 1 {
		t.Fatalf("warning repeated per call: %q", logs)
	}
}

// ---- consolidated from update_manifest_test.go ----

// signManifest signs the release MANIFEST (tag + asset + sha256 of binBytes)
// with priv — the signature form that binds a .sig to one specific
// release, so an old signed binary replayed under a new tag no longer
// verifies (the raw-bytes form bound nothing but the bytes).
func signManifest(t *testing.T, priv ed25519.PrivateKey, tag, asset string, binBytes []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(binBytes)
	return ed25519.Sign(priv, releaseManifestMessage(tag, asset, hex.EncodeToString(sum[:])))
}

// manifestSel builds a releaseSelection with the manifest-binding fields
// (tag + asset) set — the shape selectAssets produces in production.
func manifestSel(tag, asset, sigURL string) releaseSelection {
	return releaseSelection{sigURL: sigURL, tag: tag, asset: asset}
}

// binSHA is the lowercase hex SHA-256 of binBytes — what
// verifyReleaseSignature takes in place of raw bytes (the production caller
// streams the digest from disk via fileSHA256).
func binSHA(binBytes []byte) string {
	sum := sha256.Sum256(binBytes)
	return hex.EncodeToString(sum[:])
}

// TestVerifyReleaseSignature_ManifestValid pins the new happy path: a
// manifest signature for exactly (tag, asset, sha) verifies.
func TestVerifyReleaseSignature_ManifestValid(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err != nil {
		t.Fatalf("valid manifest signature rejected: %v", err)
	}
}

// TestVerifyReleaseSignature_ManifestReplayWrongTag is the replay attack
// itself: a signature that is GENUINELY valid (right key, right bytes) for
// v0.3.11 must not verify for a release published as v9.9.9. Under the old
// raw-bytes form this passed — the bytes and the key were all authentic.
func TestVerifyReleaseSignature_ManifestReplayWrongTag(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.3.11", "pulsemon-linux-amd64", binBytes))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v9.9.9", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("a v0.3.11 manifest signature was accepted for a v9.9.9 release")
	}
}

// TestVerifyReleaseSignature_ManifestWrongAsset: a signature for the amd64
// asset must not verify for the arm64 asset (the old form bound no platform
// at all — a linux-amd64 .sig copied onto the arm64 asset would install).
func TestVerifyReleaseSignature_ManifestWrongAsset(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-arm64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("an amd64 manifest signature was accepted for the arm64 asset")
	}
}

// TestVerifyReleaseSignature_ManifestWrongSHA: the manifest binds the
// digest, so a binary that differs from the signed one is refused even with
// the right tag and asset (defense in depth on top of the SHA gate).
func TestVerifyReleaseSignature_ManifestWrongSHA(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
	other := []byte("different binary bytes — same tag, same asset, different sha")
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(other)); err == nil {
		t.Fatal("a manifest signature verified against bytes with a different sha256")
	}
}

// TestVerifyReleaseSignature_RawBytesReplayRejected is the replay attack the
// legacy fallback left open: a RAW-BYTES signature (pre-manifest form) that
// is genuinely valid for the bytes must NOT verify for a release published
// under a tag. The raw-bytes form bound nothing but the bytes, so a
// compromised release account (no signing key) could re-upload an old signed
// binary under a newer-looking tag and the signature would still verify — a
// replay the anti-downgrade floor can't catch (the tag is attacker-chosen).
// The manifest is now the ONLY accepted form, so a raw-bytes .sig over a tag
// is refused. (The one transition release that needed the raw-bytes fallback
// is long past; see verifyReleaseSignature.)
func TestVerifyReleaseSignature_RawBytesReplayRejected(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	// A raw-bytes signature: valid for the bytes, bound to no tag/asset.
	srv := serveSig(t, ed25519.Sign(priv, binBytes))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v9.9.9", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("a raw-bytes (pre-manifest) signature was accepted for a tagged release — replay hole not closed")
	}
}

// TestVerifyReleaseSignature_MissingBindingRefused pins the fail-closed
// behavior on missing binding fields: a signature (even a valid manifest
// one) is refused when the selection carries no tag/asset to bind it to —
// a signature with nothing to bind to is unverifiable.
func TestVerifyReleaseSignature_MissingBindingRefused(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), releaseSelection{sigURL: srv.URL}, binSHA(binBytes)); err == nil {
		t.Fatal("a signature was accepted with no tag/asset to bind it to")
	}
}

// TestVerifyReleaseSignature_ManifestExactBytes pins the signed message
// format byte-for-byte (versioned prefix, three \n-separated fields,
// trailing newline) so a future "harmless" reformat re-keys every release.
func TestVerifyReleaseSignature_ManifestExactBytes(t *testing.T) {
	got := releaseManifestMessage("v0.4.5", "pulsemon-linux-amd64", "abc123")
	want := "pulsemon-release-v1\nv0.4.5\npulsemon-linux-amd64\nabc123\n"
	if string(got) != want {
		t.Fatalf("manifest message = %q, want %q", got, want)
	}
}

// End-to-end through verifyDownloadedAsset (the real pre-install gate): the
// same replay the unit tests pin — a binary manifest-signed for v0.3.11,
// served as v9.9.9 with a matching SHA sidecar, must be refused.
func TestVerifyDownloadedAsset_ManifestReplay(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	sum := sha256.Sum256(binBytes)
	shaHex := hex.EncodeToString(sum[:])
	srv := serveSig(t, signManifest(t, priv, "v0.3.11", targetAsset(), binBytes))

	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	sel := releaseSelection{sigURL: srv.URL, sha: shaHex, tag: "v9.9.9", asset: targetAsset()}
	if _, err := verifyDownloadedAsset(context.Background(), srv.Client(), sel, tmp); err == nil {
		t.Fatal("an old release's binary (manifest-signed for v0.3.11) was installed as v9.9.9")
	}
}

// ---- consolidated from update_preupdate_m10_test.go ----

// M10 regression pins: the .preupdate safety copy is consumed ONLY by the
// in-process watchdog. A failed watchdog-branch backup must remove any stale
// copy so the verifier never restores a months-old baseline over a
// legitimately smaller live DB, and the path helper is stable.

// preUpdateBackupPath is <dir of PULSEMON_DB>/pulsemon.db.preupdate.
func TestPreUpdateBackupPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	want := filepath.Join(dir, "pulsemon.db.preupdate")
	if got := preUpdateBackupPath(); got != want {
		t.Fatalf("preUpdateBackupPath = %q, want %q", got, want)
	}
}

// removeStalePreUpdateBackup drops a planted .preupdate and is idempotent on
// a missing file (no error, no panic).
func TestRemoveStalePreUpdateBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	stale := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.WriteFile(stale, []byte("stale-baseline"), 0o600); err != nil {
		t.Fatalf("plant stale: %v", err)
	}
	removeStalePreUpdateBackup()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale .preupdate still present after removal (err=%v)", err)
	}
	// Idempotent: a second removal (file already gone) is a no-op.
	removeStalePreUpdateBackup()
}

// The watchdog-branch backup, when it FAILS, must remove a stale .preupdate
// so the watchdog skips verification. The failure is forced deterministically
// by making the .preupdate destination a DIRECTORY (VACUUM INTO cannot write
// a file over a directory), so BackupTo errors and the stale copy is dropped.
func TestBackupPreUpdateForWatchdogRemovesStaleOnFailure(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 2)

	stale := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.Mkdir(stale, 0o755); err != nil {
		t.Fatalf("make stale a dir: %v", err)
	}

	backupPreUpdateForWatchdog(nil)

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale .preupdate (dir) still present after a failed backup (err=%v)", err)
	}
}

// Control: a SUCCESSFUL watchdog-branch backup leaves a fresh .preupdate in
// place (the watchdog will consume it) — the removal only fires on failure.
func TestBackupPreUpdateForWatchdogKeepsFreshOnSuccess(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 2)

	backupPreUpdateForWatchdog(nil)

	b, err := store.NewStore(filepath.Join(dir, "pulsemon.db.preupdate"))
	if err != nil {
		t.Fatalf("fresh backup not openable: %v", err)
	}
	defer b.Close()
	if n, err := b.SensorCount(); err != nil || n != 2 {
		t.Fatalf("fresh backup SensorCount = %d, %v; want 2", n, err)
	}
}

// ---- consolidated from update_preupdate_test.go ----

// Pre-update DB backup + restore decision — the Linux-runnable pins. The
// Windows restart-helper
// wiring around them is compile-gated (GOOS=windows go build / vet); the
// decision core and the backup itself are platform-neutral on purpose so
// the gate box can EXECUTE them.
//
// Run with: go test -run 'TestBackupDatabasePreUpdate|TestSensorRestoreDecision' .

func seedSensors(t *testing.T, dbPath string, n int) {
	t.Helper()
	st, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	defer st.Close()
	for i := 0; i < n; i++ {
		id := store.NewID()
		if _, err := st.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, "s"+string(rune('a'+i)), "127.0.0.1", store.Now()); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
}

// backupDatabasePreUpdate must write pulsemon.db.preupdate (a consistent
// VACUUM INTO snapshot) next to the DB named by PULSEMON_DB, carrying the
// pre-update sensor count.
func TestBackupDatabasePreUpdateMakesConsistentCopy(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 3)

	backupDatabasePreUpdate(nil) // must not block/fail the (simulated) update

	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	b, err := store.NewStore(backup)
	if err != nil {
		t.Fatalf("backup not openable: %v", err)
	}
	defer b.Close()
	got, err := b.SensorCount()
	if err != nil {
		t.Fatalf("backup SensorCount: %v", err)
	}
	if got != 3 {
		t.Fatalf("backup SensorCount = %d, want 3", got)
	}
}

// No reachable DB (degenerate state: the path's directory does not even
// exist, so NewStore fails): best effort means NO panic, NO file, and the
// update proceeds. (A missing FILE in an existing dir is not testable here
// - sqlite would happily create it - so the test drives the real skip path
// via the NewStore error.)
func TestBackupDatabasePreUpdateNoDBIsBestEffort(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "no-such-dir", "pulsemon.db"))

	backupDatabasePreUpdate(nil) // must not panic

	if _, err := os.Stat(filepath.Join(dir, "no-such-dir")); !os.IsNotExist(err) {
		t.Fatalf("no directory/backup expected when the DB path is unreachable (err=%v)", err)
	}
}

// The SECOND pre-update backup (dst already
// exists) must succeed and carry the CURRENT sensor state — the old
// `VACUUM INTO` failed with "output file already exists" and the
// warn-only path left the first, months-old, snapshot in place, which a
// later watchdog would restore over a legitimately smaller live DB.
func TestBackupDatabasePreUpdateSecondUpdateReplacesStaleBackup(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 3)

	backupDatabasePreUpdate(nil) // update #1 (fresh dst)

	// Months later: the operator decommissions a sensor.
	st, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Exec(`DELETE FROM sensors WHERE name = 'sa'`); err != nil {
		t.Fatal(err)
	}
	st.Close()

	backupDatabasePreUpdate(nil) // update #2 — must NOT warn-only-fail

	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	ro, err := store.NewStoreReadOnly(backup)
	if err != nil {
		t.Fatalf("backup not openable: %v", err)
	}
	defer ro.Close()
	got, err := ro.SensorCount()
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("backup SensorCount after update #2 = %d, want 2 (a stale 3-sensor snapshot would trigger a false-positive restore later)", got)
	}
}

// The pure decision core of the post-restart verifier: restore ONLY on a
// live count that DROPPED below the pre-update count.
func TestSensorRestoreDecision(t *testing.T) {
	cases := []struct {
		name        string
		live, want  int
		haveBackup  bool
		wantRestore bool
	}{
		{"total loss (3 -> 0)", 0, 3, true, true},
		{"partial loss (3 -> 2)", 2, 3, true, true},
		{"intact (3 -> 3)", 3, 3, true, false},
		{"added during the window (3 -> 4) is NOT loss", 4, 3, true, false},
		{"no backup: nothing to verify against", 0, 3, false, false},
		{"live count unavailable (-1): watchdog owns that case", -1, 3, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rest, reason := sensorRestoreDecision(c.live, c.want, c.haveBackup)
			if rest != c.wantRestore {
				t.Fatalf("restore = %v (%s), want %v", rest, reason, c.wantRestore)
			}
			if reason == "" {
				t.Fatal("every decision must carry a log-ready reason")
			}
		})
	}
}

// ---- consolidated from update_redaction_test.go ----

// 5xx response bodies on the update path must not echo raw upstream
// errors ("fetch release: Get
// "http://127.0.0.1:PORT/...": dial tcp ...", DNS/resolver text, proxy
// config). The g3 contract covers 500s via respondInternal; 502/503 were
// the blind spot. Detail goes to the log; the body gets a generic
// verdict. The one intentional exception (SHA-mismatch refusal —
// actionable, no upstream detail) carries a redaction-ok: marker
// enforced by the g3 static test, which scans 500+502+503.

// deadUpstream closes connections without replying: the resulting error
// text unavoidably contains the server's 127.0.0.1:PORT address, which is
// exactly the detail that must NOT appear in a response body.
func deadUpstream() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			conn.Close()
		}
	}))
}

func withReleaseBase(t *testing.T, url string) {
	t.Helper()
	orig := releaseBase
	releaseBase = url
	// Drop the process-wide update-check cache too: a warm success from an
	// earlier test in the same binary would otherwise answer 200 before any
	// fetch happens, hiding the body we are trying to assert on.
	cached, failed, at := updateCheckCached, updateCheckFailed, updateCheckAt
	updateCheckMu.Lock()
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckAt = time.Time{}
	updateCheckMu.Unlock()
	t.Cleanup(func() {
		releaseBase = orig
		updateCheckMu.Lock()
		updateCheckCached, updateCheckFailed, updateCheckAt = cached, failed, at
		updateCheckMu.Unlock()
	})
}

func TestUpdateAPIBadGatewayBodiesRedacted(t *testing.T) {
	dead := deadUpstream()
	t.Cleanup(dead.Close)
	withReleaseBase(t, dead.URL)

	// Auth ENABLED: with auth on, the update endpoint
	// 403s while auth is off, so an auth-off server would never reach the
	// 502 body this test is asserting on. handleUpdate is called directly
	// (like the rest of the update tests) so the mux's session check is
	// not the thing under test here.
	srv := updateServer(t)

	rec := httptest.NewRecorder()
	srv.handleUpdate(rec, httptest.NewRequest("POST", "/api/update", strings.NewReader("")))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("dead upstream: code = %d, want 502 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "127.0.0.1") || strings.Contains(body, ":") && strings.Contains(body, dead.URL[7:]) {
		t.Fatalf("502 body leaks upstream address detail: %q", body)
	}
	if !strings.Contains(body, "GitHub") {
		t.Fatalf("502 body lost its actionable verdict: %q", body)
	}
}

func TestUpdateCheckUnavailableBodyRedacted(t *testing.T) {
	dead := deadUpstream()
	t.Cleanup(dead.Close)
	withReleaseBase(t, dead.URL)

	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/update-check", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("dead upstream: code = %d, want 503 (body %q)", rr.Code, rr.Body.String())
	}
	if body := rr.Body.String(); strings.Contains(body, "127.0.0.1") {
		t.Fatalf("503 body leaks upstream address detail: %q", body)
	}
}

// ---- consolidated from update_restart_test.go ----

// restartHarness saves and restores the two seams that touch the live system
// (detectRestart / performRestart) and records what the restart path did.
// A unit test must NEVER run systemctl against the host it runs on.
//
// These tests call handleRestart directly — NOT runUpdate — because
// runUpdate's install step renames the downloaded binary over
// os.Executable(), which under `go test` is the cached test binary
// (/tmp/go-build.../pulsemon.test). Going through handleRestart keeps the
// install path entirely out of the tests, so no fake payload ever lands on
// the test binary and the suite has no dependency on the build cache
// self-healing a clobbered binary.
type restartHarness struct {
	detectBus  string // what detectRestart returns
	restarted  []string
	restartErr error
}

func withRestart(t *testing.T, h *restartHarness) {
	t.Helper()
	oldDetect, oldPerform := detectRestart, performRestart
	detectRestart = func() string { return h.detectBus }
	performRestart = func(bus string, noBlock bool) error {
		h.restarted = append(h.restarted, bus)
		return h.restartErr
	}
	t.Cleanup(func() {
		detectRestart, performRestart = oldDetect, oldPerform
	})
}

// setHealthzTarget points PULSEMON_ADDR at an httptest server's host:port so
// waitHealthy's default healthzTarget derivation reaches it.
func setHealthzTarget(t *testing.T, srv *httptest.Server) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	t.Setenv("PULSEMON_ADDR", u.Host)
}

// TestHandleRestartHappy pins the --restart happy path: a detected user-bus
// service is restarted, the new binary comes up healthy, and the stage
// returns 0 reporting success.
func TestHandleRestartHappy(t *testing.T) {
	h := &restartHarness{detectBus: "user"}
	withRestart(t, h)

	healthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok","sensors":1}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer healthz.Close()
	setHealthzTarget(t, healthz)

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", true) })
	if code != 0 {
		t.Fatalf("handleRestart = %d, want 0: %s", code, out)
	}
	if len(h.restarted) != 1 || h.restarted[0] != "user" {
		t.Fatalf("restarted = %v, want [user]", h.restarted)
	}
	if !strings.Contains(out, "restarting pulsemon (user service)") {
		t.Errorf("output missing the restart line: %s", out)
	}
	if !strings.Contains(out, "up and healthy") {
		t.Errorf("output missing the healthy confirmation: %s", out)
	}
}

// TestHandleRestartUnhealthy pins the monitor-blind-spot guard: when the
// service restarts but does NOT come up healthy, the stage must return 1 and
// point the operator at journalctl — a bad new version must surface a
// failure, not a silent "done".
func TestHandleRestartUnhealthy(t *testing.T) {
	h := &restartHarness{detectBus: "user"}
	withRestart(t, h)

	// The restarted service is up but reports 503 — "restarted but not
	// healthy". Shrink the poll window so the test is fast.
	healthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer healthz.Close()
	setHealthzTarget(t, healthz)
	oldTimeout := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", true) })
	if code != 1 {
		t.Fatalf("handleRestart unhealthy = %d, want 1: %s", code, out)
	}
	if len(h.restarted) != 1 {
		t.Fatalf("restarted = %v, want [user] (restart was attempted)", h.restarted)
	}
	if !strings.Contains(out, "not answering healthz") {
		t.Errorf("output missing the unhealthy warning: %s", out)
	}
	if !strings.Contains(out, "journalctl --user -u pulsemon") {
		t.Errorf("output missing the journalctl pointer: %s", out)
	}
}

// TestHandleRestartFails pins the systemctl-restart-failure path: the
// service is detected but the restart command fails, so the stage returns 1
// with a restart-failed diagnostic and does NOT proceed to the health check.
func TestHandleRestartFails(t *testing.T) {
	h := &restartHarness{detectBus: "user", restartErr: errForTest}
	withRestart(t, h)

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", true) })
	if code != 1 {
		t.Fatalf("handleRestart failing = %d, want 1: %s", code, out)
	}
	if len(h.restarted) != 1 {
		t.Fatalf("restarted = %v, want [user]", h.restarted)
	}
	if !strings.Contains(out, "restart failed") {
		t.Errorf("output missing the restart-failed diagnostic: %s", out)
	}
}

// errForTest is a sentinel error the performRestart stub returns.
var errForTest = &testError{msg: "systemctl: Unit pulsemon.service not found"}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

// TestHandleRestartNoService pins the safe default: when no live service is
// confidently detected (detectRestart returns ""), the stage must NOT
// restart and must fall back to the hint, returning 0.
func TestHandleRestartNoService(t *testing.T) {
	h := &restartHarness{detectBus: ""}
	withRestart(t, h)

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", true) })
	if code != 0 {
		t.Fatalf("handleRestart no service = %d, want 0: %s", code, out)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("restarted = %v, want empty (no service, so no restart)", h.restarted)
	}
	if !strings.Contains(out, "no live pulsemon service detected") {
		t.Errorf("output missing the no-service hint: %s", out)
	}
}

// TestHandleRestartContainer pins the container case: exe == "/pulsemon"
// means the running image's binary is unchanged, so the --restart path must
// NOT attempt a restart — only the rebuild warning.
func TestHandleRestartContainer(t *testing.T) {
	h := &restartHarness{detectBus: "user"}
	withRestart(t, h)

	code, out := captureOutput(t, func() int { return handleRestart("/pulsemon", true) })
	if code != 0 {
		t.Fatalf("handleRestart(container, --restart) = %d, want 0: %s", code, out)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("container case restarted a service = %v, want none", h.restarted)
	}
	if !strings.Contains(out, "--restart ignored") {
		t.Errorf("output missing the container --restart-ignored warning: %s", out)
	}
}

// TestHandleRestartNoRestartByDefault pins the default contract: without
// --restart, the post-install stage must NOT restart anything — it only
// prints the hint. This is the mixed-fleet safety the whole feature rests on.
func TestHandleRestartNoRestartByDefault(t *testing.T) {
	h := &restartHarness{detectBus: "user"} // a service exists…
	withRestart(t, h)                       // …but the default must still not restart it.

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", false) })
	if code != 0 {
		t.Fatalf("handleRestart(default) = %d, want 0: %s", code, out)
	}
	if len(h.restarted) != 0 {
		t.Fatalf("default run restarted the service = %v, want none (hint only)", h.restarted)
	}
	// The hint text adapts to the host (update_cli.go): systemd hosts get
	// the systemctl line; everything else — the Windows runner, where
	// /run/systemd/system does not exist — gets the process-restart
	// warning. The first real test-windows run reddened the hardcoded
	// systemd hint; pin the platform-appropriate one.
	if runtime.GOOS == "windows" {
		if !strings.Contains(out, "restart the pulsemon process to pick up the new binary.") {
			t.Errorf("default run should print the Windows restart hint: %s", out)
		}
	} else if !strings.Contains(out, "restart with:") {
		t.Errorf("default run should print the restart hint: %s", out)
	}
}

// TestHealthzTarget pins the PULSEMON_ADDR → host:port derivation (must match
// install.sh, which healthchecks the same way).
func TestHealthzTarget(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"", "localhost:9299"},
		{":9299", "localhost:9299"},
		{":8443", "localhost:8443"},
		{"127.0.0.1:9299", "127.0.0.1:9299"},
		{"10.99.99.5:9300", "10.99.99.5:9300"},
		{"[::1]:9299", "[::1]:9299"},
		{"9299", "localhost:9299"},
	}
	for _, c := range cases {
		t.Setenv("PULSEMON_ADDR", c.addr)
		if got := healthzTarget(); got != c.want {
			t.Errorf("healthzTarget() with PULSEMON_ADDR=%q = %q, want %q", c.addr, got, c.want)
		}
	}
}

// TestWaitHealthyReachesServer pins that waitHealthy actually polls a live
// endpoint and returns ok on a 2xx — the positive half of the post-restart
// health check.
func TestWaitHealthyReachesServer(t *testing.T) {
	healthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok","sensors":1}`))
	}))
	defer healthz.Close()
	setHealthzTarget(t, healthz)

	oldTimeout := healthzTimeout
	healthzTimeout = 3 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	ok, detail := waitHealthy(nil)
	if !ok {
		t.Fatalf("waitHealthy = false, want true (server is up): %s", detail)
	}
}

// TestSystemctlActiveBoundedByTimeout proves the restart path can't hang on a
// wedged dbus: a fake `systemctl` that sleeps past the timeout must cause
// systemctlActive to return false (treated as "no live service"), not stall.
// Without the context bound this test would hang for the fake's full sleep.
func TestSystemctlActiveBoundedByTimeout(t *testing.T) {
	// A fake systemctl that ignores args and sleeps — simulates a wedged dbus
	// that never answers `is-active`.
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\nexec sleep 30\n"
	if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathSeparator)+os.Getenv("PATH"))
	// Use the fake explicitly: systemctlPath prefers the real /usr/bin binary
	// over PATH, and a unit test must never run the host's real systemctl.
	oldSP := systemctlPath
	systemctlPath = func() string { return fake }
	t.Cleanup(func() { systemctlPath = oldSP })

	oldActive, oldRestart := activeTimeout, restartTimeout
	activeTimeout = 1 * time.Second
	restartTimeout = 1 * time.Second
	t.Cleanup(func() { activeTimeout, restartTimeout = oldActive, oldRestart })

	start := time.Now()
	if got := systemctlActive("user"); got != false {
		t.Fatalf("systemctlActive = %v on a wedged bus, want false", got)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("systemctlActive took %v, want < 5s (bounded by activeTimeout)", elapsed)
	}
}

// TestSystemctlActiveInjectsRuntimeDir proves the user-bus probe survives a
// service process started without session-bus env: with XDG_RUNTIME_DIR
// unset, systemctlActive must inject /run/user/<uid> (the path systemd
// always uses) so `systemctl --user is-active` can find the bus instead of
// failing and staging the update. An explicitly set value is never
// overridden, and the system bus gets no injection.
func TestSystemctlActiveInjectsRuntimeDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only pin: the fake systemctl is a POSIX sh script and the Windows CI job has no /bin/sh to exec it; the injection logic is pinned platform-neutrally by TestUserBusEnvInjectsRuntimeDir")
	}
	dir := t.TempDir()
	cap := filepath.Join(dir, "xdg.txt")
	fake := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\nprintf '%s' \"${XDG_RUNTIME_DIR-}\" > " + cap + "\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	oldSP := systemctlPath
	systemctlPath = func() string { return fake }
	t.Cleanup(func() { systemctlPath = oldSP })

	// Unset: the fallback must inject /run/user/<uid>.
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := systemctlActive("user"); !got {
		t.Fatalf("systemctlActive(user) = %v, want true", got)
	}
	want := "/run/user/" + strconv.Itoa(os.Getuid())
	if b, err := os.ReadFile(cap); err != nil || string(b) != want {
		t.Fatalf("injected XDG_RUNTIME_DIR = %q (err %v), want %q", string(b), err, want)
	}

	// Explicitly set: preserved, not overridden.
	t.Setenv("XDG_RUNTIME_DIR", "/custom/runtime")
	if got := systemctlActive("user"); !got {
		t.Fatalf("systemctlActive(user) = %v, want true", got)
	}
	if b, _ := os.ReadFile(cap); string(b) != "/custom/runtime" {
		t.Fatalf("explicit XDG_RUNTIME_DIR overridden to %q, want /custom/runtime", string(b))
	}

	// System bus: no injection (inherits the process env as-is).
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := systemctlActive("system"); !got {
		t.Fatalf("systemctlActive(system) = %v, want true", got)
	}
	if b, _ := os.ReadFile(cap); string(b) != "" {
		t.Fatalf("system bus got injected XDG_RUNTIME_DIR %q, want none", string(b))
	}
}

// TestUserBusEnvInjectsRuntimeDir pins the injection logic platform-neutrally
// (no exec): userBusEnv appends XDG_RUNTIME_DIR=/run/user/<uid> when the
// process has none, preserves an explicitly set value, and leaves a non-nil
// input's existing entries intact. Runs on every platform including Windows.
func TestUserBusEnvInjectsRuntimeDir(t *testing.T) {
	want := "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid())

	// Unset + nil input: inherits process env with the injection appended.
	t.Setenv("XDG_RUNTIME_DIR", "")
	got := userBusEnv(nil)
	found := false
	for _, e := range got {
		if e == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("userBusEnv(nil) with unset XDG_RUNTIME_DIR missing %q", want)
	}

	// Unset + non-nil input: existing entries preserved, injection appended.
	t.Setenv("XDG_RUNTIME_DIR", "")
	in := []string{"FOO=bar"}
	got2 := userBusEnv(in)
	if len(got2) != 2 || got2[0] != "FOO=bar" || got2[1] != want {
		t.Fatalf("userBusEnv([FOO=bar]) = %v, want [FOO=bar %s]", got2, want)
	}

	// Explicitly set: input returned unchanged, no injection.
	t.Setenv("XDG_RUNTIME_DIR", "/custom/runtime")
	got3 := userBusEnv([]string{"FOO=bar"})
	if len(got3) != 1 || got3[0] != "FOO=bar" {
		t.Fatalf("userBusEnv with explicit XDG_RUNTIME_DIR = %v, want [FOO=bar] unchanged", got3)
	}
}

// TestRunRestartBoundedByTimeout proves the restart command is also bounded: a
// fake `systemctl` that sleeps past the timeout must cause runRestart to
// return an error promptly, not hang.
func TestRunRestartBoundedByTimeout(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\nexec sleep 30\n"
	if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathSeparator)+os.Getenv("PATH"))
	// Use the fake explicitly: systemctlPath prefers the real /usr/bin binary
	// over PATH, and a unit test must never run the host's real systemctl.
	oldSP := systemctlPath
	systemctlPath = func() string { return fake }
	t.Cleanup(func() { systemctlPath = oldSP })

	oldActive, oldRestart := activeTimeout, restartTimeout
	activeTimeout = 1 * time.Second
	restartTimeout = 1 * time.Second
	t.Cleanup(func() { activeTimeout, restartTimeout = oldActive, oldRestart })

	start := time.Now()
	err := runRestart("user", false)
	if err == nil {
		t.Fatalf("runRestart = nil on a wedged bus, want an error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("runRestart took %v, want < 5s (bounded by restartTimeout)", elapsed)
	}
}

// TestWaitHealthyTimesOutOnDeadPort pins the negative half: a port with
// nothing listening must time out (fast, via the shrunk healthzTimeout) and
// return not-ok. The port is deterministic — it's an httptest server's port
// right after Close(), so connections are refused for the whole poll window.
func TestWaitHealthyTimesOutOnDeadPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	u, _ := url.Parse(srv.URL)
	port := u.Host
	srv.Close() // free the port so subsequent connections are refused

	t.Setenv("PULSEMON_ADDR", port)
	oldTimeout := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	start := time.Now()
	ok, detail := waitHealthy(nil)
	if ok {
		t.Fatalf("waitHealthy = true on a closed port, want false: %s", detail)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waitHealthy took %v, want < 5s (bounded by healthzTimeout)", elapsed)
	}
}

// TestBuildWatchdogCommandPrefersPrevBinary pins the watchdog spawn
// contract (a): the watchdog must execute <exe>.prev — the known-good
// previous binary — not <exe>, which at spawn time is the freshly
// installed (possibly broken) binary. A wrong-arch new binary or an
// init() crash made the old spawn fail in exactly the failure modes the
// watchdog exists for, after which the restart proceeded with no guardian.
func TestBuildWatchdogCommandPrefersPrevBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	for _, p := range []string{exe, prev} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "" } // plain command shape
	t.Cleanup(func() { systemdRunPath = oldRun })

	cmd := buildWatchdogCommand(exe, "user", "pw-unit-test")
	if cmd.Args[0] != prev {
		t.Fatalf("watchdog binary = %q, want the previous binary %q (the new one may be the broken one)", cmd.Args[0], prev)
	}
	want := []string{prev, "update", "watchdog", "--prev", prev, "--dst", exe,
		"--bus", "user",
		"--timeout", watchdogTimeout().String(), "--old-pid", strconv.Itoa(os.Getpid())}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("args = %v, want %v", cmd.Args, want)
	}
}

// TestBuildWatchdogCommandFallsBackToExe: no .prev (first update from a
// pre-.prev release) — the spawn must not fail for lack of a binary; it
// runs <exe> itself. There is nothing to roll back to, but the watchdog
// can still observe and log the outcome.
func TestBuildWatchdogCommandFallsBackToExe(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "" }
	t.Cleanup(func() { systemdRunPath = oldRun })
	if cmd := buildWatchdogCommand(exe, "", "pw-unit-test"); cmd.Args[0] != exe {
		t.Fatalf("watchdog binary = %q, want %q (no .prev to prefer)", cmd.Args[0], exe)
	}
}

// TestBuildWatchdogCommandSystemdScope pins the cgroup isolation (b): on
// systemd the watchdog must be spawned through `systemd-run [--user]` as a
// TRANSIENT .service unit so it lives in an independent cgroup — a plain
// Setsid detach stays in pulsemon.service's cgroup, where
// KillMode=control-group (the default) kills it on the very restart the
// watchdog is guarding. C1: the unit is NOT a --scope — systemd 259
// rejects `--scope --no-block` with an immediate rc=1 (pre-verified on the
// gate box), which made the synchronous spawn fail before any watchdog
// existed.
func TestBuildWatchdogCommandSystemdScope(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "/usr/bin/systemd-run" }
	t.Cleanup(func() { systemdRunPath = oldRun })
	// C1: exact-argv pin rides a CLEAN env (the --setenv pass-through
	// is pinned separately in c1_watchdog_spawn_test.go).
	for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
		if v, ok := os.LookupEnv(k); ok {
			os.Unsetenv(k)
			t.Cleanup(func() { os.Setenv(k, v) })
		}
	}

	cases := []struct {
		bus    string
		prefix []string // args between systemd-run and the watchdog binary
	}{
		// C1 (deliberate pin update): --scope dropped (immediate rc=1
		// rejection on systemd 259); transient .service + `--`.
		// m26: --unit rides the prefix (unique per spawn so an orphan
		// can be stopped without touching a later update's unit).
		{"user", []string{"--user", "--no-block", "--collect", "--unit=pw-unit-test", "--"}},
		{"system", []string{"--no-block", "--collect", "--unit=pw-unit-test", "--"}},
		{"", nil}, // unknown bus: no unit wrapping
	}
	for _, tc := range cases {
		cmd := buildWatchdogCommand(exe, tc.bus, "pw-unit-test")
		if tc.bus == "" {
			if cmd.Args[0] != exe {
				t.Fatalf("bus=%q: args[0] = %q, want the plain binary %q (no unit wrapping)", tc.bus, cmd.Args[0], exe)
			}
			continue
		}
		want := append([]string{"/usr/bin/systemd-run"}, append(tc.prefix, exe, "update", "watchdog")...)
		if !reflect.DeepEqual(cmd.Args[:len(want)], want) {
			t.Fatalf("bus=%q: args = %v, want prefix %v", tc.bus, cmd.Args, want)
		}
	}
}

// ---- consolidated from update_rollback_putback_test.go ----

// R1 follow-up nit (on 8090b4f): the Windows rollbackSelf shape (set
// aside -> prev->exe -> put-back-on-failure) was source-shape-only —
// the pure os.Rename body could not execute on the Linux gate box. The
// renameFn seam (rollbackSelfSetAside, update_rollback_putback.go) lets
// these tests drive the path BEHAVIORALLY: a failed prev->exe rename
// must put the set-aside image back so the rollback failure never
// leaves the exe path missing.

func TestR1RollbackSelfSetAsidePutsBackWhenPrevRenameFails(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	if err := os.WriteFile(exe, []byte("CURRENT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}

	var calls [][2]string
	renameFn := func(from, to string) error {
		calls = append(calls, [2]string{from, to})
		if from == prev { // the mapped-image shape: prev->exe fails
			return errors.New("ERROR_USER_MAPPED_FILE")
		}
		return os.Rename(from, to)
	}
	err := rollbackSelfSetAside(exe, renameFn)
	if err == nil {
		t.Fatal("a prev->exe failure must fail the rollback")
	}
	// Call order: set aside, prev->exe (fails), put-back.
	want := [][2]string{{exe, exe + ".old"}, {prev, exe}, {exe + ".old", exe}}
	if len(calls) != 3 || calls[0] != want[0] || calls[1] != want[1] || calls[2] != want[2] {
		t.Fatalf("rename calls = %v, want %v (set aside, prev->exe, put-back)", calls, want)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != "CURRENT" {
		t.Errorf("exe = %q, want CURRENT — the set-aside image must be put back (a failed rollback never leaves the exe path missing or holding the wrong binary)", b)
	}
}

func TestR1RollbackSelfSetAsideSucceeds(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	if err := os.WriteFile(exe, []byte("CURRENT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rollbackSelfSetAside(exe, os.Rename); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != "OLD" {
		t.Errorf("exe = %q, want OLD (rolled back)", b)
	}
	if _, err := os.Stat(exe + ".old"); err != nil {
		t.Errorf("the set-aside image must remain at %s.old for cleanupStaleBinary (stat: %v)", exe, err)
	}
}

// ---- consolidated from update_rollback_self_test.go ----

// review-M12 regression pins: the MANUAL `pulsemon update rollback` must
// route through the platform seam rollbackSelf, never a plain prev→exe
// rename over the CLI's own mapped image.
//
// The defect shape (2026-12-10 review, review-M12): update.go's manual
// rollback branch called rollbackBinary(exe), which does
// os.Rename(exe+".prev", exe). On Win32/NTFS a MoveFileExW REPLACE_EXISTING
// over a mapped image fails with a sharing violation
// (ERROR_ACCESS_DENIED / ERROR_USER_MAPPED_FILE) — and the CLI process
// (`pulsemon.exe update rollback`) ITSELF has exe mapped as its loaded
// image, so the manual rollback on Windows ALWAYS failed, even with the
// service stopped.
//
// The fix: a platform seam rollbackSelf. On Windows it sets the mapped
// image aside as .old FIRST (renaming a running/mapped .exe to a NEW name
// is permitted; overwriting the mapped file is what fails), renames
// prev→exe into the freed slot, and puts .old back if that rename fails.
// The .old file is garbage-collected by cleanupStaleBinary() on the next
// boot. On non-Windows a plain rename is fine (the old inode stays mapped
// for running processes), so rollbackSelf == rollbackBinary there.
//
// Gate-box limit: this box is Linux-only, so the Windows variant is pinned
// at source level + GOOS=windows vet/build — real Win32 rename semantics
// are reasoned, not executed here (docs/DECISIONS.md →
// review-M12-windows-rollback-self). The behavioral test below is
// platform-independent: it runs on this box AND in the Windows CI job
// (M17#3) — the user-visible contract (exe gets the previous bytes, .prev
// is consumed, missing .prev is an error) holds on every platform.

// TestReviewM12ManualRollbackRoutesThroughRollbackSelf is the core
// failing-first pin: the manual rollback branch in update.go must call
// rollbackSelf(exe), and update.go must NOT call rollbackBinary — a plain
// prev→exe rename is exactly the shape that always fails on Windows,
// where the CLI has exe mapped as its own image.
func TestReviewM12ManualRollbackRoutesThroughRollbackSelf(t *testing.T) {
	src, err := os.ReadFile("update.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, "rollbackSelf(exe)") {
		t.Fatalf("update.go no longer calls rollbackSelf(exe) — the manual `update rollback` is off the platform seam")
	}
	if strings.Contains(s, "rollbackBinary(") {
		t.Errorf("update.go still calls rollbackBinary( — a plain prev→exe rename over the CLI's own mapped image always fails on Windows (review-M12)")
	}
}

// TestReviewM12RollbackSelfSetAsideShape pins the set-aside seam at
// source level. R1 follow-up (nit on 8090b4f, 2026-12-10) moved the body
// into the tagless rollbackSelfSetAside (update_rollback_putback.go) so
// the prev→exe-fails path executes BEHAVIORALLY on the Linux gate box
// (update_rollback_putback_test.go); this pin covers both halves: the
// Windows delegation (os.Rename) and the shared rename ordering. The
// Win32 rename semantics themselves remain reasoned, not executed here.
func TestReviewM12RollbackSelfSetAsideShape(t *testing.T) {
	// Windows side: the seam must delegate through rollbackSelfSetAside
	// with os.Rename (the mapped-image shape).
	src, err := os.ReadFile("update_rollback_windows.go")
	if err != nil {
		t.Fatalf("update_rollback_windows.go missing: %v", err)
	}
	s := string(src)
	iFn := strings.Index(s, "func rollbackSelf(exe string) error")
	if iFn < 0 {
		t.Fatalf("update_rollback_windows.go does not define rollbackSelf(exe string) error — the manual rollback has no Windows seam (review-M12)")
	}
	if !strings.Contains(s[iFn:], "rollbackSelfSetAside(exe, os.Rename)") {
		t.Errorf("rollbackSelf must delegate to rollbackSelfSetAside(exe, os.Rename) — the shared set-aside/put-back body")
	}

	// Shared body: set aside first, restore after, put-back inside the
	// failure branch — all through the renameFn seam.
	shared, err := os.ReadFile("update_rollback_putback.go")
	if err != nil {
		t.Fatalf("update_rollback_putback.go missing: %v", err)
	}
	b := string(shared)
	// Ordering: set aside first, restore after, put-back inside the failure.
	iAside := strings.Index(b, "renameFn(exe, old)")
	iRestore := strings.Index(b, "renameFn(prev, exe)")
	iPutBack := strings.Index(b, "renameFn(old, exe)")
	if iAside < 0 || iRestore < 0 {
		t.Fatalf("rollbackSelfSetAside missing the set-aside or restore rename (aside=%d restore=%d)", iAside, iRestore)
	}
	if iAside > iRestore {
		t.Errorf("set-aside rename exe→old must come BEFORE the restore rename prev→exe (aside@%d restore@%d) — restoring over the still-mapped image is the always-failing shape", iAside, iRestore)
	}
	if iPutBack < 0 {
		t.Errorf("rollbackSelfSetAside missing the old→exe put-back: a failed prev→exe rename must not leave the exe path missing")
	} else if iPutBack < iRestore {
		t.Errorf("old→exe put-back must sit inside the prev→exe failure branch (restore@%d putback@%d)", iRestore, iPutBack)
	}
	// Suffix contract: .prev is the rollback source, .old is the set-aside
	// slot (cleaned by cleanupStaleBinary on the next boot).
	for _, want := range []string{".prev", ".old"} {
		if !strings.Contains(b, want) {
			t.Errorf("rollbackSelfSetAside body never references %q", want)
		}
	}
}

// TestReviewM12RollbackSelfRestoresPrevBytes is the platform-independent
// behavioral contract of the seam (runs on the gate box and in the
// Windows CI job): after a successful rollbackSelf, exe holds the previous
// binary's bytes and .prev is consumed; with no .prev present it fails
// cleanly without touching exe.
func TestReviewM12RollbackSelfRestoresPrevBytes(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	newBytes := []byte("NEW-BINARY")
	oldBytes := []byte("OLD-BINARY")
	fixWriteFile(t, exe, newBytes, 0o755)
	fixWriteFile(t, exe+".prev", oldBytes, 0o755)

	if err := rollbackSelf(exe); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, oldBytes) {
		t.Errorf("exe after rollbackSelf = %q, want the previous binary's bytes", b)
	}
	if _, err := os.Stat(exe + ".prev"); !os.IsNotExist(err) {
		t.Errorf(".prev should be consumed by rollbackSelf (stat err = %v)", err)
	}
	if err := rollbackSelf(exe); err == nil {
		t.Error("rollbackSelf with no .prev must fail, got nil")
	}
	// The failed second call must not have touched exe.
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, oldBytes) {
		t.Errorf("exe changed after the missing-.prev failure: %q", b)
	}
}

// ---- consolidated from update_rollback_test.go ----

// --- self-update rollback (the auth-off 403 is enforced in update_api.go) ---------------------------

func fixWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	// Pin the mode EXACTLY: WriteFile's mode is umask-filtered, and an
	// earlier CLI test in this binary may have left a tighter umask
	// behind (the auth-user path sets umask 077 for the secret store —
	// F15). These fixtures assert exact modes, so they must be
	// umask-independent.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestFix_M4_InstallKeepsPrev pins the M4(a) fix: installBinary must keep
// the previous binary at <exe>.prev (old bytes, mode preserved), and a
// second install must overwrite the stale .prev instead of failing.
func TestFix_M4_InstallKeepsPrev(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	oldBytes := []byte("OLD-BINARY")
	newBytes := []byte("NEW-BINARY")
	fixWriteFile(t, exe, oldBytes, 0o755)
	src1 := filepath.Join(dir, "new1")
	fixWriteFile(t, src1, newBytes, 0o755)

	if err := installBinary(src1, exe, ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, newBytes) {
		t.Errorf("exe after install = %q, want the new bytes", b)
	}
	prev := exe + ".prev"
	if b, err := os.ReadFile(prev); err != nil {
		t.Fatalf("no %s after install: %v", prev, err)
	} else if !bytes.Equal(b, oldBytes) {
		t.Errorf(".prev after install = %q, want the OLD bytes", b)
	}
	// Windows stat carries no permission bits (M17 Windows CI job).
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(prev); err == nil && st.Mode().Perm() != 0o755 {
			t.Errorf(".prev mode = %o, want 0755 (preserved from the original)", st.Mode().Perm())
		}
	}

	// A second install overwrites the stale .prev with the first new bytes.
	src2 := filepath.Join(dir, "new2")
	newerBytes := []byte("NEWER-BINARY")
	fixWriteFile(t, src2, newerBytes, 0o755)
	if err := installBinary(src2, exe, ""); err != nil {
		t.Fatalf("second install (stale .prev present): %v", err)
	}
	if b, _ := os.ReadFile(prev); !bytes.Equal(b, newBytes) {
		t.Errorf(".prev after second install = %q, want the first new bytes", b)
	}
}

// TestFix_M4_RollbackRestores pins the M4(b) helper: rollbackBinary swaps
// the .prev back over the exe (atomic rename) and consumes the .prev; with
// no .prev present it fails cleanly.
func TestFix_M4_RollbackRestores(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	oldBytes := []byte("OLD-BINARY")
	newBytes := []byte("NEW-BINARY")
	fixWriteFile(t, exe, oldBytes, 0o755)
	src := filepath.Join(dir, "new")
	fixWriteFile(t, src, newBytes, 0o755)

	if err := installBinary(src, exe, ""); err != nil {
		t.Fatal(err)
	}
	if err := rollbackBinary(exe); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, oldBytes) {
		t.Errorf("exe after rollback = %q, want the OLD bytes", b)
	}
	if _, err := os.Stat(exe + ".prev"); !os.IsNotExist(err) {
		t.Errorf(".prev should be gone after rollback (stat err = %v)", err)
	}
	if err := rollbackBinary(exe); err == nil {
		t.Error("rollback with no .prev must fail, got nil")
	}
}

// ---- consolidated from update_sig_test.go ----

// sigTestSetup generates a fresh ed25519 keypair, points the embedded
// trusted-key set (releasePubkeys) at the new public key, and returns a fake
// release binary. The override is restored in t.Cleanup so the real embedded
// keys are intact for every other test.
func sigTestSetup(t *testing.T) (pub ed25519.PublicKey, priv ed25519.PrivateKey, binBytes []byte) {
	t.Helper()
	var err error
	pub, priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	orig := releasePubkeys
	releasePubkeys = []byte(hex.EncodeToString(pub) + "\n")
	t.Cleanup(func() { releasePubkeys = orig })
	binBytes = []byte("fake pulsemon release binary bytes for the signature test")
	return
}

// serveSig stands up an httptest server that serves the given signature bytes
// (hex-encoded, one line) — the shape a .sig release asset takes.
func serveSig(t *testing.T, sig []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, hex.EncodeToString(sig))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifyReleaseSignature_Valid(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))

	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err != nil {
		t.Fatalf("valid manifest signature rejected: %v", err)
	}
}

func TestVerifyReleaseSignature_WrongKey(t *testing.T) {
	// The embedded trusted key is the one from sigTestSetup; a signature from
	// a DIFFERENT key must be refused.
	_, _, binBytes := sigTestSetup(t)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	srv := serveSig(t, signManifest(t, otherPriv, "v0.4.5", "pulsemon-linux-amd64", binBytes))

	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("signature from an untrusted key was accepted")
	}
}

func TestVerifyReleaseSignature_MissingSig(t *testing.T) {
	_, _, binBytes := sigTestSetup(t)
	// No .sig asset in the release (sel.sigURL == "") -> fail-closed refusal.
	if err := verifyReleaseSignature(context.Background(), &http.Client{}, releaseSelection{}, binSHA(binBytes)); err == nil {
		t.Fatal("an unsigned release (no .sig) was accepted")
	}
}

func TestVerifyReleaseSignature_CorruptSig(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	sig := signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes)
	// Flip a bit: a valid-length signature that verifies against nothing.
	sig[0] ^= 0xff
	srv := serveSig(t, sig)

	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("a corrupted signature was accepted")
	}
}

func TestVerifyReleaseSignature_WrongLength(t *testing.T) {
	_, _, binBytes := sigTestSetup(t)
	// 50 bytes, not 64 -> refused before any key is tried.
	srv := serveSig(t, make([]byte, 50))
	if err := verifyReleaseSignature(context.Background(), srv.Client(), releaseSelection{sigURL: srv.URL}, binSHA(binBytes)); err == nil {
		t.Fatal("a mis-sized signature was accepted")
	}
}

func TestVerifyReleaseSignature_Rotation(t *testing.T) {
	// Two trusted keys in the set: a signature from EITHER must verify. This
	// is what makes key rotation a normal update (add the new key, sign with
	// it, retire the old one later).
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	orig := releasePubkeys
	releasePubkeys = []byte(hex.EncodeToString(pubA) + "\n" + hex.EncodeToString(pubB) + "\n")
	t.Cleanup(func() { releasePubkeys = orig })

	binBytes := []byte("binary signed during a rotation window")
	for name, priv := range map[string]ed25519.PrivateKey{"A": privA, "B": privB} {
		srv := serveSig(t, signManifest(t, priv, "v0.4.5", "pulsemon-linux-amd64", binBytes))
		if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err != nil {
			t.Fatalf("rotation: signature from key %s rejected: %v", name, err)
		}
	}
}

func TestParseReleasePubkeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	orig := releasePubkeys
	releasePubkeys = []byte("# a comment line\n\n" + hex.EncodeToString(pub) + "\n")
	t.Cleanup(func() { releasePubkeys = orig })

	keys, err := parseReleasePubkeys()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("got %d keys, want 1 (comments/blank lines must be skipped)", len(keys))
	}
	if !ed25519.PublicKey(keys[0]).Equal(pub) {
		t.Fatal("parsed key does not match the embedded one")
	}
}

// End-to-end: a signed binary whose SHA matches is accepted.
func TestVerifyDownloadedAsset_Signed(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	sum := sha256.Sum256(binBytes)
	shaHex := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	srv := serveSig(t, signManifest(t, priv, "v0.4.5", targetAsset(), binBytes))

	got, err := verifyDownloadedAsset(context.Background(), srv.Client(), releaseSelection{sigURL: srv.URL, sha: shaHex, tag: "v0.4.5", asset: targetAsset()}, tmp)
	if err != nil {
		t.Fatalf("signed + matching-SHA release rejected: %v", err)
	}
	if got != shaHex {
		t.Errorf("digest = %q, want %q", got, shaHex)
	}
}

// End-to-end: a release with NO .sig is refused even though its SHA matches.
// This is the whole point — SHA alone (integrity) is not enough; the
// authenticity gate must fail closed.
func TestVerifyDownloadedAsset_Unsigned(t *testing.T) {
	_, _, binBytes := sigTestSetup(t)
	sum := sha256.Sum256(binBytes)
	shaHex := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := verifyDownloadedAsset(context.Background(), &http.Client{}, releaseSelection{sha: shaHex}, tmp); err == nil {
		t.Fatal("an unsigned release (matching SHA, no .sig) was installed")
	}
}

// End-to-end: a foreign-signed binary is refused even though its SHA matches.
func TestVerifyDownloadedAsset_ForeignSig(t *testing.T) {
	_, _, binBytes := sigTestSetup(t) // trusted key embedded
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(otherPriv, binBytes)
	sum := sha256.Sum256(binBytes)
	shaHex := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	srv := serveSig(t, sig)

	if _, err := verifyDownloadedAsset(context.Background(), srv.Client(), releaseSelection{sigURL: srv.URL, sha: shaHex}, tmp); err == nil {
		t.Fatal("a foreign-signed release (matching SHA) was installed")
	}
}

// TestVerifyReleaseSignatureRejectsLegacyRawSig pins the manifest-only
// contract: a LEGACY raw ed25519 signature over the binary bytes (the
// pre-manifest format, signed by a TRUSTED key) must be REJECTED. The
// verifier binds the signature to the manifest (tag + asset + sha256), not the
// raw bytes — so a correctly-keyed legacy sig verifies against nothing and is
// refused. This is the "rejection of legacy sigs" the review called out: the
// trust decision is the FORMAT (manifest-bound), not just the key. Accepting
// the raw form re-opened a replay hole (a compromised account re-uploading an
// old signed binary under a newer tag).
func TestVerifyReleaseSignatureRejectsLegacyRawSig(t *testing.T) {
	_, priv, binBytes := sigTestSetup(t)
	// A raw signature over the binary (NOT a manifest) from the TRUSTED key.
	legacySig := ed25519.Sign(priv, binBytes)
	srv := serveSig(t, legacySig)
	if err := verifyReleaseSignature(context.Background(), srv.Client(), manifestSel("v0.4.5", "pulsemon-linux-amd64", srv.URL), binSHA(binBytes)); err == nil {
		t.Fatal("a legacy raw (non-manifest) signature from a trusted key was accepted; the manifest-only contract is broken (replay hole)")
	}
}

// ---- consolidated from update_systemctl_path_test.go ----

// m9: the system locations beat $PATH, so a PATH entry cannot shadow systemctl.
// (resolveSystemctl, not the stubbable systemctlPath var.)
func TestFix_m9_SystemctlPathPrefersSystemLocations(t *testing.T) {
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	got := resolveSystemctl()
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			if got != p {
				t.Fatalf("systemctlPath() = %q, want the system binary %q even with a shadowing PATH entry", got, p)
			}
			return
		}
	}
	t.Skip("no systemctl in the fixed system locations on this host")
}

// ---- consolidated from update_transport_hardening_test.go ----

// Updater transport hardening pins (redirect guard), staged-file
// Chown before the swap, destination-volume staging, and private modes for
// the /tmp lock fallback and the watchdog log.

// TestReleaseCheckRedirectPolicy: the updater's redirect guard accepts only
// HTTPS on GitHub release hosts — a 302 to cleartext or to an internal
// host (a compromised CDN edge / MITM vector) must be refused before any
// bytes are installed.
func TestReleaseCheckRedirectPolicy(t *testing.T) {
	allowed := []string{
		"https://api.github.com/repos/x/y/releases/latest",
		"https://github.com/invizen/pulsemon/releases/download/v1/pulsemon",
		"https://objects.githubusercontent.com/assets/123",
		"https://codeload.github.com/invizen/pulsemon/legacy.zip",
		// CDN rotation: asset downloads now 302 here.
		// Pre-zone-rule this host was refused and every self-update
		// failed ("binary download failed; try again later").
		"https://release-assets.githubusercontent.com/github-production-release-asset/123",
	}
	for _, u := range allowed {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := releaseCheckRedirect(req, []*http.Request{{}}); err != nil {
			t.Errorf("releaseCheckRedirect(%s) = %v; want nil", u, err)
		}
	}
	refused := []string{
		"http://api.github.com/repos/x/y/releases/latest", // cleartext downgrade
		"https://evil.example.com/steal",                  // off-GitHub host
		"https://192.168.1.1/internal",                    // internal host
		"https://github.com.evil.com/lookalike",           // lookalike suffix
		"http://objects.githubusercontent.com/assets/123", // cleartext CDN
		// The zone rule must be a DOTTED-suffix match: this host ends in
		// the literal string "githubusercontent.com" but is not inside
		// the zone (a bare HasSuffix would admit it).
		"https://evilgithubusercontent.com/steal",
	}
	for _, u := range refused {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := releaseCheckRedirect(req, []*http.Request{{}}); err == nil {
			t.Errorf("releaseCheckRedirect(%s) = nil; want refusal", u)
		}
	}
}

// TestUpdaterClientWiresRedirectGuard: the runUpdate client literal must
// carry the guard (a bare http.Client silently means DefaultTransport,
// which follows any redirect).
func TestUpdaterClientWiresRedirectGuard(t *testing.T) {
	fn, ok := funcBody(stripGoComments(readSource(t, "update.go")), "runUpdate")
	if !ok {
		t.Fatal("runUpdate not found in update.go")
	}
	if !strings.Contains(fn, "newUpdaterClient(") {
		t.Fatal("runUpdate must build its client via newUpdaterClient (the single constructor carrying CheckRedirect)")
	}
}

// TestDownloadAssetStagesInTargetDir: the asset must land in the caller's
// staging dir (the binary's own volume) — not /tmp — so the install is not
// a second full copy of a up-to-512 MiB file across devices.
func TestDownloadAssetStagesInTargetDir(t *testing.T) {
	payload := []byte("fake release binary bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, string(payload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	got, err := downloadAsset(context.Background(), srv.URL+"/asset", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got)
	if filepath.Dir(got) != dir {
		t.Fatalf("staged in %s; want %s (destination volume, not /tmp)", filepath.Dir(got), dir)
	}
	b, err := os.ReadFile(got)
	if err != nil || string(b) != string(payload) {
		t.Fatalf("staged content = %q, err=%v; want the payload", b, err)
	}
}

// TestInstallBinaryChownsStagedBeforeSwap: ownership must be restored on
// the STAGED file before the rename (a failed post-swap chown leaves a live
// binary with the wrong owner), and the post-swap os.Chown(dst) must be gone.
// (installBinary lives in update_install.go — the file split.)
func TestInstallBinaryChownsStagedBeforeSwap(t *testing.T) {
	fn, ok := funcBody(stripGoComments(readSource(t, "update_install.go")), "installBinary")
	if !ok {
		t.Fatal("installBinary not found in update.go")
	}
	chownAt := strings.Index(fn, "tmp.Chown(")
	swapAt := strings.Index(fn, "swapBinary(")
	if chownAt < 0 || swapAt < 0 || chownAt > swapAt {
		t.Fatalf("installBinary: tmp.Chown at %d, swapBinary at %d; want the staged chown BEFORE the swap", chownAt, swapAt)
	}
	if strings.Contains(fn, "os.Chown(dst") {
		t.Fatal("installBinary still chowns the destination AFTER the swap — must chown the staged file before the rename")
	}
}

// TestUpdateLockAndWatchdogLogModes: the /tmp lock fallback and the
// watchdog log must be created 0600 (a 0644 lock in world-writable /tmp is
// probeable/tamperable by local users; the log carries update findings).
// (The watchdog log lives in update_watchdog.go — the file split.)
func TestUpdateLockAndWatchdogLogModes(t *testing.T) {
	lockSrc := readSource(t, "update_lock.go")
	if !regexp.MustCompile(`os\.OpenFile\(lockPath, os\.O_CREATE\|os\.O_RDWR, 0o600\)`).MatchString(lockSrc) {
		t.Fatal("update lock must be opened 0o600 (world-writable /tmp fallback)")
	}
	updSrc := readSource(t, "update_watchdog.go")
	if !regexp.MustCompile(`pulsemon-watchdog\.log"\),\s*os\.O_CREATE\|os\.O_APPEND\|os\.O_WRONLY, 0o600\)`).MatchString(updSrc) {
		t.Fatal("pulsemon-watchdog.log must be created 0o600")
	}
}

// ---- consolidated from update_watchdog_bus_test.go ----

// The rollback watchdog must keep the service bus across the rollback:
// a buildWatchdogCommand that captures the authoritative bus
// ("user"/"system") at spawn time only for the systemd-run prefix and
// discards it would find, at rollback time, the service crashed
// (activating/failed — the unhealthy path) or stopped for the DB restore
// (the sensor-loss path), so detectRestart() (systemctl is-active)
// reports "" and the post-rollback restart is skipped entirely, or
// issued to the SYSTEM bus without --user — failing on every user-bus
// install. The monitor comes back with the restored binary and stays
// offline.
//
// These pins close the chain: the bus rides in the spawn argv, the CLI
// accepts and validates it, and BOTH rollback paths restart on the
// spawn-time bus. runRestart also resets a failed unit state first (a
// crash-looped broken binary trips StartLimitBurst, and until the failed
// state is cleared the restart fails with "start-limit-hit" no matter how
// often it is retried).
//
// Run with: go test -run 'TestBuildWatchdogCommandPassesBus|TestRunRestart|TestRunWatchdogUnhealthy|TestVerifySensorsRestartsWithSpawnBus|TestWatchdogCLI' .

// TestBuildWatchdogCommandPassesBus pins the spawn contract: the bus is in
// the watchdog argv (--bus) for every shape — plain and systemd-run
// transient unit, user/system, and the empty-bus (non-systemd) case, where
// the argv shape stays constant and the watchdog falls back to detection.
func TestBuildWatchdogCommandPassesBus(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	for _, p := range []string{exe, prev} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("plain", func(t *testing.T) {
		oldRun := systemdRunPath
		systemdRunPath = func() string { return "" }
		t.Cleanup(func() { systemdRunPath = oldRun })

		for _, bus := range []string{"user", "system", ""} {
			cmd := buildWatchdogCommand(exe, bus, "pw-unit-test")
			want := []string{prev, "update", "watchdog", "--prev", prev, "--dst", exe,
				"--bus", bus,
				"--timeout", watchdogTimeout().String(), "--old-pid", strconv.Itoa(os.Getpid())}
			if !reflect.DeepEqual(cmd.Args, want) {
				t.Errorf("bus=%q: args = %v, want %v", bus, cmd.Args, want)
			}
		}
	})

	t.Run("systemd-run", func(t *testing.T) {
		oldRun := systemdRunPath
		systemdRunPath = func() string { return "/usr/bin/systemd-run" }
		t.Cleanup(func() { systemdRunPath = oldRun })
		// C1: the transient-unit prefix carries --setenv tokens for
		// every PULSEMON_* var the spawn env has — pin the exact
		// argv with a CLEAN env (unset; the setenv pass-through
		// itself is pinned in c1_watchdog_spawn_test.go).
		for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
			if v, ok := os.LookupEnv(k); ok {
				os.Unsetenv(k)
				t.Cleanup(func() { os.Setenv(k, v) })
			}
		}

		for _, tc := range []struct {
			bus    string
			prefix []string
		}{
			// C1 (deliberate pin update): --scope is GONE — systemd 259
			// rejects `--scope --no-block` with an immediate rc=1, so
			// the spawn is a transient .service unit; `--` separates
			// the options from the binary path. m26: --unit rides the
			// prefix (unique per spawn).
			{"user", []string{"--user", "--no-block", "--collect", "--unit=pw-unit-test", "--"}},
			{"system", []string{"--no-block", "--collect", "--unit=pw-unit-test", "--"}},
		} {
			cmd := buildWatchdogCommand(exe, tc.bus, "pw-unit-test")
			want := append([]string{"/usr/bin/systemd-run"}, append(tc.prefix, prev, "update", "watchdog")...)
			if !reflect.DeepEqual(cmd.Args[:len(want)], want) {
				t.Fatalf("bus=%q: args = %v, want prefix %v", tc.bus, cmd.Args, want)
			}
			// --bus must ride into the watchdog argv past the unit prefix.
			idx := -1
			for i, a := range cmd.Args {
				if a == "--bus" {
					idx = i
				}
			}
			if idx < 0 || idx+1 >= len(cmd.Args) || cmd.Args[idx+1] != tc.bus {
				t.Errorf("bus=%q: argv missing --bus %q: %v", tc.bus, tc.bus, cmd.Args)
			}
		}
	})
}

// fakeSystemctl writes a fake systemctl that logs its argv to log, one
// call per line.
func fakeSystemctl(t *testing.T, script string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls.log")
	fake := filepath.Join(dir, "systemctl")
	full := "#!/bin/sh\n" + strings.ReplaceAll(script, "LOG", `"`+log+`"`)
	if err := os.WriteFile(fake, []byte(full), 0o755); err != nil {
		t.Fatal(err)
	}
	oldSP := systemctlPath
	systemctlPath = func() string { return fake }
	t.Cleanup(func() { systemctlPath = oldSP })
	return log
}

// TestRunRestartResetsFailedBeforeRestart pins the start-limit fix: a
// `reset-failed` on the SAME bus must be issued BEFORE the restart, for
// both user and system — without it, a crash-looped broken binary leaves
// the unit at start-limit-hit and the post-rollback restart can never
// succeed.
func TestRunRestartResetsFailedBeforeRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd restart pin: fakeSystemctl is a POSIX sh stub and systemctl is the Linux service bus — Windows restarts go through the SCM (that shape is pinned at source level in windows_service_test.go). The Linux gate still enforces this pin.")
	}
	for _, bus := range []string{"user", "system"} {
		t.Run(bus, func(t *testing.T) {
			log := fakeSystemctl(t, "echo \"$@\" >> LOG\nexit 0\n")

			if err := runRestart(bus, true); err != nil {
				t.Fatalf("runRestart(%q) = %v, want nil", bus, err)
			}
			b, err := os.ReadFile(log)
			if err != nil {
				t.Fatalf("read calls.log: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			// n10: --no-block makes systemctl return as soon as the restart
			// job is queued (an in-dashboard update must not deadlock on it).
			wantReset, wantRestart := "reset-failed pulsemon", "restart --no-block pulsemon"
			if bus == "user" {
				wantReset = "--user reset-failed pulsemon"
				wantRestart = "--user restart --no-block pulsemon"
			}
			if len(lines) != 2 || lines[0] != wantReset || lines[1] != wantRestart {
				t.Fatalf("systemctl calls = %v, want [%q, %q] (reset-failed before restart, on the same bus)", lines, wantReset, wantRestart)
			}
		})
	}
}

// TestRunRestartResetFailedFailureIsBestEffort pins the best-effort
// semantics: a reset-failed that fails (e.g. no such unit on the bus)
// must NOT block the restart — the restart is the load-bearing call.
func TestRunRestartResetFailedFailureIsBestEffort(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd restart pin: fakeSystemctl is a POSIX sh stub and systemctl is the Linux service bus — Windows restarts go through the SCM (that shape is pinned at source level in windows_service_test.go). The Linux gate still enforces this pin.")
	}
	log := fakeSystemctl(t, "echo \"$@\" >> LOG\ncase \"$1\" in\n  reset-failed) exit 1;;\nesac\nexit 0\n")

	if err := runRestart("system", true); err != nil {
		t.Fatalf("runRestart = %v, want nil (a reset-failed failure must not block the restart)", err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("read calls.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || lines[1] != "restart --no-block pulsemon" {
		t.Fatalf("systemctl calls = %v, want the restart to have run after the failed reset", lines)
	}
}

// unhealthyWatchdogFixture lays out the rollback inputs and points the
// healthz poll at a dead port (nothing answers → unhealthy).
func unhealthyWatchdogFixture(t *testing.T) (prev, dst string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "x.db"))
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1")
	prev = filepath.Join(dir, "pulsemon.prev")
	dst = filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	return prev, dst
}

// TestRunWatchdogUnhealthyRestartsWithSpawnBus is the core pin for the
// unhealthy path: the service has CRASHED (detectRestart reports ""), the
// rollback restored the previous binary, and the restart must now go out
// on the SPAWN-TIME bus — a detect-only lookup would return "" and
// skip the restart, leaving the monitor dead.
func TestRunWatchdogUnhealthyRestartsWithSpawnBus(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)

	var restarted []string
	oD, oP := detectRestart, performRestart
	detectRestart = func() string { return "" } // the crashed service: is-active reports nothing
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	t.Cleanup(func() { detectRestart, performRestart = oD, oP })

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (rollback + restart on the spawn-time bus)", code)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 1 || restarted[0] != "user" {
		t.Fatalf("restarted = %v, want [user] (the spawn-time bus — a crashed service is not 'active', so re-detection must not decide the restart)", restarted)
	}
}

// Positive control: no spawn-time bus AND nothing detectable — the safe
// default is to roll back and NOT guess a restart (a blind system-bus
// restart on a user-bus install would fail; a restart with no bus at all
// is a guess on a mixed fleet).
func TestRunWatchdogUnhealthyNoBusNoRestart(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)

	var restarted []string
	oD, oP := detectRestart, performRestart
	detectRestart = func() string { return "" }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	t.Cleanup(func() { detectRestart, performRestart = oD, oP })

	code := runWatchdog(prev, dst, "", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (rollback succeeded; no bus is not an error)", code)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 0 {
		t.Fatalf("restarted = %v, want none (no spawn-time bus, nothing detected — the old safe default)", restarted)
	}
}

// TestVerifySensorsRestartsWithSpawnBus is the core pin for the sensor-loss
// path: after the stop-for-restore, the service is DOWN, so detectRestart
// reports "" — issuing
// `systemctl restart pulsemon` on the SYSTEM bus (no --user) would fail
// on every user-bus install. The restart must go out on the spawn-time bus.
func TestVerifySensorsRestartsWithSpawnBus(t *testing.T) {
	// live=1 < backup=3 → data loss → the full restore path.
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)

	var restarted []string
	oldWait, oldState, oldStop := restartSensorWait, serviceStateFn, stopForRestoreFn
	oldPerf, oldDetect := performRestart, detectRestart
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	stopForRestoreFn = func(string) error { return nil }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	detectRestart = func() string { return "" } // post-stop: the service is down
	t.Cleanup(func() {
		restartSensorWait, serviceStateFn, stopForRestoreFn = oldWait, oldState, oldStop
		performRestart, detectRestart = oldPerf, oldDetect
	})

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user", 1)

	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("live DB after restore = %d sensors, want 3 (from the backup)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "OLD" {
		t.Errorf("binary = %q, want OLD (rolled back)", got)
	}
	if len(restarted) != 1 || restarted[0] != "user" {
		t.Fatalf("restarted = %v, want [user] (the spawn-time bus — after the stop, re-detection reports \"\" and a detect-only restart would hit the system bus without --user)", restarted)
	}
}

// TestWatchdogCLIRejectsUnknownBus pins the parse-time validation: a
// garbage --bus is refused before the watchdog touches anything (it would
// otherwise be issued to systemctl for a unit that is not there).
func TestWatchdogCLIRejectsUnknownBus(t *testing.T) {
	dir := t.TempDir()
	prev, dst := filepath.Join(dir, "p.prev"), filepath.Join(dir, "p")
	if err := os.WriteFile(prev, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out := captureOutput(t, func() int {
		return runUpdate([]string{"watchdog", "--prev", prev, "--dst", dst, "--bus", "bogus"})
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (an unknown bus must be refused at parse time)", code)
	}
	if !strings.Contains(out, "invalid --bus") {
		t.Errorf("output missing the invalid --bus diagnostic: %s", out)
	}
}

// TestWatchdogCLIAcceptsKnownBus is the positive control: a valid --bus
// sails through parsing and reaches the old-pid guard (which exits 1
// while the "old" process — us — is alive). Reaching the guard proves the
// bus was accepted, not rejected.
func TestWatchdogCLIAcceptsKnownBus(t *testing.T) {
	dir := t.TempDir()
	prev, dst := filepath.Join(dir, "p.prev"), filepath.Join(dir, "p")
	if err := os.WriteFile(prev, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}

	oT := wdOldProcTimeout
	wdOldProcTimeout = 200 * time.Millisecond
	t.Cleanup(func() { wdOldProcTimeout = oT })

	code, out := captureOutput(t, func() int {
		return runUpdate([]string{"watchdog", "--prev", prev, "--dst", dst, "--bus", "user",
			"--old-pid", strconv.Itoa(os.Getpid())})
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (the old-pid guard exits; parsing must not)", code)
	}
	if !strings.Contains(out, "still alive") {
		t.Errorf("output missing the old-pid guard message (parsing accepted the bus and reached the guard): %s", out)
	}
}

// ---- consolidated from update_watchdog_restore_order_test.go ----

// update_watchdog.go — DB-close ordering + WAL survival.
// Two failure modes the old code had:
//   1. runWatchdog deferred db.Close() until return, leaving the live handle
//      OPEN during verifySensorsIntactWatchdog's restoreDatabaseFile — on
//      Windows the -wal/-shm deletion and the rename fail (sharing violation),
//      on Linux the deferred close checkpoints against the unlinked inode.
//   2. restoreDatabaseFile deleted the live -wal/-shm BEFORE opening/copying/
//      syncing the backup — a copy/disk-full error destroyed live WAL data.
//
// Run with: go test -run 'TestM4|TestRestoreDatabaseFileStages' .

// restoreDatabaseFile must STAGE (open backup → copy → Chmod → Sync → Close
// the temp file) BEFORE removing the live -wal/-shm or renaming. A failed
// copy must leave the live file AND its WAL sidecars untouched.
func TestRestoreDatabaseFileStagesBeforeWalDeletion(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "backup.db")
	// A live file + stale WAL sidecars standing in for the in-flight session.
	if err := os.WriteFile(live, []byte("LIVE"), 0o600); err != nil {
		t.Fatal(err)
	}
	walPath := live + "-wal"
	shmPath := live + "-shm"
	if err := os.WriteFile(walPath, []byte("STALE-WAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shmPath, []byte("STALE-SHM"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The backup is a DIRECTORY, not a readable file — the staging copy fails.
	if err := os.Mkdir(backup, 0o755); err != nil {
		t.Fatal(err)
	}

	err := restoreDatabaseFile(backup, live)
	if err == nil {
		t.Fatal("restoreDatabaseFile on a directory backup must fail")
	}

	// The live file must still be the old bytes.
	if got, _ := os.ReadFile(live); string(got) != "LIVE" {
		t.Errorf("live file = %q, want %q (untouched)", got, "LIVE")
	}
	// The stale WAL sidecars must survive — they hold un-checkpointed data.
	if got, _ := os.ReadFile(walPath); string(got) != "STALE-WAL" {
		t.Errorf("-wal = %q, want %q (must survive a failed restore)", got, "STALE-WAL")
	}
	if got, _ := os.ReadFile(shmPath); string(got) != "STALE-SHM" {
		t.Errorf("-shm = %q, want %q (must survive a failed restore)", got, "STALE-SHM")
	}
	// No staged temp file may be left behind by the failed copy.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-restore-") {
			t.Errorf("a failed restore must not leave a staged temp file behind: %s", e.Name())
		}
	}
}

// Positive control: a successful restore removes the live -wal/-shm and the
// live file becomes the backup bytes.
func TestRestoreDatabaseFileSuccessRemovesWal(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "backup.db")
	if err := os.WriteFile(live, []byte("LIVE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live+"-wal", []byte("W"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("SNAPSHOT"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restoreDatabaseFile(backup, live); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got, _ := os.ReadFile(live); string(got) != "SNAPSHOT" {
		t.Errorf("live file = %q, want %q", got, "SNAPSHOT")
	}
	if _, err := os.Stat(live + "-wal"); !os.IsNotExist(err) {
		t.Error("-wal must be removed after a successful restore")
	}
}

// The healthy path (data loss) must close the live handle BEFORE the restore:
// a query on the handed-in db must fail after the call returns. This is the
// behavioral observable of "close after restartSensorWait, before restore".
func TestVerifySensorsClosesLiveDBBeforeRestore(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	withVerifyHarness(t, h)

	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}

	verifySensorsIntactWatchdog(st, prevBin, dstBin, "", h.liveCount)

	if _, err := st.DB.Query("SELECT count(*) FROM sensors"); err == nil {
		t.Error("live DB handle must be closed by the verifier (query succeeded after verify) — restore must not run under a live handle")
	}
	if h.stopped {
		t.Error("stopped service: no stop call expected")
	}
	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("live DB = %d sensors, want 3 (restored from backup)", n)
	}
}

// Source-shape pin: db.Close() in verifySensorsIntactWatchdog must precede
// the restoreDatabaseFile call (the behavioral test above cannot see the
// intra-function ordering).
func TestVerifySensorsClosesDBBeforeRestoreInSource(t *testing.T) {
	// readSource normalizes CRLF -> LF (7799210): the exact-string guard
	// match below ("if db != nil {\n		db.Close()\n	}") never hit on a
	// Windows autocrlf checkout (\r\n between every pair of lines), which
	// reddened the pin with "must contain an early db.Close() guard".
	// Pins test the FILE's shape, not the checkout's line-ending policy.
	body := readSource(t, "update_watchdog.go")
	start := strings.Index(body, "func verifySensorsIntactWatchdog(")
	if start < 0 {
		t.Fatal("verifySensorsIntactWatchdog not found in update_watchdog.go")
	}
	end := strings.Index(body[start:], "\n}")
	if end < 0 {
		t.Fatal("verifySensorsIntactWatchdog body not found")
	}
	fn := body[start : start+end]
	// The early close is INSIDE an explicit guard (not the deferred close at
	// the top of the function) and must precede the restore call.
	guardIdx := strings.Index(fn, "if db != nil {\n\t\tdb.Close()\n\t}")
	restoreIdx := strings.Index(fn, "restoreDatabaseFile(")
	if guardIdx < 0 || restoreIdx < 0 {
		t.Fatal("verifySensorsIntactWatchdog must contain an early db.Close() guard and a restoreDatabaseFile call")
	}
	if guardIdx > restoreIdx {
		t.Error("Early db.Close() must appear BEFORE restoreDatabaseFile — the live handle must not survive into the restore")
	}
}

// ---- consolidated from update_watchdog_state_test.go ----

// C4 pins: the watchdog's data-restore path must never touch the DB unless
// the service is CONFIRMED stopped. Pre-C4, serviceStateFn re-detected the
// bus via detectRestartSystemd() (is-active exit code only) and mapped
// "no bus", "activating", "deactivating", and empty/timeout output all to
// "stopped" — so a service mid-activation (holding the DB in InitSchema) or
// a wedged bus read as safe-to-restore, and restoreDatabaseFile deleted
// -wal/-shm and renamed the backup over a live DB.

// TestServiceStateLinuxMapping pins the real Linux serviceStateFn's state
// map against a fake systemctl: only a confirmed "inactive"/"failed" reads
// as "stopped"; transitional states read as "pending"; empty output,
// unknown states, and a missing bus fail closed ("" + err) and NEVER read
// as "stopped".
func TestServiceStateLinuxMapping(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only pin: this test maps the LINUX serviceStateFn's systemctl is-active output via the POSIX fake-systemctl stub. The Windows serviceStateFn queries the SCM (a real installed service); that shape is pinned at source level in windows_service_test.go. The Linux gate still enforces this pin.")
	}
	cases := []struct {
		name    string
		script  string
		bus     string
		want    string
		wantErr bool
	}{
		{"active", "echo active\nexit 0\n", "user", "running", false},
		{"inactive", "echo inactive\nexit 3\n", "user", "stopped", false},
		{"failed", "echo failed\nexit 3\n", "user", "stopped", false},
		{"activating", "echo activating\nexit 1\n", "user", "pending", false},
		{"deactivating", "echo deactivating\nexit 3\n", "user", "pending", false},
		{"reloading", "echo reloading\nexit 3\n", "user", "pending", false},
		{"empty-timeout", "exit 124\n", "user", "", true},
		{"unknown-state", "echo someotherstate\nexit 3\n", "user", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeSystemctl(t, tc.script)
			got, err := serviceStateFn(tc.bus)
			if (err != nil) != tc.wantErr {
				t.Fatalf("serviceStateFn(%q) err = %v, wantErr %v", tc.bus, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("serviceStateFn(%q) = %q, want %q", tc.bus, got, tc.want)
			}
		})
	}

	// No spawn-time bus: fail closed WITHOUT probing systemctl at all —
	// the watchdog's parent (the running server) holds the DB open in
	// every environment where the bus is undetectable.
	t.Run("no-bus-fails-closed", func(t *testing.T) {
		log := fakeSystemctl(t, "echo active\nexit 0\n")
		got, err := serviceStateFn("")
		if err == nil {
			t.Fatal("serviceStateFn(\"\") must fail closed (no bus = cannot confirm the DB is unheld)")
		}
		if got != "" {
			t.Fatalf("state = %q, want \"\"", got)
		}
		if b, _ := os.ReadFile(log); len(b) != 0 {
			t.Fatalf("systemctl must not be invoked without a bus, got calls: %s", b)
		}
	})
}

// TestVerifySensorsRefusesRestoreWhenStopNotConfirmed pins the gate's
// post-stop re-check: a stop that "succeeds" but leaves the service NOT
// confirmed stopped (still transitional) must refuse the restore — a live
// writer still holds the DB.
func TestVerifySensorsRefusesRestoreWhenStopNotConfirmed(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)

	oldWait, oldState, oldStop := restartSensorWait, serviceStateFn, stopForRestoreFn
	oldPerf, oldDetect := performRestart, detectRestart
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
	// The service stays "pending" no matter what: the stop did not take.
	serviceStateFn = func(string) (string, error) { return "pending", nil }
	var stops int
	stopForRestoreFn = func(string) error { stops++; return nil }
	performRestart = func(string, bool) error { return nil }
	detectRestart = func() string { return "" }
	t.Cleanup(func() {
		restartSensorWait, serviceStateFn, stopForRestoreFn = oldWait, oldState, oldStop
		performRestart, detectRestart = oldPerf, oldDetect
	})

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user", 1)

	if n := liveSensorCount(t, dir); n != 1 {
		t.Errorf("live DB = %d sensors, want 1 (MUST be untouched — the stop was not confirmed stopped)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("binary must NOT be rolled back when the stop is not confirmed")
	}
	if stops != 1 {
		t.Errorf("stops = %d, want 1 (the pending state must trigger a stop attempt)", stops)
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "refusing DB restore") {
		t.Errorf("log must record the refusal, got: %s", log)
	}
}

// TestVerifySensorsActivatingServiceNoRestore is the C4 end-to-end pin:
// the service is mid-activating (holding the DB in InitSchema) when the
// watchdog detects data loss. Pre-C4, detectRestartSystemd() reported ""
// for a non-active service, serviceStateFn read that as "stopped", and the
// restore overwrote the live DB. The fixed gate sees "pending", attempts
// the stop, the stop is refused (a service mid-activation is not stoppable
// on this path), and NOTHING is touched.
func TestVerifySensorsActivatingServiceNoRestore(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	// The fake service: is-active prints "activating" (exit 1); stop is
	// refused (exit 1).
	fakeSystemctl(t, `echo "$@" >> LOG
if [ "$#" -ge 2 ] && [ "$2" = "stop" ]; then
  exit 1
fi
echo "activating"
exit 1
`)

	oldWait := restartSensorWait
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
	t.Cleanup(func() { restartSensorWait = oldWait })

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user", 1)

	if n := liveSensorCount(t, dir); n != 1 {
		t.Errorf("live DB = %d sensors, want 1 (MUST be untouched — the service is mid-activation and holds the DB)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("binary must NOT be rolled back while the service is mid-activation")
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "DATA LOSS") {
		t.Errorf("log must record the detected data loss, got: %s", log)
	}
}

// ---- consolidated from update_watchdog_tmp_close_test.go ----

// M4 residual: restoreDatabaseFile close discipline.
// Two residuals the M4 fix (bf8cd7a) left behind:
//   1. The final close tested the PREVIOUS step's error (always nil after a
//      successful Sync), so a Close/flush failure was swallowed and the
//      rename ran over a possibly-incomplete file.
//   2. Every early return (copy/Chmod/Sync failure) left tmp OPEN when the
//      deferred Remove ran — on Windows the Remove then fails with a sharing
//      violation and the staged copy leaks.
//
// Run with: go test -run 'TestRestoreDatabaseFileTmpCloseDiscipline' .

// The Close error must be checked against its own variable, and the deferred
// cleanup must close an unclosed tmp before removing it. The platform
// behavior (a Windows sharing violation on Remove-with-open-handle) is
// unreachable from the Linux gate box, so this is a source-shape pin; the
// no-orphan contract that IS observable on Linux is pinned behaviorally in
// TestRestoreDatabaseFileStagesBeforeWalDeletion.
func TestRestoreDatabaseFileTmpCloseDiscipline(t *testing.T) {
	src, err := os.ReadFile("update_watchdog.go")
	if err != nil {
		t.Fatalf("read update_watchdog.go: %v", err)
	}
	body, ok := funcBody(string(src), "restoreDatabaseFile")
	if !ok {
		t.Fatal("restoreDatabaseFile not found in update_watchdog.go")
	}
	// Vector 1: the close is checked against its OWN error.
	if !strings.Contains(body, "cerr := tmp.Close(); cerr != nil") {
		t.Error("restoreDatabaseFile must check tmp.Close() against its own error (cerr != nil) — testing the previous step's always-nil result would swallow flush/close failures")
	}
	// Vector 2: the deferred cleanup closes an unclosed tmp before removing
	// it, so no early return leaves the staged copy open.
	if !strings.Contains(body, "if !closed {") || !strings.Contains(body, "_ = tmp.Close()") {
		t.Error("restoreDatabaseFile's deferred cleanup must close an unclosed tmp before removing it — every early return must not leave the staged copy open")
	}
}

// ---- consolidated from update_watchdog_verify_test.go ----

// Watchdog data-integrity check: the
// HEALTHY path of runWatchdog runs verifySensorsIntactWatchdog — when the
// live sensor count dropped below the pre-update backup, restore the
// pre-update DB and roll the binary back. The restore is gated on service
// state (a running service holds the DB open; a denied stop means nothing
// is touched). Platform-neutral on purpose so the Linux gate box can
// EXECUTE it.
//
// Run with: go test -run 'TestVerifySensors' .

// verifyHarness stubs every seam the verification touches.
type verifyHarness struct {
	liveCount    int
	liveOK       bool
	serviceState string
	stateErr     error
	stopErr      error
	stopped      bool
	restarted    bool
}

func withVerifyHarness(t *testing.T, h *verifyHarness) {
	t.Helper()
	oldWait, oldState, oldStop := restartSensorWait, serviceStateFn, stopForRestoreFn
	oldPerf, oldDetect := performRestart, detectRestart
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) {
		return h.liveCount, h.liveOK, "test"
	}
	serviceStateFn = func(string) (string, error) { return h.serviceState, h.stateErr }
	stopForRestoreFn = func(string) error {
		h.stopped = true
		if h.stopErr == nil {
			// systemctl stop returns only once the unit is fully down:
			// a clean stop re-reads as "stopped" (the gate re-checks).
			h.serviceState = "stopped"
		}
		return h.stopErr
	}
	performRestart = func(string, bool) error { h.restarted = true; return nil }
	detectRestart = func() string { return "test-bus" }
	t.Cleanup(func() {
		restartSensorWait, serviceStateFn, stopForRestoreFn = oldWait, oldState, oldStop
		performRestart, detectRestart = oldPerf, oldDetect
	})
}

func watchdogVerifyLog(t *testing.T, dir string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "pulsemon-watchdog.log"))
	return string(b)
}

// setupVerifyFixture lays out: a live DB (liveSensors sensors), a
// pulsemon.db.preupdate backup (backupSensors sensors), and the binary pair
// (prevBin = OLD, dstBin = NEW).
func setupVerifyFixture(t *testing.T, liveSensors, backupSensors int) (dir, prevBin, dstBin string) {
	t.Helper()
	dir = t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, liveSensors)
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	if backupSensors >= 0 {
		// Make the "pre-update" snapshot the way PRODUCTION does —
		// store.BackupTo (VACUUM INTO) — so the fixture has the real
		// .preupdate shape: a delete-journal snapshot, NOT a byte-copy
		// of a WAL file (a read-only open of a WAL-mode file creates
		// -wal/-shm sidecars, which the read-only pin must not see).
		src := filepath.Join(dir, "backup-src.db")
		seedSensors(t, src, backupSensors)
		st, err := store.NewStore(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.BackupTo(backup); err != nil {
			t.Fatal(err)
		}
		st.Close()
		os.Remove(src)
	}
	prevBin = filepath.Join(dir, "pulsemon.exe.prev")
	dstBin = filepath.Join(dir, "pulsemon.exe")
	if err := os.WriteFile(prevBin, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstBin, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, prevBin, dstBin
}

func liveSensorCount(t *testing.T, dir string) int {
	t.Helper()
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatalf("open live DB: %v", err)
	}
	defer st.Close()
	n, err := st.SensorCount()
	if err != nil {
		t.Fatalf("live SensorCount: %v", err)
	}
	return n
}

// 3 before, 3 after: verified, nothing touched.
func TestVerifySensorsIntactNoAction(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 3, 3)
	h := &verifyHarness{liveCount: 3, liveOK: true, serviceState: "running"}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if h.stopped || h.restarted {
		t.Error("intact sensors: no stop/restart expected")
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("intact sensors: the binary must not be rolled back")
	}
	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("intact sensors: live DB = %d sensors, want 3 (untouched)", n)
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "sensors intact") {
		t.Errorf("log must record 'sensors intact', got: %s", log)
	}
}

// 3 before, 1 after, service STOPPED (the crash-loop case): restore the DB
// and roll the binary back, then restart.
func TestVerifySensorsDataLossStoppedServiceRestores(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if h.stopped {
		t.Error("stopped service: no stop call expected")
	}
	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("live DB after restore = %d sensors, want 3 (from the backup)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "OLD" {
		t.Error("binary must be rolled back to the previous one")
	}
	if !h.restarted {
		t.Error("the service must be restarted on the restored pair")
	}
	log := watchdogVerifyLog(t, dir)
	if !strings.Contains(log, "DATA LOSS") || !strings.Contains(log, "previous binary restored") {
		t.Errorf("log must record the data loss and the restore, got: %s", log)
	}
}

// 3 before, 1 after, service RUNNING and the stop DENIED (the Windows VSA
// case): nothing is touched (a restore under a live writer corrupts the
// data), and the log carries manual-restore instructions.
func TestVerifySensorsDataLossRunningStopDenied(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{
		liveCount:    1,
		liveOK:       true,
		serviceState: "running",
		stopErr:      errors.New("access is denied"),
	}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if n := liveSensorCount(t, dir); n != 1 {
		t.Errorf("live DB = %d sensors, want 1 (MUST be untouched when the stop is denied)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("binary must NOT be rolled back when the stop is denied")
	}
	if h.restarted {
		t.Error("no restart when the stop is denied")
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "MANUAL ACTION REQUIRED") {
		t.Errorf("log must carry manual-restore instructions, got: %s", log)
	}
}

// 3 before, 1 after, service RUNNING and the stop SUCCEEDS (the Linux /
// elevated case): full restore.
func TestVerifySensorsDataLossRunningStopSucceeds(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if !h.stopped {
		t.Error("running service: the stop must be attempted first")
	}
	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("live DB after restore = %d sensors, want 3", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "OLD" {
		t.Error("binary must be rolled back")
	}
	if !h.restarted {
		t.Error("the service must be restarted on the restored pair")
	}
}

// No pre-update backup: nothing to compare against — skip, no action.
func TestVerifySensorsNoBackupSkips(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 3, -1)
	h := &verifyHarness{liveCount: 3, liveOK: true, serviceState: "running"}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if h.stopped || h.restarted {
		t.Error("no backup: no action expected")
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "skipped") {
		t.Errorf("log must record the skip, got: %s", log)
	}
}

// A backup with zero sensors: nothing to lose — skip, no action.
func TestVerifySensorsZeroBackupSkips(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 0, 0)
	h := &verifyHarness{liveCount: 0, liveOK: true, serviceState: "running"}
	withVerifyHarness(t, h)

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if h.stopped || h.restarted {
		t.Error("empty backup: no action expected")
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "nothing to verify") {
		t.Errorf("log must record 'nothing to verify', got: %s", log)
	}
}

// M17.4: the verifier-level "live count unavailable → skip" test is gone —
// the combined wait moved that adjudication to runWatchdog: an unanswered
// service never reaches the verifier (it lands in the unhealthy branch,
// restore + rollback). TestM17WatchdogDeadServiceBetweenPollsRollsBack
// pins the new shape end-to-end.

// A VERIFIED update (sensors intact) must remove
// the pre-update backup. A surviving snapshot is the stale-baseline trap:
// months of legitimate sensor deletion later, a future watchdog comparing
// the lower live count against THIS months-old backup would declare data
// loss and restore it — wiping the intervening months of config, users
// and history.
func TestVerifySensorsIntactRemovesVerifiedBackup(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 3, 3)
	h := &verifyHarness{liveCount: 3, liveOK: true, serviceState: "running"}
	withVerifyHarness(t, h)

	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Errorf("verified backup must be removed after a healthy update (stat err=%v) — a stale snapshot is a false-positive restore waiting to happen", err)
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "sensors intact") {
		t.Errorf("log must record 'sensors intact', got: %s", log)
	}
}

// Positive control to the pin above: the DATA-LOSS path restores FROM the
// backup — it must NOT remove it (restoreDatabaseFile copies; the
// operator may need the snapshot again after the rollback).
func TestVerifySensorsDataLossKeepsBackup(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	withVerifyHarness(t, h)

	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "", h.liveCount)

	if _, err := os.Stat(backup); err != nil {
		t.Errorf("the data-loss path restores FROM the backup — it must keep it (stat err=%v)", err)
	}
}

// The watchdog must open the backup READ-ONLY.
// Source-shape pin: the behavioral discriminator is invisible to a
// post-run directory check — a read-write WAL open DOES create -wal/-shm
// sidecars, but the watchdog's own Close() (last connection) checkpoints
// and removes them, so both shapes end with a clean directory. The
// store-level proof that NewStoreReadOnly genuinely refuses writes lives
// in internal/store/store_backup_replace_test.go; this pin proves the
// watchdog is the consumer of it.
func TestVerifySensorsOpensBackupReadOnly(t *testing.T) {
	src, err := os.ReadFile("update_watchdog.go") // verifySensorsIntactWatchdog moved there in the file split
	if err != nil {
		t.Fatalf("read update_watchdog.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func verifySensorsIntactWatchdog(")
	if start < 0 {
		t.Fatal("verifySensorsIntactWatchdog not found in update_watchdog.go")
	}
	end := strings.Index(body[start:], "\n}")
	if end < 0 {
		t.Fatal("verifySensorsIntactWatchdog body not found")
	}
	fn := body[start : start+end]
	if !strings.Contains(fn, "store.NewStoreReadOnly(backup)") {
		t.Error("verifySensorsIntactWatchdog no longer opens the pre-update backup with store.NewStoreReadOnly — the verifier must never write to the safety copy")
	}
	if strings.Contains(fn, "store.NewStore(backup)") {
		t.Error("verifySensorsIntactWatchdog opens the backup read-write (store.NewStore) — the safety copy becomes writable and WAL sidecars get created beside it")
	}
}

// ---- consolidated from upgrade_safety_test.go ----

// Windows upgrade safety — source-level pins for
// installer/pulsemon.iss (the .iss itself is compile-gated by ISCC on the
// release workflow; these pins catch regressions of the two installer
// behaviors on the Linux gate box, same pattern as TestInstallerRegistersVSA).
//
// Run with: go test -run 'TestInstallerDashboardHealthzGated|TestInstallerPreStopDBBackup' .

// Item 2: the installer must not open the dashboard before the service
// answers. Opening it immediately after sc start would load
// a dead port ~4s before the service bound it, and the dashboard rendered
// its empty "no sensors" state - on an upgrade that reads as "the sensors
// were wiped" (nothing was lost). The contract: poll healthz (HealthzAlive) up
// to ~15s and open the browser only once the service answers.
func TestInstallerDashboardHealthzGated(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")

	if !regexp.MustCompile(`(?m)^function HealthzAlive`).MatchString(iss) {
		t.Fatal("installer/pulsemon.iss is missing the HealthzAlive() function (healthz poll before opening the dashboard)")
	}
	// r-healthz-native: the probe is the binary's own -healthz-http
	// (TLS-aware). The old pin asserted the plain-HTTP Invoke-WebRequest
	// probe of the fixed local port, which always failed on TLS installs
	// (stalled OpenDashboard 15s and stranded pulsemon.db.preupdate with
	// all DB secrets). History: docs/DECISIONS.md -> windows-upgrade-safety,
	// r-healthz-native.
	if !regexp.MustCompile(`Exec\(ExpandConstant\('\{app\}\\pulsemon\.exe'\), '-healthz-http'`).MatchString(iss) {
		t.Fatal("HealthzAlive() must probe the native pulsemon.exe -healthz-http (TLS-aware)")
	}
	// OpenDashboard must LOOP on HealthzAlive before the ShellExec open.
	// (Whole-file index ordering: the procedure body nests a `for` block,
	// so a `.*?end;` capture would stop at the loop's own end;.)
	procPos := regexp.MustCompile(`procedure OpenDashboard;`).FindStringIndex(iss)
	pollPos := regexp.MustCompile(`if HealthzAlive\(\) then`).FindStringIndex(iss)
	openPos := regexp.MustCompile(`ShellExec\('open'`).FindStringIndex(iss)
	if procPos == nil || pollPos == nil || openPos == nil {
		t.Fatal("OpenDashboard must poll HealthzAlive() before ShellExec('open')")
	}
	if !(procPos[0] < pollPos[0] && pollPos[0] < openPos[0]) {
		t.Fatal("OpenDashboard opens the browser BEFORE the healthz poll (the dead-port regression)")
	}
}

// Item 4: the installer must make a pre-upgrade safety copy of the DB
// (pulsemon.db.preupdate) while the service is STOPPED - both on the
// upgrade path (PrepareToInstall, before the .exe overwrite) and on the
// uninstall path (after the service is stopped). The self-update path
// makes the same copy from inside the running service (VACUUM INTO, see
// update.go); this pin covers the installer half.
func TestInstallerPreStopDBBackup(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")

	if !regexp.MustCompile(`(?m)^procedure BackupDatabasePreUpdate`).MatchString(iss) {
		t.Fatal("installer/pulsemon.iss is missing the BackupDatabasePreUpdate() procedure")
	}
	if !regexp.MustCompile(`FileCopy\(DataDir\(\) \+ '\\pulsemon\.db', DataDir\(\) \+ '\\pulsemon\.db\.preupdate', False\)`).MatchString(iss) {
		t.Fatal("BackupDatabasePreUpdate() must FileCopy pulsemon.db -> pulsemon.db.preupdate (M18: FailIfExists=False so a stale .preupdate is overwritten)")
	}
	prepare := regexp.MustCompile(`(?s)function PrepareToInstall.*?end;`).FindString(iss)
	if prepare == "" {
		t.Fatal("function PrepareToInstall not found")
	}
	if !regexp.MustCompile(`BackupDatabasePreUpdate;`).MatchString(prepare) {
		t.Fatal("PrepareToInstall no longer makes the pre-upgrade DB backup (after the service stop)")
	}
	uninstall := regexp.MustCompile(`(?s)procedure CurUninstallStepChanged.*?end;`).FindString(iss)
	if uninstall == "" {
		t.Fatal("procedure CurUninstallStepChanged not found")
	}
	if !regexp.MustCompile(`BackupDatabasePreUpdate;`).MatchString(uninstall) {
		t.Fatal("the uninstall path no longer leaves a final consistent DB backup")
	}
}

// Item 3 (installer-adjacent wiring): BOTH self-update paths must make the
// pre-swap DB backup BEFORE installBinary swaps the binary. Source-level
// ordering pin (the behavior itself is pinned by update_preupdate_test.go).
// The API path must back up through the LIVE store (s.db — the handler
// runs inside the server; a second connection pool on the same file is
// the second-pool shape), and the CLI path passes nil (it has no
// in-process store).
func TestSelfUpdatePreUpdateBackupShape(t *testing.T) {
	// M10: only the API auto-restart branch (which spawns the in-process
	// watchdog) writes a .preupdate safety copy, via
	// backupPreUpdateForWatchdog (backs up through the live store, removes a
	// stale baseline on failure). installBinary only replaces the
	// executable — it never touches the DB — so the backup is a
	// pre-RESTART safety copy, not a pre-swap one. The CLI path has no
	// watchdog consumer, so it must NOT write a stranded copy (residual
	// secrets + stale-baseline wipe trap).

	// API path: the auto-restart branch backs up via the live store.
	if !regexp.MustCompile(`backupPreUpdateForWatchdog\(s\.db\)`).MatchString(readSource(t, "update_api.go")) {
		t.Fatal("update_api.go: the auto-restart branch must back up via backupPreUpdateForWatchdog(s.db), not open a second store on the same file")
	}

	// CLI path: NO stranded .preupdate (M10). No watchdog consumes it, so
	// writing one leaves residual secrets + a stale-baseline wipe trap.
	if regexp.MustCompile(`backupDatabasePreUpdate\(`).MatchString(readSource(t, "update.go")) {
		t.Fatal("update.go: the CLI update path must NOT write a stranded .preupdate (M10) — no watchdog consumes it")
	}

	// The watchdog-branch backup removes a stale .preupdate on failure
	// (stale-baseline protection — never validate against an old copy).
	if !regexp.MustCompile(`removeStalePreUpdateBackup\(\)`).MatchString(readSource(t, "update_install.go")) {
		t.Fatal("update_install.go: backupPreUpdateForWatchdog must remove a stale .preupdate on backup failure")
	}
}

// All three installer stop sites must wait for a confirmed stop.
// Asynchronous `sc.exe stop` + a fixed Sleep(2000), immediately followed
// by copying pulsemon.db to .preupdate (upgrade/uninstall) and
// overwriting pulsemon.exe / deleting the registration, would race
// Pulsemon's graceful shutdown (which can drain up to 30s): the
// .preupdate copy could capture the DB while its WAL was still open (a
// stale/corrupt safety copy) and the overwrite/delete could hit a
// sharing violation or be deferred by the SCM. WaitForServiceStopped()
// polls the SCM until it reports STOPPED (or the service is absent), up
// to 35s, at every stop site.
func TestInstallerWaitsForServiceStopped(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")

	if !regexp.MustCompile(`(?m)^function WaitForServiceStopped`).MatchString(iss) {
		t.Fatal("installer/pulsemon.iss is missing the WaitForServiceStopped() function (SCM STOPPED poll before .exe/DB/registration access)")
	}
	if !strings.Contains(iss, "AddSeconds(35)") {
		t.Fatal("WaitForServiceStopped() must bound the SCM poll at 35s (the graceful shutdown can drain for 30s)")
	}
	if !strings.Contains(iss, "Get-Service") {
		t.Fatal("WaitForServiceStopped() must poll the SCM state via Get-Service (the same source `sc query` reads)")
	}
	if strings.Contains(iss, "Sleep(2000)") {
		t.Fatal("installer/pulsemon.iss must not use a fixed Sleep(2000) after `sc stop` (async stop + fixed sleep races the 30s graceful shutdown)")
	}
	// All three stop sites must wait for STOPPED: the upgrade path
	// (PrepareToInstall, before the DB copy + .exe overwrite), the
	// uninstall path (StopAndDeleteService), and the service-rebuild
	// path (CreateService's delete+recreate).
	for _, proc := range []string{
		`function PrepareToInstall`,
		`procedure StopAndDeleteService`,
		`procedure CreateService`,
	} {
		body := regexp.MustCompile(`(?s)` + proc + `.*?end;`).FindString(iss)
		if body == "" {
			t.Fatalf("%s not found in installer/pulsemon.iss", proc)
		}
		if !strings.Contains(body, "sc.exe'), 'stop ") {
			t.Fatalf("%s must request the service stop via sc.exe stop", proc)
		}
		if !strings.Contains(body, "WaitForServiceStopped") {
			t.Fatalf("%s must call WaitForServiceStopped() after sc stop (before DB copy / .exe overwrite / sc delete)", proc)
		}
	}
}

// ---- consolidated from version_token_test.go ----

// fetchRelease URL-path guard: normal tags (incl. pre-release) pass, traversal
// and whitespace/control junk fail (and fetchRelease surfaces a clean error).

// TestValidVersionToken locks the fetchRelease URL-path guard: normal tags
// (incl. pre-release) pass, traversal and whitespace/control junk fail.
func TestValidVersionToken(t *testing.T) {
	ok := []string{"v0.2.2", "v1.0", "v10.20.30", "v1.2.3-rc1", "v1.2.3+build5"}
	bad := []string{"", "v", "0.2.2", "v../evil", "v0.2 2", "v0.2.2\n", "v" + strings.Repeat("9", 50), "v0.2.2; rm"}
	for _, s := range ok {
		if !validVersionToken(s) {
			t.Errorf("validVersionToken(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if validVersionToken(s) {
			t.Errorf("validVersionToken(%q) = true, want false", s)
		}
	}
}

// TestFetchReleaseRejectsBadVersion proves fetchRelease surfaces a clean
// error (not a nil-req panic) for a malformed pinned version.

// TestFetchReleaseRejectsBadVersion proves fetchRelease surfaces a clean
// error (not a nil-req panic) for a malformed pinned version.
func TestFetchReleaseRejectsBadVersion(t *testing.T) {
	cases := []string{"v../evil", "v0.2 2", "v\n"}
	for _, v := range cases {
		rel, err := fetchRelease(context.Background(), http.DefaultClient, v)
		if err == nil {
			t.Errorf("fetchRelease(context.Background(), %q) = %+v, want error", v, rel)
		}
	}
}

// TestUpdateCheckStaleOnFailure pins the negative-caching behavior: once a
// good result is cached, a failing GitHub lookup serves the stale result
// with cached:true instead of 503, and the failure is suppressed for
// updateCheckFailTTL (no repeated upstream hits).

// ---- consolidated from batch1_m4_m6_test.go ----

// m4: downgradeGuard must read the version floor via GetSettingErr (which
// surfaces real Store errors) and fail CLOSED on any non-nil error, rather
// than GetSetting (which swallows a transient SQLite read error to "" and
// would let a downgrade slip through on a flaky DB).
func TestDowngradeGuardFailsClosedOnReadError(t *testing.T) {
	src := readSource(t, "update_install.go")
	if !regexp.MustCompile(`db\.GetSettingErr\(maxVersionSeenSetting\)`).MatchString(src) {
		t.Fatal("downgradeGuard must read the floor via GetSettingErr, not the error-swallowing GetSetting")
	}
	// The err path must return an error (fail closed), not fall through to
	// the "no floor" no-op.
	if !regexp.MustCompile(`if err != nil \{[\s\S]*?return fmt\.Errorf\("downgrade guard`).MatchString(src) {
		t.Fatal("downgradeGuard must return an error when GetSettingErr fails (fail closed on the anti-downgrade control)")
	}
}

// m6: SharedEngine must (a) NOT cache sharedEngineErr when the caller's ctx
// was cancelled (a short-timeout PingNow at boot must not brick ICMP for the
// process lifetime), and (b) start e.run() BEFORE publishing
// sharedEngineInst (a concurrent reader must never see an engine whose reader
// has not started).
func TestSharedEngineCancelAndPublishOrder(t *testing.T) {
	src := readSource(t, "ping.go")
	// (a) the error cache is gated on ctx.Err() == nil.
	if !regexp.MustCompile(`if ctx\.Err\(\) == nil \{[\s\S]*?sharedEngineErr = err`).MatchString(src) {
		t.Fatal("SharedEngine must not cache sharedEngineErr when the caller ctx was cancelled (ctx.Err() != nil)")
	}
	// (b) e.run() is called before sharedEngineInst = e.
	runIdx := regexp.MustCompile(`e\.run\(\)`).FindStringIndex(src)
	pubIdx := regexp.MustCompile(`sharedEngineInst = e`).FindStringIndex(src)
	if runIdx == nil || pubIdx == nil {
		t.Fatalf("SharedEngine: e.run() (idx=%v) and sharedEngineInst = e (idx=%v) both required", runIdx, pubIdx)
	}
	if runIdx[0] > pubIdx[0] {
		t.Fatal("SharedEngine publishes sharedEngineInst BEFORE e.run() — a concurrent reader can get an engine whose reader has not started")
	}
}

// ---- consolidated from batch3_m5_m7_m9_test.go ----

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
// uses >= (not >) so a same-second probe is kept. The thresholds snapshot
// ONCE before the loop (m14: dynamic re-evaluation dropped same-ms twins).
func TestWarmStatsCarryOverShape(t *testing.T) {
	src := readSource(t, "stats.go")
	if regexp.MustCompile(`old != nil && a\.series\.len\(\) > 0`).MatchString(src) {
		t.Fatal("warmStats must carry `old` forward even when the warm snapshot is empty (drop the `a.series.len() > 0` guard)")
	}
	if !regexp.MustCompile(`old\.mu\.Lock\(\)[\s\S]*?for _, e := range old\.snapshot\(\)`).MatchString(src) {
		t.Fatal("warmStats must take old.mu.Lock() (write lock) for the carry-over, not RLock")
	}
	if !regexp.MustCompile(`snapLastTs := a\.series\.lastTs\(\)[\s\S]*?e\.ts >= snapLastTs`).MatchString(src) {
		t.Fatal("warmStats must snapshot lastTs ONCE and use e.ts >= snapLastTs (keep same-second entries), not > and not a dynamic re-read")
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

// ---- consolidated from m19_start_pending_reissue_test.go ----

func TestWindowsStopLoopReissuesOnRunning(t *testing.T) {
	src := readSource(t, "update_windows.go")
	runAt := strings.Index(src, "var stopWindowsServiceFn")
	if runAt < 0 {
		t.Fatal("stopWindowsServiceFn not found (pin anchor drifted)")
	}
	body := src[runAt:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}
	if !strings.Contains(body, "st.CurrentState == windows.SERVICE_RUNNING") {
		t.Fatal("the stop loop does not re-issue ControlService(Stop) on SERVICE_RUNNING — a stop requested during START_PENDING is never queued and the loop times out at 60s")
	}
	// The re-issue must sit INSIDE the polling loop (after QueryServiceStatus).
	q := strings.Index(body, "windows.QueryServiceStatus")
	r := strings.Index(body, "st.CurrentState == windows.SERVICE_RUNNING")
	if q < 0 || r < 0 || r < q {
		t.Fatal("the RUNNING re-issue must follow the QueryServiceStatus poll")
	}
}

// ---- consolidated from m21_permanent_urlerr_test.go ----

// m21: a malformed webhook URL is a CONFIG error, classified permanent —
// retrying it burns 3 attempts + the FIFO stall + the outer retry window
// on a request that can never be built.
// History: docs/DECISIONS.md -> m-batch-20261214-m21-permanent-urlerr.
func TestM21PermanentUrlErr(t *testing.T) {
	pw := &ProbeWorker{}
	// A space in the URL: http.NewRequestWithContext fails to parse it.
	_, _, _, err := pw.doWebhookPost(context.Background(), "http://exa mple.invalid", []byte("{}"))
	if err == nil {
		t.Fatal("malformed URL accepted")
	}
	var pe *permanentDeliveryError
	if !errors.As(err, &pe) {
		t.Fatalf("malformed URL not classified permanent: %v", err)
	}
}

// m12: postJSON's retry loop must RESPECT doWebhookPost's permanent
// classification — TestM21 drove doWebhookPost directly and missed the
// caller: the defect shape retries an unbuildable URL 3x + the 2s/10s
// schedule (~12s) inside the per-sensor alert FIFO on EVERY alert.
// History: docs/DECISIONS.md -> m12-postjson-permanent-no-retry.
func TestM12PostJSONNoRetryPermanentURL(t *testing.T) {
	pw := &ProbeWorker{}
	pw.stopCtx, pw.stopCancel = context.WithCancel(context.Background())
	defer pw.stopCancel()
	start := time.Now()
	err := pw.postJSON("http://exa mple.invalid", map[string]any{"text": "x"})
	el := time.Since(start)
	var pe *permanentDeliveryError
	if !errors.As(err, &pe) {
		t.Fatalf("postJSON did not surface the permanent error: %v", err)
	}
	if el > 2*time.Second {
		t.Errorf("postJSON took %v on a permanent URL error — the retry schedule ran (defect: 3 attempts + ~12s of sleeps)", el)
	}
}

// ---- consolidated from m21_restore_restart_false_test.go ----

func TestM21VerifierReturnsFalseWhenPostRestoreRestartFails(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	withVerifyHarness(t, h)
	performRestart = func(string, bool) error { return errors.New("restart failed") }
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if verifySensorsIntactWatchdog(st, prevBin, dstBin, "user", h.liveCount) {
		t.Fatal("post-restore restart failure must return false — recovery actions do not fire after a clean stop")
	}
}

func TestM21VerifierReturnsFalseWhenNoRestartBus(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	withVerifyHarness(t, h)
	detectRestart = func() string { return "" }
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if verifySensorsIntactWatchdog(st, prevBin, dstBin, "", h.liveCount) {
		t.Fatal("no restart bus must return false — recovery actions do not fire after a clean stop")
	}
}

// ---- consolidated from m22_release_tag_head_test.go ----

// TestReleaseTagReuseChecksHEAD (M22): reusing an existing local tag is
// safe ONLY when it points at HEAD — a fix commit after a failed publish
// would otherwise ship Linux artifacts from HEAD under a tag that
// windows-release.yml and the source tarballs resolve to the older commit.
func TestReleaseTagReuseChecksHEAD(t *testing.T) {
	sh := readSource(t, "release.sh")
	if !strings.Contains(sh, "does not point to HEAD") {
		t.Error("release.sh tag-reuse branch must verify refs/tags/$VERSION points at HEAD")
	}
	if !strings.Contains(sh, "refs/tags/$VERSION^{commit}") {
		t.Error("release.sh must dereference the tag's commit for the HEAD comparison")
	}
}

// ---- consolidated from m25_backup_before_202_test.go ----

func TestM25BackupBefore202(t *testing.T) {
	src := readSource(t, "update_api.go")
	iBackup := strings.Index(src, "backupPreUpdateForWatchdog(s.db)")
	iResp := strings.Index(src, `updateResponse{Status: "restarting"`)
	if iBackup < 0 {
		t.Fatal("backupPreUpdateForWatchdog(s.db) call not found in update_api.go")
	}
	if iResp < 0 {
		t.Fatal("restarting-response anchor not found — update this pin")
	}
	if iBackup > iResp {
		t.Error("backup runs AFTER the restarting response is built — the VACUUM INTO would hold the 202+Flush response open for the backup's duration (m25)")
	}
	if n := strings.Count(src, "backupPreUpdateForWatchdog(s.db)"); n != 1 {
		t.Errorf("backupPreUpdateForWatchdog(s.db) appears %d times, want exactly 1 (a second call site would re-introduce the post-202 copy)", n)
	}
}

// ---- consolidated from m28_update_flags_test.go ----

func TestM28ValidVersionToken(t *testing.T) {
	if validVersionToken("v--restarts") {
		t.Error(`validVersionToken("v--restarts") = true — the flag-as-version shape the finding named`)
	}
	if validVersionToken("v-rc1") {
		t.Error(`validVersionToken("v-rc1") = true — a non-digit after the v is not a version`)
	}
	if !validVersionToken("v1.2.3") {
		t.Error("validVersionToken(v1.2.3) = false — plain semver must stay valid")
	}
	if !validVersionToken("v1.2.3-rc.1") {
		t.Error("validVersionToken(v1.2.3-rc.1) = false — pre-release suffixes must stay valid")
	}
}

func TestM28RejectsUnknownFlagsAndDoublePins(t *testing.T) {
	// Both paths return BEFORE any update machinery runs (arg loop only).
	if rc := runUpdate([]string{"--restarts"}); rc != 1 {
		t.Errorf("runUpdate(--restarts) = %d, want 1 — an unknown flag must be rejected, not treated as a version pin (m28)", rc)
	}
	if rc := runUpdate([]string{"1.2.3", "2.0.0"}); rc != 1 {
		t.Errorf("runUpdate(1.2.3 2.0.0) = %d, want 1 — two distinct version pins are ambiguous (m28)", rc)
	}
}

// ---- consolidated from m31_checkupdate_ctx_test.go ----

func TestM31CheckUpdateUsesShutdownCtx(t *testing.T) {
	src := readSource(t, "update_check.go")
	if !strings.Contains(src, "sctx := s.shutdownCtx") {
		t.Error("the update-check flight no longer derives its context from s.shutdownCtx (m31)")
	}
	if strings.Contains(src, "fetchRelease(context.Background()") {
		t.Error("the update-check flight fetches with context.Background() again — shutdown cannot cancel it (m31)")
	}
	if !strings.Contains(src, "fetchRelease(sctx") {
		t.Error("fetchRelease no longer receives the shutdown-derived context (m31)")
	}
}

// ---- consolidated from m33_release_gates_test.go ----

func TestM33ReleaseGates(t *testing.T) {
	src := readSource(t, "release.sh")
	iAssert := strings.Index(src, "[[ -s RELEASE_NOTES.md ]]")
	iTag := strings.Index(src, "git tag -a")
	iPush := strings.Index(src, `git push origin "$VERSION"`)
	if iAssert < 0 {
		t.Error("RELEASE_NOTES.md assert not found — a missing notes file would fail AFTER the tag push (m33)")
	}
	if iTag < 0 || iPush < 0 {
		t.Fatal("tag/push anchors not found — update this pin")
	}
	if iAssert > iTag || iAssert > iPush {
		t.Errorf("assert@%d runs after tag@%d/push@%d — it must gate both (m33)", iAssert, iTag, iPush)
	}
	// Per-architecture ELF check: the old either/or accepted the wrong
	// architecture's magic for either build.
	if strings.Contains(src, `ARM aarch64\|x86-64`) {
		t.Error("the either/or ELF check is back — an amd64 artifact passes the arm64 leg (m33)")
	}
	if !strings.Contains(src, `'x86-64'`) || !strings.Contains(src, `'ARM aarch64'`) {
		t.Error("per-architecture ELF expectations not found (m33)")
	}
}

// ---- consolidated from n4_backup_stage_test.go ----

// Review n4: BackupTo's staging cleanup used os.Remove(stage) — a failed
// VACUUM INTO can leave a journal sidecar inside the stage dir, and
// os.Remove on a non-empty dir fails silently, leaking .pulsemon-backup-*
// dirs. The fix defers os.RemoveAll. (The finding's BackupToCtx suggestion
// is a design addition — deferred, see the DECISIONS entry.)
// History: docs/DECISIONS.md -> n-batch-20261214-n4-backup-stage

func TestN4BackupStageCleanup(t *testing.T) {
	// Source shape: the stage dir is removed with RemoveAll via defer,
	// and no bare stage removal remains on the error paths.
	st := readSource(t, "internal/store/store.go")
	if !strings.Contains(st, "defer func() { _ = os.RemoveAll(stage) }()") {
		t.Error("BackupTo no longer defers os.RemoveAll(stage) — a sidecar in the stage dir leaks it (n4)")
	}
	if strings.Contains(st, "os.Remove(stage)") {
		t.Error("BackupTo still carries a bare stage removal (n4)")
	}

	// Behavior: a successful backup leaves no staging dir behind.
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "n4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.BackupTo(filepath.Join(dir, "snap.db")); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-backup-") {
			t.Errorf("BackupTo leaked staging dir %s (n4)", e.Name())
		}
	}
}

// ---- consolidated from n6_updater_nits_test.go ----

// Review n6: updater/script cleanups — an unused scratch dir and a stale
// signature comment in release.sh, a double hash and mismatched usage
// text in the signer, an ignored executable-resolution error in the
// restart helper, and a .prev restore that could resurrect an unrelated
// stale copy when dst never existed.
// History: docs/DECISIONS.md -> n-batch-20261214-n6-updater-nits

func TestN6ReleaseScriptNits(t *testing.T) {
	sh := readSource(t, "release.sh")
	// The unused scratch-dir pair is gone (paraphrased: the pin's absence
	// token must not appear in this file's own comments).
	if strings.Contains(sh, `mktemp -d`) {
		t.Error("release.sh still creates an unused scratch dir (n6)")
	}
	if !strings.Contains(sh, "MANIFEST message") {
		t.Error("release.sh's signature comment still describes raw-bytes signing (n6)")
	}
}

func TestN6SignerNits(t *testing.T) {
	src := readSource(t, "update.go")
	// One hash of the release binary feeds both the manifest and the
	// printed digest (the verify path keeps its own).
	if n := strings.Count(src, "sha256.Sum256(binBytes)"); n != 2 {
		t.Errorf("update.go hashes binBytes %d times, want 2 (release + verify paths) (n6)", n)
	}
	// Both usage lines agree with the 4-arg release check.
	want := "release <file> <keyfile> <tag> <asset-name>|verify <file> [tag asset-name]"
	if n := strings.Count(src, want); n != 2 {
		t.Errorf("update.go has %d usage lines in the 4-arg form, want 2 (n6)", n)
	}
}

func TestN6RestartHelperReturnsExeError(t *testing.T) {
	src := readSource(t, "listener_linux.go")
	if !strings.Contains(src, "exe, err := os.Executable()") ||
		!strings.Contains(src, "return nil, fmt.Errorf(\"restart helper: resolve own executable: %w\", err)") {
		t.Error("newRestartHelperCmd still swallows the executable-resolution error (n6)")
	}
}

func TestN6InstallBinaryHadDstGuard(t *testing.T) {
	src := readSource(t, "update_install.go")
	if !strings.Contains(src, "hadDst := true") || !strings.Contains(src, "hadDst = false") {
		t.Fatal("installBinary no longer tracks whether dst existed before the swap (n6)")
	}
	// The restore must sit behind the hadDst guard.
	i := strings.Index(src, "if hadDst {")
	j := strings.Index(src, "os.Rename(prev, dst)")
	if i < 0 || j < 0 || j < i {
		t.Error("the .prev restore is not guarded by hadDst — a stale copy can resurrect over a never-installed dst (n6)")
	}
}

// TestUpdateDbHandleClosedBeforeRollback pins MAJ-8: runUpdate closes the
// read-only healthz handle immediately after downgradeGuard (before the
// install lock, download, installBinary, and handleRestart), and
// handleRestart closes its handle immediately after waitHealthy (before
// rollbackAfterFailedUpdate). A handle held open across a DB restore pins
// pulsemon.db/-wal/-shm and the CLI rollback dies on Windows sharing
// violations — the watchdog closes its own handle before restoring for
// exactly this reason.
// History: docs/DECISIONS.md → update-db-handle-closed-before-rollback
func TestUpdateDbHandleClosedBeforeRollback(t *testing.T) {
	srcU := readSource(t, "update.go")
	iGuard := strings.Index(srcU, "downgradeGuard(db, rel.TagName, allowDowngrade)")
	if iGuard < 0 {
		t.Fatal("runUpdate guard anchor missing")
	}
	iClose := strings.Index(srcU[iGuard:], "db.Close()")
	iInstall := strings.Index(srcU[iGuard:], "installBinary(tmp, exe, digest)")
	if iClose < 0 || iInstall < 0 {
		t.Fatalf("anchors missing: close=%d install=%d", iClose, iInstall)
	}
	if iClose > iInstall {
		t.Error("runUpdate holds the healthz handle across installBinary/restart — the CLI rollback dies on Windows sharing violations")
	}
	if strings.Contains(srcU[iGuard:iGuard+iInstall], "defer db.Close()") {
		t.Error("runUpdate still defers the healthz handle close")
	}

	srcC := readSource(t, "update_cli.go")
	iWait := strings.Index(srcC, "waitHealthy(db)")
	iCloseC := strings.Index(srcC[iWait:], "db.Close()")
	iRB := strings.Index(srcC[iWait:], "rollbackAfterFailedUpdate(exe, d)")
	if iWait < 0 || iCloseC < 0 || iRB < 0 {
		t.Fatalf("handleRestart anchors missing: wait=%d close=%d rb=%d", iWait, iCloseC, iRB)
	}
	if iCloseC > iRB {
		t.Error("handleRestart holds the healthz handle across rollbackAfterFailedUpdate — the DB restore hits Windows sharing violations")
	}
	if strings.Contains(srcC[iWait:iWait+iRB], "defer db.Close()") {
		t.Error("handleRestart still defers the healthz handle close past the rollback")
	}
}

// ---- consolidated from max_version_seen_test.go ----
func TestBumpMaxVersionSeenFailsClosed(t *testing.T) {
	src := readSrcPinned(t, "update_install.go")
	i := strings.Index(src, "func bumpMaxVersionSeen")
	if i < 0 {
		t.Fatal("bumpMaxVersionSeen missing from update_install.go")
	}
	region := src[i:min(len(src), i+1400)]
	if !strings.Contains(region, "GetSettingErr") {
		t.Error("bumpMaxVersionSeen does not read the floor via GetSettingErr (swallow-to-empty lowers the floor)")
	}
	if !strings.Contains(region, "read highest version seen") {
		t.Error("bumpMaxVersionSeen does not fail closed (bail) on a settings read error")
	}
}

// ---- consolidated from update_db_ownership_test.go ----
func TestBackupDatabasePreUpdateMissingFileDoesNotCreateDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	t.Setenv("PULSEMON_DB", dbPath)
	if err := os.WriteFile(backup, []byte("stale baseline"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := backupDatabasePreUpdate(nil); err != nil {
		t.Fatalf("missing DB should be a clean best-effort skip: %v", err)
	}
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", backup} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("missing-DB backup left %s behind (err=%v)", path, err)
		}
	}
}

func TestBackupDatabasePreUpdateUsesReadOnlyAndPreservesOwner(t *testing.T) {
	b, err := os.ReadFile("update_install.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func backupDatabasePreUpdate(")
	if start < 0 {
		t.Fatal("backupDatabasePreUpdate not found")
	}
	body := src[start:]
	if !strings.Contains(body, "store.NewStoreReadOnlyNoSidecars(dbPath)") {
		t.Fatal("CLI pre-update backup must use the no-sidecar read-only constructor")
	}
	if strings.Contains(body, "store.NewStore(dbPath)") {
		t.Fatal("CLI pre-update backup must not open the source DB read-write/create")
	}
	if !strings.Contains(body, "os.Chown(backup") {
		t.Fatal("pre-update backup must preserve the live DB owner")
	}
}

func TestRestoreDatabaseFilePreservesOwnerBeforeRename(t *testing.T) {
	b, err := os.ReadFile("update_watchdog.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func restoreDatabaseFile(")
	if start < 0 {
		t.Fatal("restoreDatabaseFile not found")
	}
	body := src[start:]
	owner := strings.Index(body, "binaryOwner(live)")
	chown := strings.Index(body, "tmp.Chown(")
	rename := strings.LastIndex(body, "os.Rename(tmpName, live)")
	if owner < 0 || chown < 0 || rename < 0 {
		t.Fatal("restore must capture owner, chown the staged file, and rename it")
	}
	if !(owner < chown && chown < rename) {
		t.Fatal("restore owner capture/chown must happen before the atomic rename")
	}
}

// ---- consolidated from update_lock_owner_test.go ----
func TestUpdateLockChownsToBinaryOwner(t *testing.T) {
	src := readSrcPinned(t, "update_lock.go")
	if !strings.Contains(src, "binaryOwner") {
		t.Error("update lock is not chowned to binaryOwner; a root-created lock would block the post-update non-root run")
	}
	if !strings.Contains(src, "Geteuid") {
		t.Error("update lock chown is not gated on euid==0 (only root can chown)")
	}
}

// ---- consolidated from update_m16_update_test.go ----
type m16DeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *m16DeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

func TestM16UpdateDeadlineEntryBudget(t *testing.T) {
	// GET returns before any Server field is touched, so a nil-field Server
	// is sufficient and keeps this pin independent of update network seams.
	srv := &Server{}
	rec := &m16DeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	srv.handleUpdate(rec, httptest.NewRequest(http.MethodGet, "/api/update", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if rec.deadline.IsZero() {
		t.Fatal("handleUpdate did not set a write deadline")
	}
	if remaining := rec.deadline.Sub(before); remaining < 200*time.Second {
		t.Fatalf("entry write deadline = %v, want at least 200s for slow update failure responses", remaining)
	}
}

func TestM16WindowsLockedPrevErrnoMapping(t *testing.T) {
	// The locked-image behavior is Windows-only. This source pin covers both
	// errno paths; the remote gate also runs Windows vet and build.
	w := readSource(t, "update_windows.go")
	for _, errno := range []string{
		"errors.Is(rerr, windows.ERROR_SHARING_VIOLATION)",
		"errors.Is(rerr, windows.ERROR_USER_MAPPED_FILE)",
	} {
		if !strings.Contains(w, errno) {
			t.Errorf("backupBinary must map %s to errUpdateRestartPending", errno)
		}
	}
}

// ---- consolidated from update_restart_gap_test.go ----
func TestInstallBinarySameVerifiedBytesPreservesPrev(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new")
	dst := filepath.Join(dir, "pulsemon")
	if err := os.WriteFile(src, []byte("verified new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantSHA, err := fileSHA256(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := installBinary(src, dst, wantSHA); err != nil {
		t.Fatalf("first install: %v", err)
	}
	prev := dst + ".prev"
	sentinel := []byte("known-good rollback artifact")
	if err := os.WriteFile(prev, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	// Re-staging the same verified bytes must not rotate the existing .prev.
	if err := installBinary(src, dst, wantSHA); err != nil {
		t.Fatalf("repeated install: %v", err)
	}
	got, err := os.ReadFile(prev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("repeated install replaced .prev: got %q, want %q", got, sentinel)
	}
}

func TestUpdateAPIStagedVersionBlocksSecondRequest(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	h.detectBus = "" // install-and-hint: the handler returns and releases its lock
	base, _ := serveReleaseVerified(t, "v9.9.9")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() {
		releaseBase, Version = oldBase, oldVer
	})

	first := postUpdate(t, srv, "")
	if first.Code != http.StatusOK {
		t.Fatalf("first update code = %d, want 200 install-and-hint: %s", first.Code, first.Body.String())
	}
	if srv.stagedUpdateVersion != "v9.9.9" {
		t.Fatalf("stagedUpdateVersion = %q, want v9.9.9", srv.stagedUpdateVersion)
	}
	prev := h.exePath + ".prev"
	sentinel := []byte("preserve this rollback artifact")
	if err := os.WriteFile(prev, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	second := postUpdate(t, srv, "")
	if second.Code != http.StatusConflict {
		t.Fatalf("second update code = %d, want 409 restart pending: %s", second.Code, second.Body.String())
	}
	if !strings.Contains(second.Body.String(), "restart pending") {
		t.Fatalf("second update response = %q, want restart pending", second.Body.String())
	}
	got, err := os.ReadFile(prev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("second request rotated .prev: got %q, want %q", got, sentinel)
	}
}
