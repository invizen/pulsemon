// Pins for the m16 updater/backup hardening: WAL/shm removal failure
// blocks the DB restore before the rename; the sidecar/signature
// fetchers send the octet-stream Accept; fetchRelease validates the
// response tag; the watchdog spawn runs systemd-run synchronously;
// the pre-update backup is not stranded on dead ends; BackupTo stages
// in a private dir; the Windows seams (stop sentinel, CLI rollback
// helper) are guarded.

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	if !strings.Contains(src, "return detachSpawn(cmd)") {
		t.Fatal("the plain (non-systemd) watchdog path must stay detached")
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
