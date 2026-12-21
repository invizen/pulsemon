package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
