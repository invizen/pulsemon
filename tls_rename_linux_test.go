//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTLSCertRenameFailureOnlyRollsBackKey(t *testing.T) {
	srv, dir := newTLSTestServer(t)
	oldCert, oldKey, _ := makeTestCert(t, "ec")
	newCert, newKey, _ := makeTestCert(t, "ec")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte(oldCert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(oldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Unix(1_600_000_000, 0)
	if err := os.Chtimes(certPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	originalRename := tlsCertRename
	failed := false
	tlsCertRename = func(from, to string) error {
		if to == certPath && !failed {
			failed = true
			return errors.New("simulated cert rename failure")
		}
		return originalRename(from, to)
	}
	t.Cleanup(func() { tlsCertRename = originalRename })

	if code := tlsPut(srv, t, newCert, newKey); code != 500 {
		t.Fatalf("PUT after cert rename failure = %d, want 500", code)
	}
	if !failed {
		t.Fatal("cert rename failure seam was not exercised")
	}
	gotCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != oldCert {
		t.Fatal("cert.pem bytes changed after the cert rename failure")
	}
	info, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Errorf("cert.pem was rewritten during key-only rollback: mtime = %v, want %v", info.ModTime(), oldTime)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotKey) != oldKey {
		t.Error("key.pem was not restored to its pre-install bytes")
	}
}
