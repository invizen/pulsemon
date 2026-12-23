//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRestartSystemdServiceUserBusGetsRuntimeDir pins MAJ-7: the user-bus
// restart attempt injects XDG_RUNTIME_DIR when the caller lacks it —
// without it the detached TLS-restart helper fails silently behind a
// 200 {"restarting": true}. History: docs/DECISIONS.md →
// user-bus-env-all-sites
func TestRestartSystemdServiceUserBusGetsRuntimeDir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	probe := filepath.Join(t.TempDir(), "probe")
	script := filepath.Join(t.TempDir(), "systemctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"if [ -n \"$XDG_RUNTIME_DIR\" ]; then echo xdg=1 >> \"$PROBE\"; else echo xdg=0 >> \"$PROBE\"; fi\n"+
		"echo \"$*\" >> \"$PROBE\"\n"+
		"exit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := systemctlPath
	systemctlPath = func() string { return script }
	t.Cleanup(func() { systemctlPath = oldPath })
	t.Setenv("PROBE", probe)

	if err := restartSystemdService(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	b, err := os.ReadFile(probe)
	if err != nil {
		t.Fatalf("probe unreadable: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, "xdg=1") || !strings.Contains(got, "--user restart pulsemon") {
		t.Fatalf("user-bus restart probe = %q, want xdg=1 + --user restart", got)
	}
}
