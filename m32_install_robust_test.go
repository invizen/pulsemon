package main

// Batch-7 m32: install.sh ran under `set -euo pipefail` with $USER
// referenced unguarded (unset in minimal/cron/systemd environments →
// whole-install abort) and every curl without a timeout (a hung GitHub
// connection blocks the install forever).
// History: docs/DECISIONS.md -> m-batch-20261214-m32-install-robust.

import (
	"strings"
	"testing"
)

func TestM32InstallRobust(t *testing.T) {
	src := readSource(t, "install.sh")
	if !strings.Contains(src, `USER="${USER:-$(id -un)}"`) {
		t.Error(`install.sh no longer defaults $USER — set -u aborts the install in minimal environments (m32)`)
	}
	for i, ln := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(ln)
		if !strings.HasPrefix(trim, "curl ") {
			continue
		}
		if !strings.Contains(trim, "--max-time") {
			t.Errorf("install.sh:%d: curl without --max-time — a hung connection blocks the install: %s", i+1, trim)
		}
	}
}