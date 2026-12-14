//go:build !windows

package main

// C1 real-spawn pin — ADOPTED from claude's R1 adversarial probe
// (r1_probe_c1_test.go, 2026-12-10; R1 verdict on 7001547). The lane's
// original C1 pins were argv-shape greps: R1 mutation-proved that
// dropping PULSEMON_CERT/PULSEMON_KEY from the --setenv loop left all
// three green — exactly the risk-list item 1 ("a dropped var =
// misconfigured watchdog that still passes its own pin").
//
// This pin executes the REAL spawnUpdateWatchdog through a fake
// systemd-run that enforces systemd 259's actual semantics:
//   - `--scope` + `--no-block` => rc=1 (the C1 rejection the old shape
//     hit: restore `--scope` and this pin reds on the spawn error);
//   - a transient unit inherits NOTHING: the child sees ONLY the
//     --setenv vars (drop CERT/KEY from the loop and the env assertion
//     reds);
//   - args after `--` arrive intact (--old-pid presence asserted).
//
// Mutation proof (R1, gate box): clean tree green; drop CERT/KEY -> red
// (env missing); restore --scope -> red (rc=1 spawn error). Both vectors
// re-verified at adoption time.
//
// The fake is a /bin/sh script, so this file is !windows-tagged.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeSystemdRun = `#!/bin/sh
# Mimic systemd 259: --scope + --no-block => rc=1. Transient service: child sees ONLY --setenv vars.
scope=0; noblock=0; envs=""
while [ $# -gt 0 ]; do
  case "$1" in
    --scope) scope=1;;
    --no-block) noblock=1;;
    --setenv=*) envs="$envs ${1#--setenv=}";;
    --) shift; break;;
    --*) ;;
  esac
  shift
done
if [ $scope = 1 ] && [ $noblock = 1 ]; then echo "--no-block is not supported in --scope mode." >&2; exit 1; fi
# run the watchdog "unit" detached with a clean env + only the setenv vars
( env -i $envs "$@" >/dev/null 2>&1 & )
exit 0
`

func TestR1C1RealSpawnThroughFakeSystemdRun(t *testing.T) {
	dir := t.TempDir()
	sr := filepath.Join(dir, "systemd-run")
	os.WriteFile(sr, []byte(fakeSystemdRun), 0o755)
	out := filepath.Join(dir, "seen.txt")
	// the "watchdog" binary records its env and args
	exe := filepath.Join(dir, "pulsemon")
	script := "#!/bin/sh\n{ echo \"ARGS:$*\"; env; } > " + out + ".tmp && mv " + out + ".tmp " + out + "\n"
	for _, p := range []string{exe, exe + ".prev"} {
		os.WriteFile(p, []byte(script), 0o755)
	}
	old := systemdRunPath
	systemdRunPath = func() string { return sr }
	t.Cleanup(func() { systemdRunPath = old })
	want := map[string]string{
		"PULSEMON_DB": "/srv/p.db", "PULSEMON_ADDR": ":9300",
		"PULSEMON_CERT": "/etc/c.pem", "PULSEMON_KEY": "/etc/k.pem",
	}
	for k, v := range want {
		t.Setenv(k, v)
	}
	for _, bus := range []string{"user", "system"} {
		os.Remove(out)
		if _, err := spawnUpdateWatchdog(exe, bus); err != nil {
			t.Fatalf("bus=%s spawn failed against systemd-259 semantics: %v", bus, err)
		}
		var got string
		for i := 0; i < 50; i++ {
			if b, err := os.ReadFile(out); err == nil {
				got = string(b)
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got == "" {
			t.Fatalf("bus=%s: watchdog never ran", bus)
		}
		for k, v := range want {
			if !strings.Contains(got, k+"="+v+"\n") {
				t.Errorf("bus=%s: watchdog env missing %s=%s\n%s", bus, k, v, got)
			}
		}
		if !strings.Contains(got, "--old-pid") {
			t.Errorf("bus=%s: watchdog args lost: %s", bus, got)
		}
	}
}
