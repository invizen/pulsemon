package main

// C1 regression pins: the update watchdog's systemd spawn must be a
// TRANSIENT .service unit, never `--scope`.
//
// The defect shape (2026-12-10 review, C1): buildWatchdogCommand wrapped
// the spawn in `systemd-run [--user] --scope --no-block --collect`, and
// spawnUpdateWatchdog ran that command SYNCHRONOUSLY. systemd 259
// rejects `--scope --no-block` with an IMMEDIATE rc=1 (pre-verified on
// the gate box — the failure is a flag rejection, not the 20s deadlock
// an earlier theory assumed): Run() returned an error before any
// watchdog existed, spawnUpdateWatchdog reported the failure, and the
// restart proceeded with NO guardian and NO DB backup — the exact
// window the watchdog exists for.
//
// The pins encode the ACTUAL rejection shape: the shipped argv must
// contain no --scope token at all, must carry the transient-unit flags
// (--no-block --collect), the option terminator `--` before the binary
// path, and the --setenv tokens a transient unit needs (it inherits
// nothing from the caller's environment).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// c1Fixture writes a fake exe + .prev and stubs systemdRunPath.
func c1Fixture(t *testing.T) (exe string) {
	t.Helper()
	dir := t.TempDir()
	exe = filepath.Join(dir, "pulsemon")
	for _, p := range []string{exe, exe + ".prev"} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "/usr/bin/systemd-run" }
	t.Cleanup(func() { systemdRunPath = oldRun })
	// Clean env: the pass-through pin sets what it needs explicitly.
	for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
		if v, ok := os.LookupEnv(k); ok {
			os.Unsetenv(k)
			t.Cleanup(func() { os.Setenv(k, v) })
		}
	}
	return exe
}

// TestC1WatchdogSpawnNoScopeToken is the core failing-first pin: neither
// bus shape may carry --scope anywhere in argv (the old shape reds this
// on its own assertion, not a compile error).
func TestC1WatchdogSpawnNoScopeToken(t *testing.T) {
	exe := c1Fixture(t)
	for _, bus := range []string{"user", "system"} {
		cmd := buildWatchdogCommand(exe, bus)
		for _, a := range cmd.Args {
			if a == "--scope" || strings.HasPrefix(a, "--scope=") {
				t.Fatalf("bus=%q: argv carries --scope (%v) — systemd 259 rejects --scope --no-block with an immediate rc=1 and the spawn dies before any watchdog exists", bus, cmd.Args)
			}
		}
		// The transient-unit contract: --no-block + --collect, then the
		// option terminator `--` immediately before the watchdog binary.
		var iNoBlock, iCollect, iTerm int = -1, -1, -1
		for i, a := range cmd.Args {
			switch a {
			case "--no-block":
				iNoBlock = i
			case "--collect":
				iCollect = i
			case "--":
				iTerm = i
			}
		}
		if iNoBlock < 0 || iCollect < 0 {
			t.Fatalf("bus=%q: argv missing --no-block/--collect (%v)", bus, cmd.Args)
		}
		if iTerm < 0 {
			t.Fatalf("bus=%q: argv missing the `--` option terminator (%v)", bus, cmd.Args)
		}
		wantBin := exe + ".prev"
		if iTerm+1 >= len(cmd.Args) || cmd.Args[iTerm+1] != wantBin {
			t.Fatalf("bus=%q: argv[%d] = %q, want the watchdog binary %q right after `--` (%v)", bus, iTerm+1, cmd.Args[iTerm+1], wantBin, cmd.Args)
		}
		// The user bus keeps --user FIRST (the bus is the spawn target).
		if bus == "user" && (len(cmd.Args) < 2 || cmd.Args[1] != "--user") {
			t.Errorf("bus=user: args = %v, want --user first", cmd.Args)
		}
	}
}

// TestC1WatchdogSpawnSetenvPassthrough pins the environment handoff: a
// transient unit inherits NOTHING from the caller, so every set
// PULSEMON_DB/ADDR/CERT/KEY must ride as --setenv=K=V between the unit
// flags and `--`; unset vars must NOT produce a token (an empty
// --setenv=K= would be harmless but noisy).
func TestC1WatchdogSpawnSetenvPassthrough(t *testing.T) {
	exe := c1Fixture(t)

	t.Run("set vars pass through", func(t *testing.T) {
		t.Setenv("PULSEMON_DB", "/srv/pulsemon/pulsemon.db")
		t.Setenv("PULSEMON_ADDR", ":9300")
		cmd := buildWatchdogCommand(exe, "system")
		joined := strings.Join(cmd.Args, " ")
		for _, want := range []string{
			"--setenv=PULSEMON_DB=/srv/pulsemon/pulsemon.db",
			"--setenv=PULSEMON_ADDR=:9300",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("argv missing %q: %v", want, cmd.Args)
			}
		}
		// Ordering: every --setenv token sits AFTER --collect and
		// BEFORE the `--` terminator (systemd-run parses options only
		// up to `--`; a setenv after it would be an argv arg).
		iCollect, iTerm, iFirstSet := -1, -1, -1
		for i, a := range cmd.Args {
			if a == "--collect" {
				iCollect = i
			}
			if a == "--" {
				iTerm = i
			}
			if iFirstSet < 0 && strings.HasPrefix(a, "--setenv=") {
				iFirstSet = i
			}
		}
		if !(iCollect < iFirstSet && iFirstSet < iTerm) {
			t.Errorf("setenv tokens must sit between --collect and `--` (collect=%d firstSet=%d term=%d): %v", iCollect, iFirstSet, iTerm, cmd.Args)
		}
	})

	t.Run("unset vars produce no token", func(t *testing.T) {
		for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
			os.Unsetenv(k)
		}
		cmd := buildWatchdogCommand(exe, "system")
		for _, a := range cmd.Args {
			if strings.HasPrefix(a, "--setenv=") {
				t.Errorf("clean env produced %q — unset vars must not emit a setenv token: %v", a, cmd.Args)
			}
		}
	})
}

// TestC1WatchdogSpawnPlainPathUnchanged is the positive control: without
// systemd-run the plain (detached) command shape is untouched — no unit
// flags, no terminator, the binary first.
func TestC1WatchdogSpawnPlainPathUnchanged(t *testing.T) {
	exe := c1Fixture(t)
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "" }
	t.Cleanup(func() { systemdRunPath = oldRun })

	cmd := buildWatchdogCommand(exe, "system")
	if cmd.Args[0] != exe+".prev" {
		t.Fatalf("args[0] = %q, want the .prev binary", cmd.Args[0])
	}
	for _, a := range cmd.Args {
		if a == "--no-block" || a == "--collect" || a == "--" || strings.HasPrefix(a, "--setenv=") {
			t.Errorf("plain (non-systemd) path must not carry unit flags (%q): %v", a, cmd.Args)
		}
	}
}
