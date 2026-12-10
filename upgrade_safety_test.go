// Windows upgrade safety — source-level pins for
// installer/pulsemon.iss (the .iss itself is compile-gated by ISCC on the
// release workflow; these pins catch regressions of the two installer
// behaviors on the Linux gate box, same pattern as TestInstallerRegistersVSA).
//
// Run with: go test -run 'TestInstallerDashboardHealthzGated|TestInstallerPreStopDBBackup' .

package main

import (
	"regexp"
	"strings"
	"testing"
)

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
	if !regexp.MustCompile(`Invoke-WebRequest[^)]*9299/api/healthz`).MatchString(iss) {
		t.Fatal("HealthzAlive() must probe http://localhost:9299/api/healthz")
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
	if !regexp.MustCompile(`FileCopy\(DataDir\(\) \+ '\\pulsemon\.db', DataDir\(\) \+ '\\pulsemon\.db\.preupdate', True\)`).MatchString(iss) {
		t.Fatal("BackupDatabasePreUpdate() must FileCopy pulsemon.db -> pulsemon.db.preupdate")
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
		if !strings.Contains(body, "sc.exe', 'stop ") {
			t.Fatalf("%s must request the service stop via sc.exe stop", proc)
		}
		if !strings.Contains(body, "WaitForServiceStopped") {
			t.Fatalf("%s must call WaitForServiceStopped() after sc stop (before DB copy / .exe overwrite / sc delete)", proc)
		}
	}
}
