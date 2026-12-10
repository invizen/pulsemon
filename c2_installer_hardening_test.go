package main

import (
	"strings"
	"testing"
)

// TestC2InstallerAclsUseLocaleIndependentSids pins review [C2]#1: the
// data-dir icacls grants must use * SIDs (locale-independent resolution),
// never the English display-name forms — icacls resolves account names
// against the machine's locale table, so the name forms fail on
// non-English Windows and silently leave the dir with inherited
// Users:RX (DB secrets readable by any local user). The grant's return
// value must be checked: a failed hardening must not pass silently.
// The .iss is compile-gated by ISCC only on the Windows release workflow;
// source pins are the only gate-side teeth (Linux box cannot run ISCC).
func TestC2InstallerAclsUseLocaleIndependentSids(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	if !strings.Contains(iss, `/grant "*S-1-5-32-544:(OI)(CI)(F)"`) {
		t.Error(`the data-dir icacls must grant the Administrators SID (*S-1-5-32-544), not the localized English display name`)
	}
	if !strings.Contains(iss, `/remove "*S-1-5-18"`) {
		t.Error(`the data-dir icacls must remove the SYSTEM SID (*S-1-5-18)`)
	}
	// Absence: the display-name forms must not appear ANYWHERE (code or
	// comments — an absence pin cannot tell them apart; the fix's comments
	// were written to avoid these exact tokens).
	if strings.Contains(iss, `BUILTIN\Administrators`) {
		t.Error("installer must not use the BUILTIN\\Administrators display name (icacls resolves it only on English-locale Windows)")
	}
	if strings.Contains(iss, `NT AUTHORITY\SYSTEM`) {
		t.Error("installer must not use the NT AUTHORITY\\SYSTEM display name (the *S-1-5-18 SID form is locale-independent)")
	}
	if !strings.Contains(iss, `if not RunHidden('icacls.exe', '"' + DataDir`) {
		t.Error("the data-dir icacls grant must be wrapped in if not RunHidden(...) — a failed hardening must not pass silently")
	}
	if !strings.Contains(iss, `MsgBox('Warning: failed to harden data directory permissions.'`) {
		t.Error("a failed data-dir hardening must warn the operator")
	}
}

// TestC2ServiceBinPathCarriesInnerQuotes pins review [C2]#2: sc.exe strips
// ONE layer of outer quotes on binPath=, so the bare "..." form writes an
// UNQUOTED ImagePath — the classic unquoted-service-path (CWE-428) local
// privilege escalation whenever the install path contains spaces. The
// escaped-inner-quote form makes the registry value quoted.
func TestC2ServiceBinPathCarriesInnerQuotes(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	if !strings.Contains(iss, `' binPath= "\"' + exePath + '\""'`) {
		t.Error("sc create must use the escaped-inner-quote binPath form (sc strips one layer of outer quotes; the bare form writes an unquoted ImagePath — CWE-428)")
	}
	if strings.Contains(iss, `' binPath= "' + exePath + '"'`) {
		t.Error("sc create must not use the bare binPath= \"...\" form (unquoted ImagePath with spaces = CWE-428)")
	}
	if strings.Contains(iss, `' binPath= "' + exePath + '" start= auto`) {
		t.Error("the manual-fallback message must show the quoted binPath form, not the bare one")
	}
	if !strings.Contains(iss, `'sc create ' + ServiceName + ' binPath= ""' + exePath + '"" start= auto`) {
		t.Error("the manual-fallback message must mirror the working quoted binPath form")
	}
}

// TestC2DataDirResolvesCommonAppData pins review [C2]#3: DataDir must
// resolve through {commonappdata} at runtime, matching the service's own
// defaultDBPath() (os.Getenv("ProgramData")) — a hardcoded C:\ProgramData
// disagrees on non-C: installs, and the installer would harden a dir the
// service never uses.
func TestC2DataDirResolvesCommonAppData(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	if !strings.Contains(iss, `DataDir := ExpandConstant('{commonappdata}\Pulsemon');`) {
		t.Error(`DataDir must resolve through ExpandConstant('{commonappdata}\Pulsemon') at runtime`)
	}
	if strings.Contains(iss, `'C:\ProgramData\Pulsemon'`) {
		t.Error("installer must not hardcode 'C:\\ProgramData\\Pulsemon' (disagrees with the service's ProgramData resolution on non-C: installs)")
	}
	if strings.Contains(iss, "MyDataDir") {
		t.Error("the dead #define MyDataDir (hardcoded path) was removed as a drift hazard — do not re-add it")
	}
}

// TestC2PreUpdateBackupCleanedAfterHealthyUpgrade pins review [C2]#4:
// nothing else removes pulsemon.db.preupdate on Windows (apiAutoRestart
// is false — no watchdog), so the installer itself must delete the
// pre-upgrade safety copy once the new service is confirmed healthy; an
// unhealthy upgrade KEEPS the copy (rollback anchor) and tells the
// operator. The uninstall-path final copy stays (documented contract:
// the data dir is kept on uninstall, primary DB included).
func TestC2PreUpdateBackupCleanedAfterHealthyUpgrade(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")

	// ssPostInstall: CleanPreUpdateBackup runs after StartService and
	// before OpenDashboard.
	ci := strings.Index(iss, "procedure CurStepChanged")
	if ci < 0 {
		t.Fatal("installer must define CurStepChanged")
	}
	block := iss[ci:]
	if e := strings.Index(block, "\nend;"); e >= 0 {
		block = block[:e]
	}
	startIdx := strings.Index(block, "StartService;")
	cleanIdx := strings.Index(block, "CleanPreUpdateBackup;")
	openIdx := strings.Index(block, "OpenDashboard;")
	if startIdx < 0 || cleanIdx < 0 || openIdx < 0 {
		t.Fatalf("CurStepChanged must call StartService, CleanPreUpdateBackup, OpenDashboard (found idx: %d, %d, %d)", startIdx, cleanIdx, openIdx)
	}
	if startIdx >= cleanIdx || cleanIdx >= openIdx {
		t.Errorf("CurStepChanged order must be StartService (%d) -> CleanPreUpdateBackup (%d) -> OpenDashboard (%d)", startIdx, cleanIdx, openIdx)
	}

	// The cleanup procedure gates deletion on health: poll HealthzAlive,
	// guard on 'not healthy', delete only when healthy. The guard check is
	// the sharp detector: the health poll alone stays in the body even in
	// the unguarded (always-delete) sabotage shape.
	pi := strings.Index(iss, "procedure CleanPreUpdateBackup")
	if pi < 0 {
		t.Fatal("installer must define CleanPreUpdateBackup (nothing else removes the .preupdate copy on Windows — no watchdog)")
	}
	pbody := iss[pi:]
	if e := strings.Index(pbody, "\nend;"); e >= 0 {
		pbody = pbody[:e]
	}
	hzIdx := strings.Index(pbody, "HealthzAlive()")
	guardIdx := strings.Index(pbody, "if not healthy then")
	delIdx := strings.Index(pbody, "/C del")
	if hzIdx < 0 || guardIdx < 0 || delIdx < 0 {
		t.Fatalf("CleanPreUpdateBackup must poll HealthzAlive, guard on 'not healthy', and delete via /C del (found idx: %d, %d, %d)", hzIdx, guardIdx, delIdx)
	}
	if hzIdx >= guardIdx || guardIdx >= delIdx {
		t.Errorf("CleanPreUpdateBackup order must be health poll (%d) -> healthy guard (%d) -> delete (%d) — deleting an unhealthy upgrade's copy destroys the rollback anchor", hzIdx, guardIdx, delIdx)
	}
	if !strings.Contains(pbody, "KEPT") {
		t.Error("the unhealthy path must tell the operator the copy was KEPT as a rollback anchor")
	}
	if !strings.Contains(pbody, `if not FileExists(preupdate)`) {
		t.Error("the cleanup must skip when no .preupdate exists (fresh-install fast path)")
	}

	// Uninstall contract unchanged: the final safety copy is still made.
	ui := strings.Index(iss, "CurUninstallStep = usUninstall")
	if ui < 0 {
		t.Fatal("installer must keep the usUninstall branch")
	}
	ublock := iss[ui:]
	if e := strings.Index(ublock, "\nend;"); e >= 0 {
		ublock = ublock[:e]
	}
	if !strings.Contains(ublock, "BackupDatabasePreUpdate;") {
		t.Error("the uninstall path must still make the final safety copy (documented contract)")
	}
}
