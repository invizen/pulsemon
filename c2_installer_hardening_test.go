package main

import (
	"regexp"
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
//
// R1 blocker B1 (2026-12-10) strengthened this: DataDir must be a
// FUNCTION. The old shape (var + `procedure Initialize` assigning it)
// shipped DEAD — Inno Setup has no auto-called `Initialize`, so the var
// stayed empty and every reader (CreateDataDir, the icacls hardening, the
// .preupdate copy + cleanup) no-op'd against an empty path while this
// grep-only pin stayed green. A function has no call-order to forget.
func TestC2DataDirResolvesCommonAppData(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	if !strings.Contains(iss, "function DataDir: string;") {
		t.Error(`DataDir must be declared as function DataDir: string; — a var + initializer procedure never runs (Inno Setup has no auto-called Initialize; R1 B1)`)
	}
	if !strings.Contains(iss, `Result := ExpandConstant('{commonappdata}\Pulsemon');`) {
		t.Error(`DataDir must resolve through ExpandConstant('{commonappdata}\Pulsemon') at runtime`)
	}
	if strings.Contains(iss, `'C:\ProgramData\Pulsemon'`) {
		t.Error("installer must not hardcode 'C:\\ProgramData\\Pulsemon' (disagrees with the service's ProgramData resolution on non-C: installs)")
	}
	if strings.Contains(iss, "MyDataDir") {
		t.Error("the dead #define MyDataDir (hardcoded path) was removed as a drift hazard — do not re-add it")
	}
}

// TestInstallerNoDefinedButUnreferencedCode pins R1 blocker B1's pin gap
// (2026-12-10) at the class level: the grep-only DataDir pin passed while
// `procedure Initialize` shipped dead. Every procedure/function DECLARED
// in [Code] must be referenced somewhere else in [Code], unless it is a
// documented Inno event entry point (the compiler calls those; the script
// never does). Line comments are stripped before counting: a reference
// in a comment does not make a declaration live — and this fix's own
// comment names the dead `procedure Initialize` shape.
//
// Source-shape only by necessity: ISCC does not exist on the gate box
// (compile-gated by the windows-release workflow), so this is the
// strongest gate-side enforcement available.
func TestInstallerNoDefinedButUnreferencedCode(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	i := strings.Index(iss, "\n[Code]")
	if i < 0 {
		t.Fatal("installer must have a [Code] section")
	}
	code := iss[i:]

	// Inno's documented event entry points — called by the compiler,
	// never by the script itself.
	eventProcs := map[string]bool{
		"InitializeSetup": true, "InitializeWizard": true,
		"InitializeDone": true, "InitializeCompletion": true,
		"ShouldSkipPage": true, "NeedRestart": true,
		"UpdateReadyMemo": true, "UpdatePerUserSystemVariables": true,
		"PrepareToInstall": true, "CurStepChanged": true,
		"CurChangedDirChanged": true, "CurCleanTmpChanged": true,
		"CurUninstallStepChanged": true, "CurUniqueIDChanged": true,
		"DeinitializeSetup": true, "DeinitializeUninstall": true,
	}

	// Strip line comments (the two localhost URL strings in this file
	// contain "://" — no declared name appears inside them, so the
	// naive strip is safe here; a declared name in a URL would need
	// string-aware stripping).
	var stripped strings.Builder
	for _, line := range strings.Split(code, "\n") {
		if j := strings.Index(line, "//"); j >= 0 {
			line = line[:j]
		}
		stripped.WriteString(line)
		stripped.WriteString("\n")
	}

	// Collect declarations (column-0 `procedure Name` / `function Name`),
	// removing the declaration prefix from the reference pool.
	declRe := regexp.MustCompile(`(?m)^(?:procedure|function)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	var declared []string
	pool := declRe.ReplaceAllStringFunc(stripped.String(), func(m string) string {
		name := declRe.FindStringSubmatch(m)[1]
		if !eventProcs[name] {
			declared = append(declared, name)
		}
		return ""
	})

	if len(declared) == 0 {
		t.Fatal("[Code] declares no procedures/functions — the audit parsed nothing (shape drift?)")
	}
	for _, name := range declared {
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(pool) {
			t.Errorf("[Code] declares %s but never references it — Inno Setup only auto-calls its documented event entry points, so a declared-but-never-called procedure is dead code (the R1 B1 shape: `procedure Initialize` filling DataDir never ran)", name)
		}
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
	block := issBlockFailClosed(t, iss[ci:], "CurStepChanged")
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
	pbody := issBlockFailClosed(t, iss[pi:], "CleanPreUpdateBackup")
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
	ublock := issBlockFailClosed(t, iss[ui:], "the usUninstall block")
	if !strings.Contains(ublock, "BackupDatabasePreUpdate;") {
		t.Error("the uninstall path must still make the final safety copy (documented contract)")
	}
}

// issBlockFailClosed cuts text (which starts at the block of interest) at the
// first column-0 "end;". Fail-closed: no terminator is an error, and so is a
// slice that swallowed another procedure/function (this block's own "end;"
// missed and a LATER one matched — the pin would then scan unrelated code).
func issBlockFailClosed(t *testing.T, text, what string) string {
	t.Helper()
	e := strings.Index(text, "\nend;")
	if e <= 0 {
		t.Fatalf("end of %s not found — refusing to scan the rest of the script", what)
	}
	block := text[:e]
	if strings.Contains(block[1:], "\nprocedure ") || strings.Contains(block[1:], "\nfunction ") {
		t.Fatalf("%s: block spills into the next procedure/function — own end; missed", what)
	}
	return block
}
