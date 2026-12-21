package main

import (
	"os"
	"regexp"
	"strconv"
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
	if !strings.Contains(iss, `if not RunHidden(ExpandConstant('{sys}\icacls.exe'),`) {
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

// TestM18RunHiddenIncludesExecLaunchResult pins M18.2: RunHidden must AND
// the Exec LAUNCH result with the exit code — if Exec cannot start the
// executable, rc is never written and stays 0, so the old two-statement
// shape (`Result := Exec(...); Result := (rc = 0);`) returned True for a
// command that never ran, masking a failed icacls hardening or sc step.
func TestM18RunHiddenIncludesExecLaunchResult(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	pi := strings.Index(iss, "function RunHidden")
	if pi < 0 {
		t.Fatal("installer must define RunHidden")
	}
	body := issBlockFailClosed(t, iss[pi:], "RunHidden")
	if !strings.Contains(body, "Result := Exec(exe, params, '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0);") {
		t.Error("RunHidden must return Exec(...) AND (rc = 0) — a launch failure leaves rc at 0 and the old shape reported success for a command that never ran")
	}
	if strings.Contains(body, "Result := Exec(exe, params, '', SW_HIDE, ewWaitUntilTerminated, rc);\n  Result := (rc = 0);") {
		t.Error("the two-statement RunHidden shape clobbers the launch result — do not reintroduce it")
	}
}

// TestM18PreUpdateBackupOverwritesStaleCopy pins M18.1: the pre-upgrade
// safety copy must OVERWRITE a stale pulsemon.db.preupdate (FailIfExists=
// False). FileCopy(..., True) fails when the destination exists — from a
// prior uninstall, failed upgrade, or TLS upgrade — and the discarded
// result left the upgrade with the STALE old DB as its rollback anchor.
func TestM18PreUpdateBackupOverwritesStaleCopy(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	pi := strings.Index(iss, "procedure BackupDatabasePreUpdate")
	if pi < 0 {
		t.Fatal("installer must define BackupDatabasePreUpdate")
	}
	body := issBlockFailClosed(t, iss[pi:], "BackupDatabasePreUpdate")
	if !strings.Contains(body, `FileCopy(DataDir() + '\pulsemon.db', DataDir() + '\pulsemon.db.preupdate', False);`) {
		t.Error("BackupDatabasePreUpdate must FileCopy(..., False) — True means FailIfExists and a stale .preupdate silently survives as the rollback anchor")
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

// ---- consolidated from windows_datadir_sid_star_test.go ----

// TestEnsureDataDirUserGrantCarriesStarPrefix pins the icacls user grant in
// ensureDataDir (main_windows.go, //go:build windows). This source-shape pin
// carries the gate-side teeth on the Linux box, where the windows file never
// compiles; the runtime pin TestEnsureDataDirSidGrants (same grant, exact
// strings) runs on the Windows QA box.
//
// icacls interprets a bare S-1-5-... as a domain\account NAME to resolve;
// only the * prefix forces SID interpretation. The M5 fix (12b03b0) converted
// both grants to SIDs but left the user grant bare — real icacls rejects it,
// the hardening fails closed, and every portable Windows run breaks. Both
// grants must start with *S-1-5-.
func TestEnsureDataDirUserGrantCarriesStarPrefix(t *testing.T) {
	src, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatalf("read main_windows.go: %v", err)
	}
	s := string(src)
	// Positive: the user grant is built with the * SID prefix.
	if !strings.Contains(s, `"*"+userSID+":`) {
		t.Error(`ensureDataDir's user grant must carry the icacls * SID prefix (the "*"+userSID grant form) — a bare SID is resolved as a domain\\account name and icacls rejects it`)
	}
	// Negative: the bare-SID grant form is gone from the call site
	// (line-anchored so a comment mentioning the variable cannot satisfy it).
	if regexp.MustCompile(`(?m)^\s*userSID\+":`).MatchString(s) {
		t.Error("ensureDataDir must not pass a bare userSID grant to icacls (no * prefix = name resolution, not a SID)")
	}
}

// ---- consolidated from windows_dead_code_test.go ----

// TestServiceBinPathDeadCodeRemoved pins the dead-code removal: the
// serviceBinPathFn var in update_windows.go had ZERO callers — dead code
// carrying a real panic risk (a zero-length registry ImagePath makes
// buf empty, and &buf[0] then indexes out of bounds; the 1 MiB array
// cast makes the same assumption). Removal is the fix; this pin keeps
// it removed.
//
// Absence pin: the token must not appear ANYWHERE in the file, including
// comments — the file itself carries no mention of the old symbol.
func TestServiceBinPathDeadCodeRemoved(t *testing.T) {
	src := readSource(t, "update_windows.go")
	if strings.Contains(src, "serviceBinPath") {
		t.Fatal("update_windows.go must not reference the removed dead-code registry reader (zero callers; &buf[0] panics on a zero-length ImagePath)")
	}
}

// ---- consolidated from windows_service_test.go ----

// readSource reads a repo file relative to the package dir (the repo root —
// these pins verify the Windows service-identity shape at SOURCE level, so
// they run on the Linux gate box where the //go:build windows files never
// compile).
func readSource(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	// Normalize CRLF -> LF: a Windows checkout (git autocrlf) delivers
	// working-tree files with \r\n, and every line-based source pin below
	// splits on "\n" — a trailing \r silently breaks exact-line and
	// HasSuffix(":") matches (the first real test-windows CI run reddened
	// exactly these). Pins must test the FILE's shape, not the checkout's
	// line-ending policy. No-op on LF checkouts.
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// stripGoComments removes // line and /* */ block comments, tracking string
// and rune literals and raw strings so comment markers INSIDE them survive.
// The pins must test CODE, not comment text (a comment mentioning
// "powershell" must not satisfy — or trip — a code-level assertion).
func stripGoComments(src string) string {
	var out strings.Builder
	i, n := 0, len(src)
	for i < n {
		c := src[i]
		switch {
		case c == '"' || c == '\'':
			q := c
			out.WriteByte(c)
			i++
			for i < n && src[i] != q {
				if src[i] == '\\' && i+1 < n {
					out.WriteByte(src[i])
					out.WriteByte(src[i+1])
					i += 2
					continue
				}
				out.WriteByte(src[i])
				i++
			}
			if i < n {
				out.WriteByte(src[i]) // closing quote
				i++
			}
		case c == '`':
			out.WriteByte(c)
			i++
			for i < n && src[i] != '`' {
				out.WriteByte(src[i])
				i++
			}
			if i < n {
				out.WriteByte(src[i]) // closing backtick
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

// TestInstallerRegistersVSA pins the Windows service identity (H1): the
// installer must register the service as its own virtual service account
// (least privilege, no LocalSystem) and grant that account the data dir
// (DB writes) and the app dir (self-update swaps the .exe).
func TestInstallerRegistersVSA(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	// The sc CREATE invocation itself must carry the VSA (the manual-fallback
	// MsgBox text contains the same token, so count the create-line form —
	// with the trailing quote-plus — specifically).
	if !strings.Contains(iss, `' obj= "NT SERVICE\Pulsemon"' +`) {
		t.Error(`the sc create invocation must carry obj= "NT SERVICE\Pulsemon" (the VSA), not just the manual-fallback message`)
	}
	if n := strings.Count(iss, `NT SERVICE\Pulsemon:(OI)(CI)(M)`); n < 2 {
		t.Errorf("icacls must grant NT SERVICE\\Pulsemon (OI)(CI)(M) on the data dir AND the app dir (found %d grants, want >= 2)", n)
	}
	// /T is required on BOTH grants: without it, pre-existing files get no
	// VSA entry — the upgrade path (a LocalSystem-era DB) crash-loops, and
	// the copied .exe (copied before the app-dir grant runs) can't be
	// renamed by self-update.
	if !strings.Contains(iss, ` /T /inheritance:r /grant "NT SERVICE\Pulsemon:(OI)(CI)(M)"`) {
		t.Error("data-dir icacls must carry /T (apply the VSA grant to existing files, not just the dir)")
	}
	if !strings.Contains(iss, ` /T /grant "NT SERVICE\Pulsemon:(OI)(CI)(M)"`) {
		t.Error("app-dir icacls must carry /T (the .exe is copied before the grant runs)")
	}
	// Ordering: the data-dir ACLs run AFTER sc create — the VSA SID only
	// exists once the service is registered, so icacls cannot resolve
	// "NT SERVICE\Pulsemon" before that (fresh installs would ship an
	// unhardened data dir).
	createIdx := strings.Index(iss, `' obj= "NT SERVICE\Pulsemon"' +`)
	aclIdx := strings.Index(iss, "\n  GrantDataDirAcls;\n")
	if createIdx < 0 || aclIdx < 0 || aclIdx < createIdx {
		t.Error("GrantDataDirAcls must be called AFTER the sc create invocation (the VSA SID must exist first)")
	}
	if strings.Contains(iss, "LocalSystem") {
		t.Error("installer must not reference LocalSystem (the service no longer runs as it)")
	}
	if strings.Contains(iss, `NT AUTHORITY\SYSTEM:(OI)(CI)(F)`) {
		t.Error("installer must not grant SYSTEM full control of the data dir (the VSA is the service account)")
	}
}

// TestInstallerIsASCII pins the ISCC contract: the .iss is read as ANSI, so
// a non-ASCII byte (an em dash in a comment) is a code-page risk at release
// build time.
func TestInstallerIsASCII(t *testing.T) {
	b, err := os.ReadFile("installer/pulsemon.iss")
	if err != nil {
		t.Fatalf("read installer/pulsemon.iss: %v", err)
	}
	for i, c := range b {
		if c > 0x7F {
			t.Fatalf("installer/pulsemon.iss must be 100%% ASCII (ISCC reads it as ANSI); non-ASCII byte 0x%x at offset %d", c, i)
		}
	}
}

// TestInstallerQualifiesSystemToolsAgainstSys pins C5: every system tool the
// elevated installer runs (sc / icacls / netsh / cmd / powershell) must be
// resolved against {sys} (System32) via ExpandConstant, never through PATH —
// a rogue tool planted in a user-writable PATH dir ahead of System32 would
// execute with the installer's elevated rights. The elevation-downgrade
// dialog override is also gone: admin is mandatory (Program Files + service
// registration). Source-shape pin — the .iss is compile-gated by ISCC only on
// the Windows release workflow, so this is the only gate-side teeth.
// History: docs/DECISIONS.md -> c5-installer-path-hijack-and-elevation-dialog
func TestInstallerQualifiesSystemToolsAgainstSys(t *testing.T) {
	iss := readSource(t, "installer/pulsemon.iss")
	// Unqualified call shapes must be gone. The Exec(/RunHidden( prefix keeps
	// a comment or a PowerShell command string that merely mentions a tool from
	// satisfying (or tripping) the check.
	for _, bare := range []string{
		`Exec('sc.exe'`, `RunHidden('sc.exe'`,
		`Exec('icacls.exe'`, `RunHidden('icacls.exe'`,
		`Exec('netsh.exe'`, `RunHidden('netsh.exe'`,
		`Exec('cmd.exe'`, `RunHidden('cmd.exe'`,
		`Exec('powershell.exe'`, `RunHidden('powershell.exe'`,
	} {
		if strings.Contains(iss, bare) {
			t.Errorf("installer must not call a system tool unqualified (%s) — resolve it against {sys}, never PATH (a PATH-hijacked tool runs elevated)", bare)
		}
	}
	// The {sys}-qualified form must be present for every tool (powershell.exe
	// lives under {sys}\WindowsPowerShell\v1.0, not the {sys} root).
	for _, qual := range []string{
		`ExpandConstant('{sys}\sc.exe')`,
		`ExpandConstant('{sys}\icacls.exe')`,
		`ExpandConstant('{sys}\netsh.exe')`,
		`ExpandConstant('{sys}\cmd.exe')`,
		`ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe')`,
	} {
		if !strings.Contains(iss, qual) {
			t.Errorf("installer must resolve this tool against {sys} via ExpandConstant, not PATH: %s", qual)
		}
	}
	// The elevation-downgrade dialog is gone (admin is mandatory).
	if strings.Contains(iss, "PrivilegesRequiredOverridesAllowed=dialog") {
		t.Error("installer must not allow an elevation downgrade (PrivilegesRequiredOverridesAllowed=dialog) — Program Files + service registration require admin")
	}
}

// TestWindowsRestartUsesNativeSCM pins the restart path (H3/M7): no
// PowerShell child process; the SCM is driven natively with minimal
// rights (windows.OpenSCManager / windows.OpenService per-call masks —
// never the ALL_ACCESS that x/sys's mgr.Connect() requests, which the
// VSA's DACL denies).
func TestWindowsRestartUsesNativeSCM(t *testing.T) {
	listener := stripGoComments(readSource(t, "listener_windows.go"))
	if strings.Contains(listener, "powershell") {
		t.Error("listener_windows.go must not shell out to powershell (native SCM only)")
	}
	if strings.Contains(listener, "Restart-Service") {
		t.Error("listener_windows.go must not reference Restart-Service in code (native SCM only)")
	}
	upd := stripGoComments(readSource(t, "update_windows.go"))
	if strings.Contains(upd, "powershell") {
		t.Error("update_windows.go must not shell out to powershell (native SCM only)")
	}
	if strings.Contains(upd, "svc/mgr") {
		t.Error("update_windows.go must not import svc/mgr (mgr.Connect() requests SC_MANAGER_ALL_ACCESS, which the VSA's DACL denies)")
	}
	if !strings.Contains(upd, "windows.OpenSCManager(") {
		t.Error("update_windows.go must drive the SCM via windows.OpenSCManager with a minimal mask")
	}
	if !strings.Contains(upd, "windows.OpenService(") {
		t.Error("update_windows.go must open the service via windows.OpenService with a per-call mask")
	}
}

// TestIcmpHintNoLocalSystem pins the operator-facing hint: the service no
// longer runs as Local System, and the raw fallback is unavailable to the
// virtual account.
func TestIcmpHintNoLocalSystem(t *testing.T) {
	src := readSource(t, "main_windows.go")
	if i := strings.Index(strings.ToLower(src), "local system"); i >= 0 {
		t.Error("main_windows.go must not reference 'Local System' (the service runs as NT SERVICE\\Pulsemon)")
	}
}

// TestDgramBootRetryHardened pins the boot retry: under the virtual account
// the raw fallback is unreachable (SOCK_RAW needs elevation), so the
// datagram retry is the effective last line for ICMP.
func TestDgramBootRetryHardened(t *testing.T) {
	src := stripGoComments(readSource(t, "ping_windows.go"))
	m := regexp.MustCompile(`dgramBootAttempts\s*=\s*(\d+)`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("ping_windows.go must define dgramBootAttempts")
	}
	n, _ := strconv.Atoi(m[1])
	if n < 10 {
		t.Errorf("dgramBootAttempts = %d, want >= 10 (the raw fallback is dead under the VSA)", n)
	}
	if !strings.Contains(src, "dgramBootRetryBase") {
		t.Error("ping_windows.go must define dgramBootRetryBase (growing boot retry)")
	}
}

// TestWindowsUpdateStaged pins the staged in-dashboard self-update
// design (supersedes the in-service restart half of the old design):
// the VSA CANNOT stop/start its own
// service — its START/STOP are integrity-denied despite the DACL grant
// (probed live from the service's own token on zendev) — and the dashboard
// update runs INSIDE the service process, so it STAGES the verified binary
// and hands the operator the restart. The in-service restart machinery
// (recovery-exit, pre-flight, exit code) is gone from the code; the
// installer's recovery action stays as a crash safety net; the external
// (elevated console) path keeps the synchronous stop→start.
func TestWindowsUpdateStaged(t *testing.T) {
	wd := stripGoComments(readSource(t, "update_windows.go"))
	// The in-service restart machinery must be GONE from the code.
	for _, gone := range []string{
		"selfRestartViaRecoveryFn",
		"recoveryActionConfiguredFn",
		"updateExitCode",
		"__restart-helper",
	} {
		if strings.Contains(wd, gone) {
			t.Errorf("update_windows.go code must not contain %s (the in-service restart is retired — the VSA cannot restart its own service)", gone)
		}
	}
	if strings.Contains(wd, "s.Start()") {
		t.Error("update_windows.go must not call s.Start() from the service token (SERVICE_START is integrity-denied)")
	}
	// The in-dashboard update must be staged: apiAutoRestart = false is set
	// in the Windows init, and performRestartWindows is the external path
	// only (synchronous stop→start via the seam).
	if !strings.Contains(wd, "apiAutoRestart = false") {
		t.Error("update_windows.go must set apiAutoRestart = false (the in-dashboard update stages the binary; the operator restarts the service)")
	}
	if !strings.Contains(wd, "restartWindowsServiceFn()") {
		t.Error("performRestartWindows must perform the synchronous stop→start via restartWindowsServiceFn (the external path)")
	}
	// The installer must STILL configure the recovery action — now a crash
	// safety net (a crashed service comes back automatically), not part of
	// the update flow.
	iss := readSource(t, "installer/pulsemon.iss")
	if !strings.Contains(iss, "failure") {
		t.Error("installer/pulsemon.iss must configure the service recovery action (sc failure ... actions= restart/...) — the crash safety net")
	}
	if !strings.Contains(iss, "restart/") {
		t.Error("the installer's recovery action must be 'restart the service' (actions= restart/...)")
	}
	// The dispatch table must NOT know the retired subcommand.
	if strings.Contains(stripGoComments(readSource(t, "main.go")), `"__restart-helper"`) {
		t.Error("main.go dispatch must not handle the retired __restart-helper subcommand")
	}
	// The watchdog's healthy path must run the data-integrity check,
	// passing the spawn-time bus (the post-restore restart must hit the
	// bus the service ran on — after the stop, re-detection reports "").
	// (runWatchdog lives in update_watchdog.go — the file split.)
	upd := stripGoComments(readSource(t, "update_watchdog.go"))
	if !strings.Contains(upd, "verifySensorsIntactWatchdog(db, prev, dst, bus, liveCount)") {
		t.Error("runWatchdog's healthy path must call verifySensorsIntactWatchdog with the spawn-time bus (the 'sensors wiped' guard must restart on the bus the service ran on, not a post-stop re-detection)")
	}
}

// TestWindowsStopToleratesAlreadyStopped pins the stop-tolerance
// contract: ControlService(Stop) on an already-stopped service
// returns ERROR_SERVICE_NOT_ACTIVE; stopWindowsServiceFn must treat that
// as success (the goal state) — otherwise a restart of a stopped service
// (the watchdog's post-rollback restart, an operator `pulsemon restart`
// after a crash) fails at the stop step before the start ever runs.
// Source-shape pin: the //go:build windows file never compiles on the
// Linux gate box.
func TestWindowsStopToleratesAlreadyStopped(t *testing.T) {
	src := stripGoComments(readSource(t, "update_windows.go"))
	if !strings.Contains(src, "windows.ERROR_SERVICE_NOT_ACTIVE") {
		t.Error("stopWindowsServiceFn must treat windows.ERROR_SERVICE_NOT_ACTIVE (1062) as success — stopping an already-stopped service is the goal state, and without this a restart of a stopped service fails before the start runs")
	}
}

// TestWindowsRollbackStopsServiceFirst pins the watchdog-rollback fix: on
// Windows the running service locks the .exe, so the rollback rename must
// stop the service first.
func TestWindowsRollbackStopsServiceFirst(t *testing.T) {
	src := stripGoComments(readSource(t, "update_rollback_windows.go"))
	// The bus argument is the systemd concept (empty on Windows); the pin
	// is the ORDERING: stop before rename.
	stop := strings.Index(src, "stopWindowsServiceFn(")
	rename := strings.Index(src, "os.Rename")
	if stop < 0 || rename < 0 || stop > rename {
		t.Errorf("Windows rollback must call stopWindowsServiceFn (idx %d) BEFORE os.Rename (idx %d)", stop, rename)
	}
}

// funcBody returns the text of a top-level function from gofmt'd source:
// from its "func name(" line to the first column-0 closing brace.
func funcBody(src, name string) (string, bool) {
	marker := "func " + name + "("
	i := strings.Index(src, marker)
	if i < 0 {
		return "", false
	}
	j := strings.Index(src[i:], "\n}")
	if j < 0 {
		return "", false
	}
	return src[i : i+j+2], true
}

// TestServiceDetectionUsesSvcHelper pins the service-detection
// contract: service detection must use svc.IsWindowsService() — which
// checks session 0 AND the services.exe parent — not a bare
// ProcessIdToSessionId == 0 check. The session-0-only shape misclassifies
// Task Scheduler / WinRM / NSSM / CI-runner launches into the service
// path, where svc.Run fatals.
func TestServiceDetectionUsesSvcHelper(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	body, ok := funcBody(src, "isWindowsService")
	if !ok {
		// The var shape: isWindowsService is a func-typed var, not a func.
		i := strings.Index(src, "isWindowsService = func() bool")
		if i < 0 {
			t.Fatal("main_windows.go must define isWindowsService")
		}
		body = src[i:]
	}
	if !strings.Contains(body, "svc.IsWindowsService()") {
		t.Error("isWindowsService must call svc.IsWindowsService() (session 0 AND services.exe parent)")
	}
	if strings.Contains(src, "ProcessIdToSessionId") {
		t.Error("main_windows.go must not use a bare ProcessIdToSessionId == 0 check (it misclassifies non-SCM Session 0 launches)")
	}
}

// TestServiceReportsRunningOnlyWhenListening pins the SCM report
// ordering: Execute must report svc.Running to the SCM only after
// the server is actually listening (the onReady closure fires after
// startBoundListener). Posting Running before runServer began would make a
// DB/TLS init fatal read as a RUNTIME crash, tripping the SCM
// failure loop, while the startup config error is masked.
func TestServiceReportsRunningOnlyWhenListening(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	// Execute is a METHOD: func (h *pulsemonHandler) Execute(...) — anchor
	// on the full receiver form.
	i := strings.Index(src, "func (h *pulsemonHandler) Execute(")
	if i < 0 {
		t.Fatal("main_windows.go must define pulsemonHandler.Execute")
	}
	j := strings.Index(src[i:], "\n}")
	if j < 0 {
		t.Fatal("cannot find the end of pulsemonHandler.Execute")
	}
	body := src[i : i+j+2]
	readyIdx := strings.Index(body, "case <-ready:")
	runningIdx := strings.Index(body, "State: svc.Running")
	if readyIdx < 0 {
		t.Fatal("Execute must select on a ready signal before reporting Running")
	}
	if runningIdx < 0 || runningIdx < readyIdx {
		t.Errorf("Execute must post svc.Running (idx %d) ONLY after the server is listening (ready select at idx %d) — an init fatal must exit while StartPending", runningIdx, readyIdx)
	}
	if !strings.Contains(body, "runServer(stop, ") {
		t.Error("Execute must start runServer with the ready callback (runServer(stop, func() { close(ready) }))")
	}
	// main.go must fire the callback AFTER the already-bound listener serves.
	mg := stripGoComments(readSource(t, "main.go"))
	si := strings.Index(mg, "bound := startBoundListener(setup, ln)")
	oi := strings.Index(mg, "onReady()")
	if si < 0 || oi < 0 || oi < si {
		t.Errorf("main.go must call onReady() (idx %d) AFTER startBoundListener (idx %d)", oi, si)
	}
}

// TestEnsureDataDirHardensNewDirs pins the data-dir ACL contract: a newly
// created dir must be ACL-hardened (icacls /inheritance:r + explicit
// grants) BEFORE the DB file is written — a fresh %ProgramData% dir
// inherits BUILTIN\Users:(RX), leaving bcrypt hashes and provider secrets
// readable by every local user on a portable run. Existing dirs keep the
// installer's/prior run's ACL (no re-icacls). The grants are SIDs, never
// display names (icacls resolves display names only on the matching
// locale — the "Administrators" name form broke non-English installs),
// the owner SID is resolved before the dir is created, and a hardening
// failure REMOVES the dir it created (fail-closed: a leftover dir would
// make the next boot's os.Stat early-return skip the hardening forever).
func TestEnsureDataDirHardensNewDirs(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	body, ok := funcBody(src, "ensureDataDir")
	if !ok {
		t.Fatal("main_windows.go must define ensureDataDir")
	}
	// The grants are SIDs, not display names: "Administrators" only
	// resolves on English-locale Windows.
	if !strings.Contains(body, `*S-1-5-32-544:(OI)(CI)F`) {
		t.Error("the hardened ACL must grant the Administrators SID (*S-1-5-32-544) — locale-independent, unlike the display name")
	}
	if strings.Contains(body, `Administrators:(OI)(CI)F`) {
		t.Error("the hardened ACL must not grant the English display name 'Administrators' (icacls resolves it only on English-locale Windows)")
	}
	// The owner grant comes from the token's SID, not whoami (whose
	// DOMAIN\user form is likewise locale-bound and swallows errors).
	if strings.Contains(src, "whoami") {
		t.Error("main_windows.go must not shell out to whoami (the owner grant is the token's SID)")
	}
	if !strings.Contains(body, "currentUserSID()") {
		t.Error("the hardened ACL must grant the running user's SID (currentUserSID) full control")
	}
	// Fail-closed: a hardening failure removes the dir it created, so
	// the next boot cannot early-return past a world-readable store.
	icaIdx := strings.Index(body, "runICACLS(")
	rmIdx := strings.Index(body, "os.Remove(dir)")
	if icaIdx < 0 || rmIdx < 0 || rmIdx < icaIdx {
		t.Errorf("a icacls failure must os.Remove the dir it created (Remove at idx %d after runICACLS at idx %d) — a leftover dir would skip the hardening on the next boot", rmIdx, icaIdx)
	}
	// The owner SID is resolved BEFORE the dir is created (a SID failure
	// must not plant an unhardened dir).
	sidIdx := strings.Index(body, "currentUserSID()")
	mkdirIdx := strings.Index(body, "os.MkdirAll")
	if sidIdx < 0 || mkdirIdx < 0 || sidIdx > mkdirIdx {
		t.Errorf("currentUserSID must be resolved (idx %d) BEFORE os.MkdirAll (idx %d) — a SID failure must not create the dir", sidIdx, mkdirIdx)
	}
	// Ordering: the existing-dir early return comes BEFORE the hardening
	// — only NEWLY created dirs are hardened.
	statIdx := strings.Index(body, "os.Stat(dir)")
	if statIdx < 0 || icaIdx < 0 || statIdx > icaIdx {
		t.Errorf("ensureDataDir must early-return for an existing dir (os.Stat at idx %d) BEFORE the hardening pass (idx %d)", statIdx, icaIdx)
	}
}

// TestNoDeadServiceChannelGlobals pins the no-dead-globals contract:
// the package-level serviceStopCh/serviceDoneCh globals are dead
// (the handler's local channels do the work) and must not come back —
// package globals shared by a single service instance are a
// footgun.
func TestNoDeadServiceChannelGlobals(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	for _, g := range []string{"serviceStopCh", "serviceDoneCh"} {
		if strings.Contains(src, g) {
			t.Errorf("main_windows.go must not define the dead %s global (the handler's local channels replace it)", g)
		}
	}
}

// ---- consolidated from m32_install_robust_test.go ----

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

// ---- consolidated from m34_dockerfile_emptydata_test.go ----

func TestM34DockerfileEmptyDataMode(t *testing.T) {
	src := readSource(t, "Dockerfile")
	if !strings.Contains(src, "RUN mkdir -m 0700 -p /app/empty-data") {
		t.Error("Dockerfile no longer creates /app/empty-data with -m 0700 (m34)")
	}
	if strings.Contains(src, "RUN mkdir -p /app/empty-data") {
		t.Error("the bare (world-writable) mkdir is back (m34)")
	}
}
