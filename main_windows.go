//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// serviceName is the SCM service name. The installer registers it as
// "Pulsemon" (capital P); service names are case-insensitive for lookup, so
// one const keeps the spelling out of the call sites (svc.Run, the SCM
// restart paths, the installer).
const serviceName = "Pulsemon"

// defaultDBPath is the Windows data location: %ProgramData%\Pulsemon, the
// machine-wide (not per-user) store a service should use. The data dir's
// ACL is the installer's (NT SERVICE\Pulsemon + Administrators — see
// installer/pulsemon.iss) and survives user logoffs.
func defaultDBPath() string {
	return filepath.Join(os.Getenv("ProgramData"), "Pulsemon", "pulsemon.db")
}

// ensureDataDir creates the Windows data dir if missing. The Inno
// installer also creates it (and locks its ACL down — see
// installer/pulsemon.iss); this makes a manual/console run work without
// it. It operates on the directory of the DB actually in use
// (dbPathFromEnv — PULSEMON_DB when set): a hardcoded defaultDBPath()
// would leave an operator who pointed PULSEMON_DB elsewhere
// with a DB whose parent nothing ever created, and a RELATIVE
// PULSEMON_DB would plant the database in the process's working
// directory (the "%ProgramData% is always absolute" reasoning only
// covered the default path). MkdirAll failures are returned: a data dir
// that cannot be created means the server cannot start, and that must be
// loud.
func ensureDataDir() error {
	dbPath := dbPathFromEnv()
	if !filepath.IsAbs(dbPath) {
		return fmt.Errorf("PULSEMON_DB must be an absolute path (got %q): a relative path would put the database — and its secrets — in the process's working directory", dbPath)
	}
	dir := filepath.Dir(dbPath)
	if _, err := os.Stat(dir); err == nil {
		// Existing dir: the installer's ACL (a service install) or a
		// prior run's hardening stands — re-applying icacls would also
		// strip grants the installer manages.
		return nil
	}
	// Resolve the owner's SID BEFORE creating the dir: a dir we cannot
	// lock down is a dir we must not leave behind (the removal below
	// works on an empty dir, and a SID failure must not plant an
	// unhardened dir at all).
	userSID, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("resolve the current user's SID for the data dir ACL: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create data dir %s: %w", dir, err)
	}
	// A NEWLY created dir inherits the parent's ACL — under %ProgramData%
	// that is BUILTIN\Users:(RX), which would leave pulsemon.db (bcrypt
	// hashes, webhook/SMTP secrets) readable by every local user on a
	// portable run. Lock it down to Administrators + the running user
	// BEFORE the DB file is written. The grants are SIDs, never display
	// names: icacls resolves display names only on the matching locale,
	// so the name form is locale-bound. The installer grants the VSA
	// additively on service installs.
	// A hardening failure is fatal AND removes the dir it created: a
	// world-readable secret store must not run silently, and a leftover
	// dir would make the next boot's os.Stat early-return skip the
	// hardening forever (a transient icacls failure would persist as a
	// permanent world-readable store).
	if out, err := runICACLS(dir,
		"*S-1-5-32-544:(OI)(CI)F", // Administrators (well-known SID)
		// The * prefix forces icacls to read the value as a SID; a bare
		// S-1-5-... is resolved as a domain\account name and rejected,
		// which would fail the hardening pass on every portable run.
		"*"+userSID+":(OI)(CI)F"); err != nil {
		// The dir is empty here (the DB file is written only after this
		// returns), so Remove is sufficient.
		os.Remove(dir)
		return fmt.Errorf("harden data dir %s ACL: %v: %s", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runICACLS applies icacls to dir: breaks inheritance and applies the
// given grants. Var seam so the Windows test can stub the ACL pass (the
// real icacls is unreachable from the gate box, and a stubbed failure is
// exactly the fail-closed scenario under test).
var runICACLS = func(dir string, grants ...string) (string, error) {
	args := []string{dir, "/inheritance:r"}
	for _, g := range grants {
		args = append(args, "/grant", g)
	}
	// System32-resolved absolute path: PATH resolution could hand a
	// writable-directory "icacls". The empty-SystemRoot fallback
	// keeps the old PATH behavior for exotic environments.
	icacls := "icacls"
	if root := os.Getenv("SystemRoot"); root != "" {
		icacls = filepath.Join(root, "System32", "icacls.exe")
	}
	out, err := exec.Command(icacls, args...).CombinedOutput()
	return string(out), err
}

// currentUserSID is the running user's security identifier (S-1-5-...) —
// icacls's locale-independent grant target for the portable-run owner
// (whoami's DOMAIN\user display form is usable by icacls only on the
// matching locale). Var seam so the Windows test can stub it.
var currentUserSID = func() (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// hardenDataPath is a no-op on Windows: there is no umask, and the data
// directory's ACL is set by the installer (a service install) or by
// ensureDataDir's icacls pass (a newly created portable dir) — the CLI
// path opens the store in an already-existing dir.
func hardenDataPath(dbPath string) {}

// icmpHint is the /api/healthz hint shown when no ICMP transport could open.
func icmpHint() string {
	return "ICMP socket unavailable: the unprivileged datagram socket failed to open. Check that a firewall / antivirus isn't blocking ICMP echo, and restart the service (a boot-timing race is the usual cause). Note: the raw-socket fallback needs elevation and is unavailable to the service's virtual account (NT SERVICE\\Pulsemon), so the datagram socket is the only ICMP path."
}

// isWindowsService reports whether this process runs under the Service
// Control Manager. svc.IsWindowsService() (x/sys/windows/svc) checks BOTH
// the session-0 AND the parent being services.exe — the session-0-only
// check this file used misclassified Task Scheduler / WinRM / NSSM / CI
// runner launches into the service path, where svc.Run then fatals.
// Var so a windows test can stub it: a test process must not be
// reclassified as the service.
var isWindowsService = func() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runMain is the Windows entry point. Under the SCM it runs as a service
// (svc.Run drives the handler); otherwise (a manual console run, e.g. for
// testing) it blocks on Ctrl+C like the Linux path.
func runMain() {
	cleanupStaleBinary() // remove a <exe>.old left by a prior self-update
	if !isWindowsService() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		stop := make(chan struct{})
		go func() {
			<-sig
			close(stop)
		}()
		runServer(stop, nil)
		return
	}
	if err := svc.Run(serviceName, &pulsemonHandler{}); err != nil {
		log.Fatalf("pulsemon service: %v", err)
	}
}

// pulsemonHandler is the Windows service control handler (x/sys/windows/svc
// v0.50.0 API: Execute reads ChangeRequest from r, writes Status to s, and
// returns a service-specific-exit-code flag + exit code). It reports
// StartPending → Running to the SCM, runs the server in a goroutine, and — on
// a Stop/Shutdown command — closes the server's stop channel and WAITS for the
// clean shutdown to finish before reporting Stopped. That ordering keeps the
// SCM from killing the process mid-drain (the probe-stop, alert-drain, and
// HTTP shutdown in runServer all complete first).
type pulsemonHandler struct{}

func (h *pulsemonHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	// WaitHint 30s while StartPending. Startup (InitSchema, warmStats,
	// the 45s reexec bind deadline) can exceed the SCM's default startup
	// window; with WaitHint 0 a slow-but-progressing startup was killed with
	// Error 1053. The CheckPoint ticks below re-arm the window while work
	// proceeds. History: docs/DECISIONS.md → m13-scm-startup-waithint-checkpoint
	s <- svc.Status{State: svc.StartPending, WaitHint: 30000}

	stop := make(chan struct{})
	done := make(chan struct{})
	ready := make(chan struct{})
	// Report Running ONLY once the server is actually listening: a DB/TLS
	// init fatal then exits the process while the SCM still sees
	// StartPending — a start failure, not a runtime crash (posting
	// Running before runServer began would mask startup config errors as
	// runtime crashes).
	go func() {
		defer close(done)
		runServer(stop, func() { close(ready) })
	}()
	// the startup wait consumes SCM change requests and emits
	// CheckPoints. Pre-fix this was a bare two-case select: a Stop/Shutdown
	// during startup was never read (the SCM retries, then kills with 1053),
	// and no checkpoint extended the startup window.
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	checkpoint := uint32(0)
	stopRequested := false
	readyFired := false
	for !readyFired {
		select {
		case <-ready:
			if stopRequested {
				// Stop landed during startup: runServer is draining with
				// stop closed — wait for it instead of posting Running.
				<-done
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
			readyFired = true
		case <-done:
			// The server returned before it ever listened (an init fatal
			// os.Exit's first; a clean return here is the only survivor).
			s <- svc.Status{State: svc.Stopped}
			return false, 0
		case req, ok := <-r:
			if !ok {
				// SCM closed the control channel during startup: tear
				// down cleanly (same shape as the Running-loop path).
				s <- svc.Status{State: svc.StopPending, WaitHint: 40000}
				if !stopRequested {
					close(stop)
					stopRequested = true
				}
				<-done
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
			switch req.Cmd {
			case svc.Stop, svc.Shutdown:
				// Consume the request and ask runServer to stop: it
				// finishes (or aborts) startup and drains; StopPending +
				// hint while that runs, Stopped when done. Running is
				// NEVER posted after a stop request.
				if !stopRequested {
					close(stop)
					stopRequested = true
				}
				s <- svc.Status{State: svc.StopPending, WaitHint: 40000}
			}
			// Interrogate and the rest: the SCM answers from the last
			// Status posted (same policy as the Running loop).
		case <-tick.C:
			if !stopRequested {
				checkpoint++
				// the checkpoint tick must RE-ARM
				// the wait hint, not reset it — x/sys/svc copies
				// WaitHint verbatim, so a bare status here wrote 0
				// over the 30000 hint after the first tick and the
				// SCM's default window then killed a slow-but-
				// progressing startup (Error 1053 — the exact
				// failure, one tick late).
				s <- svc.Status{State: svc.StartPending, WaitHint: 30000, CheckPoint: checkpoint}
			}
		}
	}
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	// r-scm-stop-checkpoint: the drain (25s) + finalSQLiteHygiene (30s)
	// can reach 55s — past the 40s WaitHint, and an un-ticked hint lets
	// the SCM kill the process mid-checkpoint (Error 1053, the exact
	// failure the startup path already documents). Tick CheckPoint while
	// draining, same as the Running loop does for startup — and RE-ARM
	// the hint with every tick (WaitHint rides along, verbatim copy).
	waitDrain := func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		cp := uint32(0)
		for {
			select {
			case <-done:
				return
			case <-t.C:
				cp++
				s <- svc.Status{State: svc.StopPending, WaitHint: 40000, CheckPoint: cp}
			}
		}
	}

	for {
		select {
		case req, ok := <-r:
			if !ok {
				// SCM closed the control channel (tearing the service
				// down). Post StopPending FIRST:
				// without it the SCM still believes the service is
				// Running and its stop timer can kill the process mid
				// drain on box shutdown.
				s <- svc.Status{State: svc.StopPending, WaitHint: 40000}
				close(stop)
				waitDrain() // checkpointed wait: r-scm-stop-checkpoint
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
			switch req.Cmd {
			case svc.Stop, svc.Shutdown:
				// StopPending + WaitHint while the drain runs (same
				// reason): the handler blocks here until the server
				// finishes its graceful drain; the hint tells the SCM
				// we are alive and working, so a slow-but-progressing
				// shutdown is not killed.
				s <- svc.Status{State: svc.StopPending, WaitHint: 40000}
				close(stop)
				waitDrain() // checkpointed wait: r-scm-stop-checkpoint
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
			// Interrogate and the rest are handled/ignored: the SCM answers
			// Interrogate from the last Status we posted.
		case <-done:
			// The server returned on its own (a fatal log.Fatalf would have
			// os.Exit'd already, so a clean return means orderly completion).
			s <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
}
