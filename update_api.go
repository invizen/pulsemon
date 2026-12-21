package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// heldUpdateLockFile intentionally retains the update flock's *os.File
// after a successful --no-block restart dispatch (handleUpdate's
// keepLocks branch). keepLocks skips the deferred Close, but that is
// not enough on its own: an UNREACHABLE *os.File is collected and its
// finalizer closes the fd — and the flock dies with the descriptor
// (probe-verified on Go 1.27.5: the flock was released within seconds
// of the file becoming unreachable after GC, while a retained
// reference kept it held through 4 GC cycles). Dropping it mid-drain
// lets a concurrent `pulsemon update` clobber <exe>.prev — the
// rollback baseline the watchdog needs — while this process is still
// alive. One slot is enough: the flock itself serializes every other
// updater (a second handleUpdate gets 409 at acquireUpdateLock before
// it can reach the branch), and a successful dispatch means the
// process is exiting.
// History: docs/DECISIONS.md → update-lockfile-gc-retention
var heldUpdateLockFile *os.File

// containerUpdateCommand is what the dashboard tells an operator to run when
// the install is a Docker container (the binary in the running image cannot
// be swapped from inside the container). It is deliberately generic — the
// repo is public, so no host-specific paths may be baked into the binary
// (see the strings-scrub test policy). A deployment can override it with
// PULSEMON_UPDATE_CMD to surface a box-specific one-liner (e.g. "sync source
// to vX.Y.Z && docker compose up -d --build").
const containerUpdateCommand = "docker compose up -d --build"

// updateResponse is the JSON body of POST /api/update. Status values:
//
//	container   — Docker install; the app cannot self-update, run `command`
//	up-to-date  — the running version is >= the release (nothing installed)
//	installed   — new binary on disk, no auto-restart possible (manual hint)
//	restarting  — new binary on disk, service restart issued (HTTP 202;
//	              systemd installs only — the Windows in-dashboard update
//	              always lands in "installed", see apiAutoRestart)
type updateResponse struct {
	Status  string `json:"status"`
	Running string `json:"running"`
	Target  string `json:"target,omitempty"`
	Bus     string `json:"bus,omitempty"`
	Hint    string `json:"hint,omitempty"`
	Command string `json:"command,omitempty"`
}

// updateMu serializes concurrent POST /api/update requests: two overlapping
// updates would race on the same download + rename, and a double
// `systemctl restart` is pointless churn. The lock is held until the
// restart is issued; in that path the process is about to die, so the
// deferred Unlock is a no-op safety net for the non-restart paths.
var updateMu sync.Mutex

// isContainerInstall reports whether this binary runs from the Docker image
// path (/pulsemon — the same heuristic handleRestart uses). Var so tests can
// stub it: a unit test binary is never at /pulsemon, and the test must never
// let the install path touch the real test binary.
var isContainerInstall = func() bool {
	exe, err := runningExecutable()
	return err == nil && exe == "/pulsemon"
}

// handleUpdate performs a self-update from the dashboard (POST /api/update).
// It is the HTTP twin of `pulsemon update --restart` and reuses its
// machinery: fetchRelease, selectAssets, downloadAsset, the mandatory
// SHA-256 verification (verifyDownloadedAsset), installBinary (atomic
// rename, ownership preserved), and the systemd detect/perform restart pair.
//
// Contract mirrors the CLI, with HTTP-shaped outcomes:
//
//	method not POST          -> 405
//	container install        -> 200 {status:"container", command} — a
//	read-only hint (no lock, no network, no swap), so it is served even
//	while auth is disabled
//	auth disabled, no opt-in   -> 403 (self-update requires an account)
//	update already running   -> 409
//	bad version pin          -> 400
//	not a newer release      -> 200 {status:"up-to-date"}
//	no platform asset        -> 409
//	download/verify failed   -> 502 (nothing installed)
//	install failed           -> 500 (nothing swapped)
//	installed, no service    -> 200 {status:"installed", hint}
//	installed + live service -> 202 {status:"restarting"} on systemd —
//	sent BEFORE the restart is issued: systemd's restart SIGTERMs this
//	process, so the client must have its answer first. The UI then polls
//	/api/healthz for the new version and reloads.
//	installed + live service, Windows -> 200 {status:"installed", hint} —
//	the service's VSA cannot restart its own service (mandatory-integrity,
//	see apiAutoRestart), so the in-dashboard update always stages the
//	binary and hands the operator the restart.
func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	// The self-update can run ~60s (download + verify + install), longer than
	// the server-level WriteTimeout (30s): extend THIS connection's write
	// deadline to 210s so it is not cut off mid-install. Fetch(30s)+download
	// (90s)+verify+install can exceed the old 90s entry budget before an error
	// response is written. A client that never reads the response is bounded by
	// this 210s, not the 30s server default.
	// Best-effort: the controller is never nil; a dropped error just leaves the server default write deadline standing.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(210 * time.Second))
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "use POST /api/update")
		return
	}
	// Container installs can never self-update (the image owns the binary),
	// so the answer is a static hint — no lock, no network, no swap. It is
	// deliberately served even while auth is disabled: it has none of the
	// side effects the auth gate below protects against.
	if isContainerInstall() {
		cmd := os.Getenv("PULSEMON_UPDATE_CMD")
		if cmd == "" {
			cmd = containerUpdateCommand
		}
		respondWithJSON(w, http.StatusOK, updateResponse{
			Status:  "container",
			Running: Version,
			Command: cmd,
		})
		return
	}
	// The self-update path is NOT part of the "auth off = fully open"
	// surface by DEFAULT: it downloads a binary, overwrites the running
	// one, and restarts the service. On an auth-disabled install any LAN
	// host could otherwise trigger a restart loop — and a compromised
	// upstream release would auto-install on every auth-off box
	// (the earlier deferral in docs/DEFERRED.md is
	// lifted).
	//
	// Opt-in: an operator on a trusted LAN who runs auth-off can set
	// allow_unauth_update (Settings → Authentication) to re-allow the
	// in-dashboard Update button without an account. The risk — any LAN
	// host can trigger a restart, and a compromised release auto-installs
	// — is the operator's to accept. Setup mode (never bootstrapped)
	// never reaches here: the auth gate 403s everything outside the
	// bootstrap surface. The CLI (`pulsemon update`) remains the operator
	// path in all states.
	if !s.auth.Enabled() && s.db.GetSetting("allow_unauth_update") != "1" {
		respondWithError(w, http.StatusForbidden,
			"self-update requires an account: create one in Settings, enable \"Allow self-update without authentication\" in Settings, or run `pulsemon update`")
		return
	}
	if !updateMu.TryLock() {
		respondWithError(w, http.StatusConflict, "an update is already in progress")
		return
	}
	defer updateMu.Unlock()

	// Cross-process lock: updateMu only serializes
	// requests WITHIN this process — a concurrent `pulsemon update` CLI run
	// (or a second server instance) would race this install on the .prev
	// rename. The file lock covers the whole download→install→restart span.
	// It anchors to the executable's directory (see updateLockPath), the
	// same location the CLI's `pulsemon update` locks, so the two processes
	// serialize on the same file
	//
	// the spawning server holds THIS FLOCK until its own death — the
	// invariant update_watchdog.go's guard-order comment documents (the
	// watchdog waits for this process to exit, then acquires the flock).
	// A --no-block restart returns in milliseconds while this process is
	// still serving: releasing the lock at handler return would let a
	// concurrent `pulsemon update` (or a second POST /api/update)
	// overwrite <exe>.prev — the unverified NEW binary — while the
	// watchdog still needs it for rollback. keepLocks flips on a
	// successful restart dispatch below; the OS releases the flock when
	// this process dies. A FAILED restart keeps serving, so the lock must
	// be released (and the safety copy dropped — see below). updateMu is
	// deliberately NOT held across the dispatch: the flock already blocks
	// every re-entry path (in-process retry and CLI), and a wedged
	// in-process mutex would outlive a handler whose process is only "on
	// its way out" (a failed restart's server keeps serving for real).
	keepLocks := false
	lockFile, err := acquireUpdateLock()
	if err != nil {
		if errors.Is(err, errUpdateLockHeld) {
			respondWithError(w, http.StatusConflict, "update already in progress")
			return
		}
		respondInternal(w, "update lock", err)
		return
	}
	defer func() {
		if !keepLocks {
			lockFile.Close()
		}
	}()

	if s.stagedUpdateVersion != "" {
		respondWithError(w, http.StatusConflict,
			"restart pending: "+s.stagedUpdateVersion+" is staged; restart the service before starting another update")
		return
	}

	version := "latest"
	var body struct {
		Version        string `json:"version"`
		AllowDowngrade bool   `json:"allow_downgrade"`
	}
	// Decode UNCONDITIONALLY: a chunked body reports ContentLength -1 and
	// a `> 0` gate would silently drop it — a chunked version pin
	// treated as "latest". Only a truly empty body (io.EOF) is a valid
	// no-fields request; malformed JSON is a 400 BEFORE any field is
	// consulted, so a truncated body can never partially apply
	// allow_downgrade. The 4 KiB cap bounds the decode: the payload is a
	// couple of hundred bytes at most.
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := decodeJSONBody(dec, &body); err != nil && !errors.Is(err, io.EOF) {
		respondWithError(w, http.StatusBadRequest, `invalid JSON body: expected {"version":"...","allow_downgrade":bool} or an empty body`)
		return
	}
	if body.Version != "" {
		version = body.Version
	}
	// Pre-validate the pin the same way fetchRelease does, so a malformed
	// token (path traversal, whitespace) is a 400 before any network call.
	if version != "latest" {
		if !strings.HasPrefix(version, "v") {
			version = "v" + version
		}
		if !validVersionToken(version) {
			respondWithError(w, http.StatusBadRequest, "invalid version: expected a release tag like v0.3.13")
			return
		}
	}

	client := newUpdaterClient(30 * time.Second)
	rel, err := fetchRelease(r.Context(), client, version)
	if err != nil {
		// Upstream failure detail (URL/DNS/proxy) stays in the log
		// (same class as update_check.go:80).
		log.Printf("update: fetch release: %v", err)
		respondWithError(w, http.StatusBadGateway, "could not reach GitHub releases; try again later")
		return
	}
	// Same ordering rule as the CLI: a pin that is not newer than the
	// running version is "up to date", never a downgrade.
	if !newerRelease(rel.TagName, Version) {
		respondWithJSON(w, http.StatusOK, updateResponse{
			Status:  "up-to-date",
			Running: Version,
			Target:  rel.TagName,
		})
		return
	}

	// Anti-downgrade floor, symmetric with the CLI: a release tag below
	// the highest version this install has ever run is refused (409)
	// UNLESS the request carries an explicit "allow_downgrade": true —
	// the API's twin of the CLI's --allow-downgrade flag. A version pin
	// alone is NOT the opt-out: the dashboard never pins (it posts {}
	// against the latest tag), so the pin was an implicit downgrade
	// opt-out only raw API clients could reach, invisible to any
	// operator reading the CLI as the reference contract.
	if err := downgradeGuard(s.db, rel.TagName, body.AllowDowngrade); err != nil {
		log.Printf("update: downgrade guard: %v", err)
		respondWithError(w, http.StatusConflict,
			"refusing to install "+rel.TagName+": it is below the highest version this install has ever run; send \"allow_downgrade\": true to override")
		return
	}

	sel := selectAssets(rel)
	if sel.assetURL == "" {
		respondWithError(w, http.StatusConflict, "release "+rel.TagName+" has no "+targetAsset()+" asset")
		return
	}

	// The executable is resolved BEFORE the download: the asset stages
	// on the binary's own volume (no /tmp cross-device copy), and a
	// missing binary is a reason to fail before spending the download.
	exe, err := runningExecutable()
	if err != nil {
		respondInternal(w, "cannot locate running binary", err)
		return
	}

	tmp, err := downloadAsset(r.Context(), sel.assetURL, filepath.Dir(exe))
	if err != nil {
		log.Printf("update: download: %v", err)
		respondWithError(w, http.StatusBadGateway, "binary download failed; try again later")
		return
	}
	defer os.Remove(tmp)

	digest, err := verifyDownloadedAsset(r.Context(), client, sel, tmp)
	if err != nil {
		if errors.Is(err, errReleaseFetch) {
			// A .sig/.sha256 FETCH failed: the error text embeds upstream
			// asset URLs / DNS / proxy detail — log-only, generic body.
			log.Printf("update: verify fetch: %v", err)
			respondWithError(w, http.StatusBadGateway, "could not fetch the release signature/checksum; try again later")
			return
		}
		// Verification VERDICT (bad/missing signature, SHA mismatch,
		// missing sidecar asset): actionable, operator-facing, and
		// carries no upstream detail.
		respondWithError(w, http.StatusBadGateway, "refusing to update: "+err.Error()) // redaction-ok: actionable verification verdict
		return
	}

	// The .preupdate safety copy is written ONLY in the watchdog
	// branch below (the API auto-restart consumer); the CLI
	// `update --restart` path writes and consumes its own (M17-3 —
	// handleRestart). The install-and-hint branch (Windows / no live
	// service) has neither consumer, so writing one here would strand
	// a full DB copy on disk and a stale baseline for a later
	// update's watchdog.
	if err := installBinary(tmp, exe, digest); err != nil {
		// m16-update-deadline-windows-errno: the previous staged .prev is locked by the
		// still-running old service image (a staged update from a
		// previous round awaits its restart — apiAutoRestart=false).
		// Rotating the locked .prev aside would fail the same way, so
		// the honest answer is a 409 "restart pending", not a 500.
		if errors.Is(err, errUpdateRestartPending) {
			respondWithError(w, http.StatusConflict, "restart pending: the running service holds pulsemon.exe.prev — restart pulsemon before staging another update")
			return
		}
		respondInternal(w, "install", err)
		return
	}

	// The new bytes are on disk but the old process is still running. Keep
	// this sticky until a restart succeeds (or the process exits), so a
	// second POST cannot rotate the unverified .prev during the restart gap.
	s.stagedUpdateVersion = rel.TagName

	// Refresh the write deadline: the entry-level 210s budget can lapse
	// during fetch(30s)+download(90s)+verify+install+VACUUM-into backup,
	// and the 202/installed answer below MUST reach the client before the
	// restart SIGTERMs us. Give the final writes a fresh 90s.
	// Best-effort: the controller is never nil; a dropped error just leaves the server default write deadline standing.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(90 * time.Second))

	// Restart decision: auto-restart ONLY when a live service is
	// confidently detected AND the platform's in-process update is allowed
	// to restart it (apiAutoRestart). Windows is the exception: the
	// service's VSA cannot start/stop its own service (mandatory-integrity
	// enforcement — the DACL grants START|STOP, the open is denied; probed
	// live from the service's own token), and this handler runs INSIDE the
	// service process, so there is no in-process restart: stage the binary
	// and hand the operator the restart. (An elevated console
	// `pulsemon update --restart` keeps the full auto-restart path.)
	// Anything else gets the install-and-hint answer (a bad new version
	// must not take the monitor down on its own).
	d := detectRestart()
	if d == "" || !apiAutoRestart {
		respondWithJSON(w, http.StatusOK, updateResponse{
			Status:  "installed",
			Running: Version,
			Target:  rel.TagName,
			Hint:    restartServiceHint,
		})
		return
	}

	// Safety copy BEFORE the 202 goes out: VACUUM INTO running after
	// WriteHeader+Flush holds the chunked response open — the client's
	// r.json() blocks for the whole backup and the restart waits on it.
	// Still AFTER the restart decision so the install-and-hint branch
	// (no watchdog consumer) never strands a copy, and after the deadline
	// refresh so the backup is inside the fresh 90s budget.
	// History: docs/DECISIONS.md -> m-batch-20261214-m25-backup-before-202.
	backupPreUpdateForWatchdog(s.db)

	// Answer first, then die: the restart SIGTERMs this process, so the
	// response must be on the wire (and flushed) before performRestart.
	res := updateResponse{Status: "restarting", Running: Version, Target: rel.TagName, Bus: d}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	// A failed encode leaves the client with an empty 202 body while the
	// restart proceeds regardless — irreversible from their side, so at
	// least make it visible in the log.
	if err := json.NewEncoder(w).Encode(res); err != nil {
		log.Printf("update: 202 response encode/flush failed before restart (client sees an empty body; restart proceeds): %v", err)
	}
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	fmt.Fprintf(os.Stderr, "pulsemon: updated to %s (sha256 %s); restarting %s service\n", rel.TagName, digest, d)
	// I2: this process dies with the restart, so a
	// broken new binary would stay broken with no one to roll it back.
	// Spawn a detached watchdog that polls healthz after the restart and
	// restores <exe>.prev if the new binary never comes up. The watchdog
	// runs the PREVIOUS binary (exe may now be the broken one) and, on
	// systemd, in its own scope cgroup so the restart cannot kill it. If
	// the spawn fails, proceed with the restart and log it (per spec).
	// The pre-update safety copy was written BEFORE the 202 (see above —
	// the watchdog is its sole consumer). If the spawn fails, drop the
	// copy so the watchdog skips verification rather than restoring a
	// months-old baseline.
	stopWatchdog, werr := spawnUpdateWatchdog(exe, d)
	if werr != nil {
		fmt.Fprintf(os.Stderr, "pulsemon: watchdog spawn failed (proceeding without it): %v\n", werr)
		// No watchdog means no consumer for the safety copy: drop
		// it rather than strand a full DB copy (secrets included) and
		// leave a stale baseline for a later update's watchdog. A
		// SUCCESSFUL spawn keeps the backup — the watchdog owns its
		// lifecycle: the healthy path removes or restores it, the
		// unhealthy path restores-or-drops it, and its early exits drop
		// it. The one case the watchdog CANNOT own is a failed
		// performRestart below — this process never dies, the watchdog's
		// old-PID wait times out, and no consumer ever runs.
		removeStalePreUpdateBackup()
	}
	// noBlock=true — the ONLY caller that gets --no-block: this handler
	// runs INSIDE the server process, so a blocking restart would
	// deadlock against its own shutdown. The 202 is already on
	// the wire and the watchdog above guards the restart. History:
	// docs/DECISIONS.md → m8-noblock-only-in-process.
	if err := performRestart(d, true); err != nil {
		// The response is already sent; the only audience left is the log.
		fmt.Fprintf(os.Stderr, "pulsemon: update restart failed after install: %v (check: %s)\n", err, journalHint(d))
		// this server KEEPS serving, so it must give the locks back
		// (keepLocks stays false — the deferred unlocks run).
		// Safety copy: a spawned watchdog waits for THIS process to
		// exit, and it never will, so no consumer will ever run. A
		// surviving preupdate would strand a full plaintext DB copy
		// and a stale baseline for the next update.
		// Stop the orphaned watchdog FIRST: left alive it times out on
		// the old-PID wait and removes .preupdate — by then a LATER
		// update may have replaced the backup with a fresh one, and
		// the orphan would delete that.
		// History: docs/DECISIONS.md -> m-batch-20261214-m26-orphanwatchdog.
		if stopWatchdog != nil {
			stopWatchdog()
		}
		removeStalePreUpdateBackup()
	} else {
		// the restart is queued and this process is on its way out —
		// keep both locks until the OS releases the flock at process exit
		// (the watchdog's guard order depends on it).
		keepLocks = true
		// Retain the file so GC cannot finalize it and close the fd
		// mid-drain (see heldUpdateLockFile's comment).
		heldUpdateLockFile = lockFile
	}
}
