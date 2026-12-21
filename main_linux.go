//go:build linux

package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

// defaultDBPath is the Linux data location: the Docker /data volume (the one
// persistent mount the container gets).
func defaultDBPath() string {
	return "/data/pulsemon.db"
}

// ensureDataDir prepares the data dir and hardens its permissions. The dir
// holds the SQLite DB (bcrypt hashes) and the settings table with plaintext
// webhook/Telegram/SMTP secrets, so it must be owner-only: umask 0o077 for
// everything this process creates from here on (the DB, -wal/-shm, the
// dashboard TLS files), 0o700 for the dir it CREATES, and a file-tightening
// pass for pre-existing world-readable installs.
//
// It acts on the directory of the DB ACTUALLY in use (dbPathFromEnv, i.e.
// PULSEMON_DB when set): an operator who points PULSEMON_DB elsewhere keeps
// that dir hardened, and the platform default dir is only created/touched
// when the default is in effect.
//
// Two footguns live in this function.
//  1. Unconditionally chmod'ing a pre-existing parent dir 0700 would lock
//     out a shared /data volume (other containers' files inside), and a
//     relative PULSEMON_DB would chmod the process CWD on every start. ONLY
//     directories this process created (missing before, present after) are
//     chmod'd; a pre-existing dir keeps its mode.
//  2. A relative PULSEMON_DB is refused outright: it would put the DB — and
//     its secrets — in whatever the working directory happens to be.
func ensureDataDir() error {
	dbPath := dbPathFromEnv()
	if !filepath.IsAbs(dbPath) {
		return fmt.Errorf("PULSEMON_DB must be an absolute path (got %q): a relative path would put the database — and its chmod — in the process's working directory", dbPath)
	}
	_ = syscall.Umask(0o077)
	dir := filepath.Dir(dbPath)
	_, statErr := os.Stat(dir)
	created := os.IsNotExist(statErr)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create data dir %s: %w", dir, err)
	}
	if created {
		// MkdirAll's mode is umask-filtered; set it explicitly (the umask
		// was just set to 0o077, so this is belt-and-suspenders).
		if err := os.Chmod(dir, 0o700); err != nil {
			log.Printf("data dir: chmod %s: %v (continuing)", dir, err)
		}
	}
	hardenDataDirFiles(dbPath)
	return nil
}

// hardenDataDirFiles tightens the DB and its WAL sidecars to 0600 in place
// (derived from the actual path, so a non-default base name is covered
// too). A missing -wal/-shm is normal (WAL not active); a chmod failure
// (e.g. the file is owned by another user) is logged, never fatal — the
// server must still start. The DIRECTORY itself is only ever chmod'd by
// ensureDataDir when this process created it.
func hardenDataDirFiles(dbPath string) {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			log.Printf("data dir: chmod %s: %v (continuing)", p, err)
		}
	}
}

// hardenDataPath applies the data-dir hardening for CLI commands that
// open the store outside runServer (auth-user): umask 0o077 so anything
// this process creates from here on (the DB and its -wal/-shm sidecars)
// is owner-only, plus the tightening pass over any existing files. Same
// contract as ensureDataDir, minus directory creation — the store only
// opens files inside an already-existing data dir, and a missing dir is
// a loud store error, not a silent mkdir.
func hardenDataPath(dbPath string) {
	_ = syscall.Umask(0o077)
	hardenDataDirFiles(dbPath)
}

// icmpHint is the /api/healthz hint shown when no ICMP transport could open.
func icmpHint() string {
	return "ICMP socket unavailable: this uid is outside net.ipv4.ping_group_range and CAP_NET_RAW is not granted. Fix: sudo sysctl -w net.ipv4.ping_group_range=\"0 65535\" (persist via /etc/sysctl.d/90-pulsemon-ping.conf) and restart pulsemon — or grant CAP_NET_RAW. See `journalctl -u pulsemon` for the exact error."
}

// runMain is the Linux entry point: block on SIGINT/SIGTERM, then run the
// server (which shuts down cleanly once the stop channel is closed). The
// signal is bridged to a chan struct{} because runServer is shared with the
// Windows service path (which has no signals — the SCM closes the channel).
func runMain() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() {
		<-sig
		close(stop)
	}()
	if err := runServer(stop, nil); err != nil {
		log.Fatal(err)
	}
}
