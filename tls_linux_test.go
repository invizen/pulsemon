//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestM14aFullchainPEMRunsUpfront(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	var probes int32
	// Overwrite the inert stub newTLSTestServer installed with a
	// counting one; its cleanup restores the true original.
	tlsTestBind = func(network, addr string) error {
		atomic.AddInt32(&probes, 1)
		return nil
	}

	certPEM, keySEC1PEM, _ := m14aECFixture(t)
	garbage := "-----BEGIN CERTIFICATE-----\n" +
		base64.StdEncoding.EncodeToString([]byte("this is not a certificate, only garbage bytes that fail to parse")) +
		"\n-----END CERTIFICATE-----\n"
	corruptChain := certPEM + garbage

	put := func(body map[string]any) *httptest.ResponseRecorder {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	// Malformed chain: 400 AND zero bind probes (the upfront ordering).
	rec := put(map[string]any{"cert": corruptChain, "key": keySEC1PEM, "port": 8443})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT corrupt chain: %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "invalid certificate") {
		t.Errorf("PUT corrupt chain body = %q, want invalid-certificate 400", rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 0 {
		t.Errorf("PUT corrupt chain: %d bind probe(s) ran, want 0 (fullchainPEM must run UPFRONT, before the probe)", got)
	}

	// Control: a valid pair still probes once and installs (the
	// upfront move must not break the happy path).
	atomic.StoreInt32(&probes, 0)
	rec = put(map[string]any{"cert": certPEM, "key": keySEC1PEM, "port": 8443})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT valid pair: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Errorf("PUT valid pair: %d bind probe(s), want 1", got)
	}
}

// ---- consolidated from m14b_tls_ctx_linux_test.go ----

// m14b (linux): the TLS port save threads the request ctx — a cancelled
// ctx must fail the save (500) and leave the stored port alone; the live
// control saves. Needs newTLSTestServer (tls_race_test.go, //go:build
// linux) — split out of the untagged file so GOOS=windows vet stays
// green (same split as m16_tls_port_linux_test.go).

func TestM14bTLSPortSaveCancelledCtxFailsLoud(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	if err := srv.db.SetSetting("listener_https_port", "9299"); err != nil {
		t.Fatal(err)
	}
	putTLS := func(t *testing.T, body map[string]any, ctx context.Context) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if ctx != nil {
			req = req.WithContext(ctx)
		}
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	t.Run("cancelled-500-port-untouched", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rec := putTLS(t, map[string]any{"port": 8443}, ctx)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("port-only PUT with cancelled ctx: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		if got := srv.db.GetSetting("listener_https_port"); got != "9299" {
			t.Errorf("listener_https_port = %q after cancelled PUT; want the seeded 9299 — the save must not run on a hidden Background ctx", got)
		}
	})

	t.Run("live-200-port-saved", func(t *testing.T) {
		rec := putTLS(t, map[string]any{"port": 8443}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("live-ctx port PUT: %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if got := srv.db.GetSetting("listener_https_port"); got != "8443" {
			t.Errorf("listener_https_port = %q; want 8443", got)
		}
	})
}

// ---- consolidated from m16_tls_port_linux_test.go ----

// Linux-only: this pin needs newTLSTestServer (tls_race_test.go,
// //go:build linux) and the tlsTestBind/tlsSetListenerPort seams. It
// was split out of m16_settings_atomic_test.go (untagged) so the
// GOOS=windows vet gate type-checks the cross-platform M16 pins
// without tripping on the linux-only helper — the untagged file's
// imports no longer carry errors/os/path/filepath for this pin.

// TestM16TLSPortSaveFailureRollsBackPair pins M16 part 2: when the port
// save fails AFTER install() renamed the new pair into place, the pair
// goes back to its pre-install state — disk and DB must never diverge
// (the old shape 500'd with the new pair on disk and the old port in
// the DB, no restart to reconcile).
func TestM16TLSPortSaveFailureRollsBackPair(t *testing.T) {
	failPortSave := func(t *testing.T) {
		t.Helper()
		origSet := tlsSetListenerPort
		tlsSetListenerPort = func(ctx context.Context, db *store.Store, port int) error {
			return errors.New("simulated port save failure")
		}
		t.Cleanup(func() { tlsSetListenerPort = origSet })
	}
	putTLS := func(t *testing.T, srv *Server, body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	t.Run("first-install-removes-pair", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		dir := tlsDir(srv.db)
		failPortSave(t)
		cert, key, _ := makeTestCert(t, "ec")
		rec := putTLS(t, srv, map[string]any{"cert": cert, "key": key, "port": 8443})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing port save: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		// First install rolled back: NOTHING on disk.
		if _, err := os.Stat(filepath.Join(dir, "cert.pem")); !os.IsNotExist(err) {
			t.Errorf("cert.pem survived the rolled-back install (stat err = %v) — disk diverged from DB", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
			t.Errorf("key.pem survived the rolled-back install (stat err = %v) — a private key on disk for a failed request", err)
		}
		if got := srv.db.GetSetting("listener_https_port"); got == "8443" {
			t.Errorf("listener_https_port = %q — the port must not persist when the pair rolled back", got)
		}
	})

	t.Run("replace-restores-old-pair", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		dir := tlsDir(srv.db)
		oldCert, oldKey, _ := makeTestCert(t, "ec")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(oldCert), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(oldKey), 0o600); err != nil {
			t.Fatal(err)
		}
		failPortSave(t)
		newCert, newKey, _ := makeTestCert(t, "ec") // fresh generation — different bytes
		rec := putTLS(t, srv, map[string]any{"cert": newCert, "key": newKey, "port": 9443})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing port save: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		// The replace rolled back: the OLD pair bytes are back on disk.
		got, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
		if err != nil {
			t.Fatalf("read cert.pem after rollback: %v", err)
		}
		if string(got) != oldCert {
			t.Errorf("cert.pem on disk is NOT the pre-install pair after the rolled-back replace")
		}
		gotKey, err := os.ReadFile(filepath.Join(dir, "key.pem"))
		if err != nil {
			t.Fatalf("read key.pem after rollback: %v", err)
		}
		if string(gotKey) != oldKey {
			t.Errorf("key.pem on disk is NOT the pre-install pair after the rolled-back replace")
		}
		if got := srv.db.GetSetting("listener_https_port"); got == "9443" {
			t.Errorf("listener_https_port = %q — the port must not persist when the pair rolled back", got)
		}
	})
}

// ---- consolidated from tls_race_test.go ----

// newTLSTestServer builds a Server whose PULSEMON_DB (and therefore
// tlsDir) points at a fresh temp dir, with the restart side effects
// stubbed so the handlers' delayed `go requestRestart()` is inert.
func newTLSTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	db, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// M8: the inert re-exec stub below makes requestRestart report
	// restarted=true, and the restart goroutine then sets tlsRestarting
	// (package state) — which would leak into later tests' PUT/DELETE
	// (503). Clear any earlier leak up front; in cleanup, drain any
	// in-flight restart goroutine via tlsRestartFires (the 200ms fire
	// delay can outlive a fixed sleep under load — a fire landing after
	// the clear would poison the NEXT test's TLS mutation for up to
	// tlsRestartExpiry), then clear flag + dedupe flag.
	atomic.StoreInt32(&tlsRestartPending, 0)
	tlsSettingsMu.Lock()
	tlsRestarting = false
	tlsRestartingUntil = time.Time{}
	tlsSettingsMu.Unlock()
	setRestartFnsForTest(func() error { return nil }, func() {})
	origTestBind := tlsTestBind
	tlsTestBind = func(network, addr string) error { return nil }
	t.Cleanup(func() {
		tlsTestBind = origTestBind
		for i := 0; i < 200 && atomic.LoadInt32(&tlsRestartFires) > 0; i++ {
			time.Sleep(10 * time.Millisecond) // bounded drain: 2s max
		}
		// TryLock: a sabotaged/hung handler can park while HOLDING the
		// mutex (the response-write-under-lock shape) — a plain Lock
		// here would deadlock the test process. A skipped clear is
		// covered by the next test's up-front clear.
		if tlsSettingsMu.TryLock() {
			tlsRestarting = false
			tlsRestartingUntil = time.Time{}
			atomic.StoreInt32(&tlsRestartPending, 0)
			tlsSettingsMu.Unlock()
		}
	})
	return NewServer(db, NewProbeWorker(db)), tlsDir(db)
}

func tlsPut(srv *Server, t *testing.T, cert, key string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"cert": cert, "key": key})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	return rec.Code
}

func tlsPutWithPort(srv *Server, t *testing.T, cert, key string, port int) int {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"cert": cert, "key": key, "port": port})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	return rec.Code
}

func tlsDelete(srv *Server, t *testing.T) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil)
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsDelete(rec, req)
	return rec.Code
}

// TestTLSConcurrentInstallAndRemoveStayConsistent is the F15 regression:
// concurrent POST/DELETE /api/settings/tls were unsynchronized — a
// DELETE's os.Remove interleaved with a PUT's renames left a mismatched
// or half-installed pair on disk (certFatal at the next boot). The
// deterministic round stops the install between the key and cert
// renames (tlsInstallBetweenRenames barrier) and runs a DELETE in that
// window: without the mutex the DELETE proceeds and the resumed install
// leaves exactly ONE of cert.pem/key.pem behind; with the mutex the
// DELETE blocks until the install is atomic and complete. Randomized
// rounds add coverage for other interleavings.
func TestTLSConcurrentInstallAndRemoveStayConsistent(t *testing.T) {
	srv, tlsDirPath := newTLSTestServer(t)
	certA, keyA, _ := makeTestCert(t, "rsa")
	certB, keyB, _ := makeTestCert(t, "ec")

	certName, keyName := filepath.Join(tlsDirPath, "cert.pem"), filepath.Join(tlsDirPath, "key.pem")
	assertConsistent := func(round string) {
		t.Helper()
		certOnDisk, certErr := os.ReadFile(certName)
		keyOnDisk, keyErr := os.ReadFile(keyName)
		switch {
		case certErr == nil && keyErr == nil:
			if _, err := tls.X509KeyPair(certOnDisk, keyOnDisk); err != nil {
				t.Fatalf("%s: mismatched pair on disk (certA+keyB would certFatal at boot): %v", round, err)
			}
		case (certErr == nil) != (keyErr == nil):
			t.Fatalf("%s: exactly one of cert.pem/key.pem present (cert: %v, key: %v)", round, certErr, keyErr)
		}
	}

	if code := tlsPut(srv, t, certA, keyA); code != http.StatusOK {
		t.Fatalf("seed PUT: status %d", code)
	}

	// Deterministic interleave: pause the install between the two
	// renames, run a DELETE in that window, resume.
	//
	// Locked code: the DELETE blocks on tlsSettingsMu until the install
	// finishes and releases it, so it always removes the COMPLETE pair →
	// both files absent. Unlocked code: the DELETE's two non-atomic
	// removes (cert then key) straddle the resumed cert rename → exactly
	// ONE of cert.pem/key.pem is left behind.
	keySwapped, proceed := make(chan struct{}), make(chan struct{})
	origBetween := tlsInstallBetweenRenames
	tlsInstallBetweenRenames = func() {
		close(keySwapped)
		<-proceed
	}
	t.Cleanup(func() { tlsInstallBetweenRenames = origBetween })
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); tlsPut(srv, t, certB, keyB) }()
	<-keySwapped // keyB is on disk, certB is not — the window is open
	go func() { defer wg.Done(); tlsDelete(srv, t) }()
	// Consume the window before resuming the install. Unlocked code: the
	// DELETE runs its cert-removal DURING the window, so cert.pem
	// disappears and the poll breaks fast. Locked code: the DELETE is
	// blocked on tlsSettingsMu, cert.pem stays, and the poll times out.
	// Either way, close(proceed) only fires AFTER the DELETE has (unlocked)
	// or has not (locked) removed the cert — making the outcome
	// deterministic per build.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, e := os.Stat(certName); e != nil {
			break // unlocked: the DELETE removed cert.pem in the window
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(proceed) // resume the install (or let the blocked DELETE finish)
	wg.Wait()
	assertConsistent("deterministic round")
	// The barrier is single-shot (close of closed channel on a second
	// install): restore before the randomized rounds.
	tlsInstallBetweenRenames = origBetween

	// Randomized rounds: race a re-install against a removal.
	for round := 0; round < 15; round++ {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); tlsPut(srv, t, certB, keyB) }()
		go func() { defer wg.Done(); tlsDelete(srv, t) }()
		wg.Wait()
		assertConsistent(fmt.Sprintf("round %d", round))
	}
}

// openFileLinks returns the target of every open fd of this process
// (Linux /proc/self/fd) — used to observe "file is still open" from the
// remove interceptor.
func openFileLinks() map[string]bool {
	links := make(map[string]bool)
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return links
	}
	for _, e := range entries {
		if link, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil {
			links[link] = true
		}
	}
	return links
}

// TestTLSInstallFailureClosesTempBeforeRemove is the F15 Windows
// temp-key-leak regression: the install-failure cleanup would call
// os.Remove while the temp files were still open (deferred Close) — on
// Windows that Remove is a sharing violation and the .key.pem.tmp
// residue (PRIVATE KEY material) is left on disk. The creator is
// injected to return a read-only file (so the install's Write fails,
// driving the cleanup path), and the remover records whether the file
// is still open when it is removed.
func TestTLSInstallFailureClosesTempBeforeRemove(t *testing.T) {
	srv, tlsDirPath := newTLSTestServer(t)

	origCreateTemp, origRemoveTemp := tlsCreateTemp, tlsRemoveTemp
	var mu sync.Mutex
	var violations []string
	tlsCreateTemp = func(dir, pattern string) (*os.File, error) {
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		name := f.Name()
		f.Close()
		// Read-only: the install's Write fails, so the cleanup path
		// runs with the file handle still open (the Windows failure
		// mode).
		return os.OpenFile(name, os.O_RDONLY, 0)
	}
	tlsRemoveTemp = func(name string) error {
		mu.Lock()
		if openFileLinks()[name] {
			violations = append(violations, name)
		}
		mu.Unlock()
		return os.Remove(name)
	}
	t.Cleanup(func() { tlsCreateTemp, tlsRemoveTemp = origCreateTemp, origRemoveTemp })

	cert, key, _ := makeTestCert(t, "rsa")
	if code := tlsPut(srv, t, cert, key); code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from failing install, got %d", code)
	}

	if len(violations) > 0 {
		t.Fatalf("temp file(s) removed while still open: %v — on Windows this is a sharing violation and the residue is left on disk", violations)
	}
	entries, err := os.ReadDir(tlsDirPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp residue left in tls dir: %s", e.Name())
		}
	}
}

// TestAuthUserHardensDataDirBeforeFirstBoot is the F15 umask-bypass
// regression: runAuthUser opened the store before runServer's
// ensureDataDir ran, skipping the umask(0o077) + file-tightening pass —
// `pulsemon auth-user add` before first boot (or while the service is
// stopped) created 0644 world-readable pulsemon.db/-wal/-shm holding
// bcrypt hashes and webhook/SMTP secrets on multi-user Linux hosts.
func TestAuthUserHardensDataDirBeforeFirstBoot(t *testing.T) {
	// Simulate a typical interactive umask; restore it after (the fix
	// sets the process umask to 0o077).
	prev := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(prev) })

	dbPath := filepath.Join(t.TempDir(), "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)

	if rc := dispatch([]string{"pulsemon", "auth-user", "add", "umaskpin", "secret-umask-1"}); rc != dExit0 {
		t.Fatalf("auth-user add rc=%v, want dExit0", rc)
	}
	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("pulsemon.db mode = %o, want 0600 (a world-readable secret store)", got)
	}
}

// makeExpiredCertPEM generates a self-signed RSA pair whose validity
// window is entirely in the past (the expiry pin input).
func makeExpiredCertPEM(t *testing.T) (string, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "expired.pulsemon"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return certPEM, keyPEM
}

// TestTLSUploadExpiredCertRejected is the expiry pin:
// tlsValidatePair parsed the cert and matched the key but never checked
// NotAfter, so an already-expired pair was installed, the process
// restarted, and every TLS client failed the handshake while the
// dashboard showed a confident cert_expiry in the past.
func TestTLSUploadExpiredCertRejected(t *testing.T) {
	certPEM, keyPEM := makeExpiredCertPEM(t)

	if _, err := tlsValidatePair(certPEM, keyPEM); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired cert accepted (err=%v), want an 'expired' rejection", err)
	}

	srv, tlsDirPath := newTLSTestServer(t)
	if code := tlsPutWithPort(srv, t, certPEM, keyPEM, 8443); code != http.StatusBadRequest {
		t.Fatalf("expired-cert PUT = %d, want 400", code)
	}
	for _, n := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(tlsDirPath, n)); err == nil {
			t.Errorf("%s written for an expired cert", n)
		}
	}
	if p := srv.db.GetSetting("listener_https_port"); p != "" {
		t.Errorf("listener_https_port = %q, want unset", p)
	}
}

// TestTLSUploadEnvSourceConflict is the env-guard pin: DELETE
// refused to clobber an env-provided pair (409), but PUT had no such
// guard — it wrote an UNUSED key to disk and restarted the process
// while PULSEMON_CERT kept winning at boot.
func TestTLSUploadEnvSourceConflict(t *testing.T) {
	srv, tlsDirPath := newTLSTestServer(t)
	t.Setenv("PULSEMON_CERT", filepath.Join(t.TempDir(), "env-cert.pem"))
	t.Setenv("PULSEMON_KEY", filepath.Join(t.TempDir(), "env-key.pem"))

	cert, key, _ := makeTestCert(t, "rsa")
	if code := tlsPutWithPort(srv, t, cert, key, 8443); code != http.StatusConflict {
		t.Fatalf("env-source PUT = %d, want 409", code)
	}
	for _, n := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(tlsDirPath, n)); err == nil {
			t.Errorf("%s written while the env source is active", n)
		}
	}
	if p := srv.db.GetSetting("listener_https_port"); p != "" {
		t.Errorf("listener_https_port = %q, want unset", p)
	}
}

// TestTLSUploadUnprivilegedPortRejected pins the pre-flight port check:
// the default port 443 pre-filled in Settings is unbindable on
// unprivileged installs (Docker USER 1000:1000 cap_drop ALL, install.sh
// systemd user unit) — skipping the pre-flight check, the PUT would write
// the pair, store 443, and
// restart into a `bind: permission denied` crash loop. The probe must
// refuse BEFORE any file is written, for EACCES and EADDRINUSE alike.
func TestTLSUploadUnprivilegedPortRejected(t *testing.T) {
	simulate := func(cause error, wantSubstr string) {
		t.Helper()
		srv, tlsDirPath := newTLSTestServer(t)
		orig := tlsTestBind
		tlsTestBind = func(network, addr string) error {
			return &net.OpError{Op: "listen", Net: "tcp", Err: &os.SyscallError{Syscall: "bind", Err: cause}}
		}
		t.Cleanup(func() { tlsTestBind = orig })

		cert, key, _ := makeTestCert(t, "rsa")
		body, _ := json.Marshal(map[string]any{"cert": cert, "key": key, "port": 443})
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(body)))
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("unbindable-port PUT (cause=%v) = %d, want 409", cause, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), wantSubstr) {
			t.Errorf("response %q does not explain the cause (%q)", rec.Body.String(), wantSubstr)
		}
		for _, n := range []string{"cert.pem", "key.pem"} {
			if _, err := os.Stat(filepath.Join(tlsDirPath, n)); err == nil {
				t.Errorf("%s written despite the unbindable port", n)
			}
		}
		if p := srv.db.GetSetting("listener_https_port"); p != "" {
			t.Errorf("listener_https_port = %q, want unset", p)
		}
	}
	simulate(syscall.EACCES, "CAP_NET_BIND_SERVICE")
	simulate(syscall.EADDRINUSE, "already in use")
}

// TestTLSUploadPreflightSkipsLivePort is the positive control for the
// Pre-flight: when the process already serves HTTPS on the
// target port, the probe must NOT run (it would report EADDRINUSE by
// us and refuse a legitimate same-port re-upload).
func TestTLSUploadPreflightSkipsLivePort(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	certA, keyA, _ := makeTestCert(t, "rsa")
	if code := tlsPutWithPort(srv, t, certA, keyA, 8443); code != http.StatusOK {
		t.Fatalf("seed PUT: %d", code)
	}

	orig := tlsTestBind
	probed := 0
	tlsTestBind = func(network, addr string) error { probed++; return nil }
	t.Cleanup(func() { tlsTestBind = orig })

	certB, keyB, _ := makeTestCert(t, "ec")
	if code := tlsPutWithPort(srv, t, certB, keyB, 8443); code != http.StatusOK {
		t.Fatalf("same-port re-upload = %d, want 200", code)
	}
	if probed != 0 {
		t.Fatalf("preflight probed the port the process already serves (probes=%d)", probed)
	}
}

// TestTLSUploadPortOnlyChangePreflights pins that a PORT-ONLY change
// (no pair in the body) is pre-flighted too when TLS is active: the
// restart binds the new port, so an unbindable one must be refused
// before the setting is persisted.
func TestTLSUploadPortOnlyChangePreflights(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	cert, key, _ := makeTestCert(t, "rsa")
	if code := tlsPutWithPort(srv, t, cert, key, 8443); code != http.StatusOK {
		t.Fatalf("seed PUT: %d", code)
	}

	orig := tlsTestBind
	tlsTestBind = func(network, addr string) error {
		return &net.OpError{Op: "listen", Net: "tcp", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EACCES}}
	}
	t.Cleanup(func() { tlsTestBind = orig })

	body, _ := json.Marshal(map[string]any{"port": 443})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("port-only change to an unbindable port = %d, want 409", rec.Code)
	}
	if p := srv.db.GetSetting("listener_https_port"); p != "8443" {
		t.Errorf("listener_https_port = %q, want 8443 (unchanged)", p)
	}
}

// TestTLSUploadCertOnlyReprobesEffectivePort pins M15: the in-lock
// re-probe covered only the port-only-raced-cert case; the symmetric
// race slipped through — a cert-only PUT pre-probes the OLD port, a
// concurrent port-only PUT (no cert yet: probe skipped) moves the
// stored port to an unbindable :443, and the cert-only PUT then
// installed + restarted onto :443 unprobed (boot crash loop on
// unprivileged installs). The re-probe now compares the pre-flight's
// port against the EFFECTIVE port re-read under the lock.
// History: docs/DECISIONS.md -> m15-tls-effport-reprobe.
func TestTLSUploadCertOnlyReprobesEffectivePort(t *testing.T) {
	// Race case: the concurrent PUT's port commit lands in the
	// pre-lock→lock window (tlsPreLockSeam).
	srv, tlsDirPath := newTLSTestServer(t)
	if err := srv.db.SetSetting("listener_https_port", "9443"); err != nil {
		t.Fatal(err)
	}
	orig := tlsTestBind
	tlsTestBind = func(network, addr string) error {
		if strings.HasSuffix(addr, ":443") {
			return &net.OpError{Op: "listen", Net: "tcp", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EACCES}}
		}
		return nil
	}
	t.Cleanup(func() { tlsTestBind = orig })
	oldSeam := tlsPreLockSeam
	tlsPreLockSeam = func(s *Server) {
		if err := s.db.SetSetting("listener_https_port", "443"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { tlsPreLockSeam = oldSeam })

	cert, key, _ := makeTestCert(t, "rsa")
	body, _ := json.Marshal(map[string]any{"cert": cert, "key": key})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cert-only PUT with a concurrent port move to :443 = %d, want 409", rec.Code)
	}
	for _, n := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(tlsDirPath, n)); err == nil {
			t.Errorf("%s written despite the unbindable effective port", n)
		}
	}
	tlsPreLockSeam = oldSeam // the control must run without the race seam

	// Control: no concurrent move — the pre-flight's same-port result
	// stands, the install proceeds, and the in-lock re-probe stays silent.
	srv2, _ := newTLSTestServer(t)
	if err := srv2.db.SetSetting("listener_https_port", "9443"); err != nil {
		t.Fatal(err)
	}
	probed := 0
	orig2 := tlsTestBind
	tlsTestBind = func(network, addr string) error { probed++; return nil }
	t.Cleanup(func() { tlsTestBind = orig2 })
	certB, keyB, _ := makeTestCert(t, "ec")
	bodyB, _ := json.Marshal(map[string]any{"cert": certB, "key": keyB})
	reqB := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(bodyB)))
	recB := httptest.NewRecorder()
	srv2.handleTLSSettingsPut(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("cert-only PUT, no concurrent move = %d, want 200", recB.Code)
	}
	if probed != 1 {
		t.Errorf("probes = %d, want 1 (pre-flight only — the in-lock re-probe must stay silent on a same-port clean probe)", probed)
	}
}

// ---- consolidated from tls_restart_expiry_linux_test.go ----

// R1-followup2 concern-4 pins: the tlsRestarting flag is TIME-BOUND.
// The systemd path reports restarted=true as soon as the DETACHED
// helper starts; if the helper's `systemctl restart` then fails, the
// process is never replaced — a bare flag would 503 every TLS mutation
// forever (until a manual restart). The deadline layer: the flag
// expires tlsRestartExpiry after it was set, and an expired flag clears
// + re-arms the dedupe gate instead of 503-ing. A FRESH flag still
// blocks (the expiry must not over-correct and let mutations rename
// files under a genuine restart).

func TestTLSRestartingFlagExpiresAndReArms(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{restarted: true}
	}
	t.Cleanup(func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	})

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// PUT#1 installs the pair and schedules the restart; the goroutine
	// fires and marks the flag in flight WITH a fresh deadline.
	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusOK {
		t.Fatalf("PUT#1: %d, want 200", code)
	}
	waitForRestartCalls(t, &calls, 1)
	time.Sleep(50 * time.Millisecond) // the fire→flag-set gap

	tlsSettingsMu.Lock()
	inFlight := tlsRestarting
	freshUntil := tlsRestartingUntil
	tlsSettingsMu.Unlock()
	if !inFlight {
		t.Fatal("tlsRestarting not set after a restarted=true fire")
	}
	if !time.Now().Before(freshUntil) {
		t.Fatalf("tlsRestartingUntil = %v (now %v); want a FRESH deadline — the goroutine must stamp one when it sets the flag, or the flag reads as expired immediately", freshUntil, time.Now())
	}

	// The helper's restart FAILED: the process was never replaced.
	// Past the deadline the flag is stale — backdate it (the 60s window
	// is production cadence; tests simulate expiry, they do not wait).
	tlsSettingsMu.Lock()
	tlsRestartingUntil = time.Now().Add(-time.Second)
	tlsSettingsMu.Unlock()

	// PUT#2 must NOT 503: the stale flag clears and the mutation
	// proceeds (R1-followup2 concern 4).
	if code := tlsPutPortOnly(t, srv, 8445).Code; code != http.StatusOK {
		t.Fatalf("PUT#2 after the restart flag expired: %d, want 200 — a FAILED detached restart must not 503 the endpoint forever", code)
	}
	// ... and its restart must actually SCHEDULE: the gate re-armed the
	// dedupe flag, so the second schedule's CAS succeeds (a stale
	// pending=1 would silently drop it — m3's re-arm contract, extended
	// to the expiry path).
	waitForRestartCalls(t, &calls, 2)
	if got := atomic.LoadInt32(&calls); got < 2 {
		t.Errorf("tlsRestartFn calls = %d after the expired-flag PUT; want >= 2 — the expiry re-arm must let the next restart schedule", got)
	}
	// Let the second goroutine run to completion BEFORE the deferred
	// restore puts the real requestRestart back.
	time.Sleep(300 * time.Millisecond)
}

func TestTLSRestartingFreshFlagStillBlocks(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	t.Cleanup(func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	})

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// A restart genuinely in flight: fresh flag + future deadline.
	tlsSettingsMu.Lock()
	tlsRestarting = true
	tlsRestartingUntil = time.Now().Add(time.Minute)
	tlsSettingsMu.Unlock()

	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusServiceUnavailable {
		t.Errorf("PUT with a fresh in-flight flag: %d, want 503 (the expiry must not over-correct into never blocking)", code)
	}
	if code := tlsDelete(srv, t); code != http.StatusServiceUnavailable {
		t.Errorf("DELETE with a fresh in-flight flag: %d, want 503", code)
	}
	// The flag stays set until its deadline (no premature clearing).
	tlsSettingsMu.Lock()
	stillSet := tlsRestarting
	tlsSettingsMu.Unlock()
	if !stillSet {
		t.Error("tlsRestarting cleared while fresh; want it held until the deadline")
	}
}

// ---- consolidated from tls_restart_lock_test.go ----

// M8 regression pins: the TLS restart lock scope.
//  1. tlsRestarting (set when a restart is genuinely underway) makes
//     concurrent TLS mutations fail with 503 instead of renaming files
//     under the restart;
//  2. tlsSettingsMu is held ACROSS tlsRestartFn() — a mutation that
//     starts while the restart call is underway cannot interleave its
//     renames with the restart (the mid-rename mismatched-pair race);
//  3. the response WRITE (respondWithJSON + Flush) happens OUTSIDE the
//     mutex — a slow client's flush must not block a concurrent TLS
//     mutation (client network I/O used to hold the lock).

func TestTLSRestartingFlagBlocksConcurrentMutation(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsSettingsMu.Unlock()
	}()

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// Mark a restart in flight, exactly as the restart goroutine does
	// after tlsRestartFn reports restarted=true — flag AND fresh
	// deadline (the R1-followup2 concern-4 deadline layer: a flag
	// without a future deadline reads as expired and stops blocking).
	tlsSettingsMu.Lock()
	tlsRestarting = true
	tlsRestartingUntil = time.Now().Add(time.Minute)
	tlsSettingsMu.Unlock()

	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusServiceUnavailable {
		t.Errorf("PUT during restart-in-flight: %d, want 503 (a mutation must not rename files under a restart)", code)
	}
	if code := tlsDelete(srv, t); code != http.StatusServiceUnavailable {
		t.Errorf("DELETE during restart-in-flight: %d, want 503", code)
	}

	// The restart completes (flag cleared): mutations work again.
	tlsSettingsMu.Lock()
	tlsRestarting = false
	tlsRestartingUntil = time.Time{}
	tlsSettingsMu.Unlock()
	if code := tlsPutPortOnly(t, srv, 8445).Code; code != http.StatusOK {
		t.Errorf("PUT after restart completed: %d, want 200", code)
	}
	// Let the scheduled restart goroutine run to completion BEFORE the
	// deferred restore puts the real requestRestart back (a goroutine
	// firing after restore would restart the test process).
	waitForRestartCalls(t, &calls, 1)
	time.Sleep(300 * time.Millisecond)
}

func TestTLSRestartHoldsLockAcrossRestartCall(t *testing.T) {
	oldFn := tlsRestartFn
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	tlsRestartFn = func() restartOutcome {
		close(started)
		<-release
		return restartOutcome{restarted: true}
	}
	defer func() {
		unblock()
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsSettingsMu.Unlock()
	}()
	atomic.StoreInt32(&tlsRestartPending, 0)

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// PUT#1 schedules the restart (pair installed → willRestart).
	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusOK {
		t.Fatalf("PUT#1: %d, want 200", code)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("restart goroutine never reached tlsRestartFn")
	}

	// DELETE#1 starts while the restart call is underway: it must BLOCK
	// on tlsSettingsMu (the lock is held across the call), then — after
	// the restart marks itself in flight — fail with 503.
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil)
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsDelete(rec, req)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("DELETE#1 completed with %d while the restart call was underway — tlsSettingsMu is NOT held across tlsRestartFn (mid-rename mismatched-pair race is back)", code)
	case <-time.After(150 * time.Millisecond):
		// still blocked on the mutex — correct.
	}

	unblock() // the restart call returns restarted=true → tlsRestarting → unlock
	select {
	case code := <-done:
		if code != http.StatusServiceUnavailable {
			t.Errorf("DELETE#1 after restart-in-flight: %d, want 503", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DELETE#1 never completed after the restart call returned")
	}
}

// blockingWR blocks its first Flush until the gate closes — standing in
// for a slow client whose write the handler must not hold the mutex for.
type blockingWR struct {
	http.ResponseWriter
	flushStarted chan struct{}
	gate         chan struct{}
	once         sync.Once
}

func (b *blockingWR) Flush() {
	b.once.Do(func() { close(b.flushStarted) })
	<-b.gate
	if rw, ok := b.ResponseWriter.(http.Flusher); ok {
		rw.Flush()
	}
}

func TestTLSResponseWriteOutsideLock(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	bf := &blockingWR{
		ResponseWriter: httptest.NewRecorder(),
		flushStarted:   make(chan struct{}),
		gate:           make(chan struct{}),
	}
	done1 := make(chan int, 1)
	go func() {
		body, _ := json.Marshal(map[string]any{"port": 8444})
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		srv.handleTLSSettingsPut(bf, req)
		done1 <- bf.ResponseWriter.(*httptest.ResponseRecorder).Code
	}()
	select {
	case <-bf.flushStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#1 never reached Flush")
	}

	// PUT#2 must complete while PUT#1's flush is still blocked: the
	// response write no longer holds tlsSettingsMu. (With the old
	// shape — respondWithJSON+Flush under the lock — PUT#2 would block
	// on the mutex and this select would time out.)
	done2 := make(chan int, 1)
	go func() {
		done2 <- tlsPutPortOnly(t, srv, 8445).Code
	}()
	select {
	case code := <-done2:
		if code != http.StatusOK {
			t.Errorf("PUT#2 during PUT#1's blocked flush: %d, want 200", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#2 blocked while PUT#1's response flush was in progress — the response write still holds tlsSettingsMu (M8 regression)")
	}

	close(bf.gate) // let PUT#1 finish
	select {
	case <-done1:
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#1 never completed after the gate opened")
	}
	// Let both scheduled restart goroutines run before the deferred
	// restore puts the real requestRestart back.
	waitForRestartCalls(t, &calls, 2)
	time.Sleep(300 * time.Millisecond)
}

// ---- consolidated from tls_restart_state_test.go ----

// m3 regression pins: the TLS restart state machine.
//  1. a restart that did NOT happen must re-arm the dedupe flag, or every
//     later TLS change is silently dropped until the process dies;
//  2. the PUT response's "restarting" must match whether a restart is
//     actually scheduled (a plain-HTTP port-only change restarts nothing);
//  3. the restart decision must run on the listener config re-read INSIDE
//     tlsSettingsMu — a DELETE completing between the pre-lock load and
//     the decision must not leave the decision on a stale certPath.

// installTestPair places a valid pair directly on disk (the same pattern
// tls_atomic_install_test.go uses) — no handler, no restart scheduled, so
// the restart call count stays attributable to the request under test.
func installTestPair(t *testing.T, srv *Server, port string) {
	t.Helper()
	dir := tlsDir(srv.db)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, _ := makeTestCert(t, "ec")
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.SetSetting("listener_https_port", port); err != nil {
		t.Fatal(err)
	}
}

// tlsPutPortOnly issues a port-only PUT and returns the recorder — the body
// carries the "restarting" flag under test.
func tlsPutPortOnly(t *testing.T, srv *Server, port int) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"port": port})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	return rec
}

func waitForRestartCalls(t *testing.T, calls *int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(calls) < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTLSRestartFailedReArms pins m3 #1: when tlsRestartFn reports the
// restart did NOT happen (systemd helper failed to start, re-exec failed),
// the dedupe flag must re-arm — otherwise every later TLS change is
// silently dropped until the process dies. A restart that DID happen must
// not re-arm (the process is being replaced; a duplicate schedule is what
// the flag exists to prevent).
func TestTLSRestartFailedReArms(t *testing.T) {
	oldFn := tlsRestartFn
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		// M8 added tlsRestarting: the "successful restart" arm below
		// leaves it set (the process is being replaced), and later
		// tests' PUT/DELETE would 503 on it. Clear it (and its
		// R1-followup2 deadline) with the lock.
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	}()

	t.Run("failed restart re-arms", func(t *testing.T) {
		atomic.StoreInt32(&tlsRestartPending, 0)
		var calls int32
		tlsRestartFn = func() restartOutcome {
			atomic.AddInt32(&calls, 1)
			return restartOutcome{} // restarted=false: the process lives on
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 1)
		if f := atomic.LoadInt32(&tlsRestartPending); f != 0 {
			t.Fatalf("tlsRestartPending = %d after a FAILED restart, want 0 — a wedged flag silently drops every later TLS change", f)
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 2)
		if n := atomic.LoadInt32(&calls); n != 2 {
			t.Fatalf("restart calls = %d, want 2 — a re-armed flag must let the next TLS change schedule", n)
		}
	})

	t.Run("successful restart does not re-arm", func(t *testing.T) {
		atomic.StoreInt32(&tlsRestartPending, 0)
		var calls int32
		tlsRestartFn = func() restartOutcome {
			atomic.AddInt32(&calls, 1)
			return restartOutcome{restarted: true}
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 1)
		time.Sleep(300 * time.Millisecond)
		scheduleTLSRestart() // still deduplicated: the flag stays 1
		time.Sleep(300 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Fatalf("restart calls = %d, want 1 — a successful restart must not re-arm the dedupe flag", n)
		}
	})
}

// TestTLSRestartingFlagConsistency pins m3 #2: the PUT response's
// "restarting" must report whether a restart will actually be scheduled. A
// port-only change on a plain-HTTP listener (no pair installed, none in the
// body) touches no active listener — no restart is scheduled — yet the old
// response reported autoRestarts() unconditionally, telling the client the
// process was restarting when it never would.
func TestTLSRestartingFlagConsistency(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	t.Run("plain-HTTP port-only: no restart reported, none scheduled", func(t *testing.T) {
		srv, _ := newTLSTestServer(t) // helper stubs tlsTestBind to nil
		atomic.StoreInt32(&tlsRestartPending, 0)
		atomic.StoreInt32(&calls, 0)

		rec := tlsPutPortOnly(t, srv, 8443)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if b, _ := resp["restarting"].(bool); b {
			t.Errorf("restarting = true for a port-only change with no pair installed and none requested — nothing restarts, the response must not claim it")
		}
		time.Sleep(400 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 0 {
			t.Errorf("restart calls = %d, want 0 — a plain-HTTP port-only change must not schedule a restart", n)
		}
	})

	t.Run("installed pair, port change: restart reported and scheduled", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		installTestPair(t, srv, "8443")
		atomic.StoreInt32(&tlsRestartPending, 0)
		atomic.StoreInt32(&calls, 0)

		rec := tlsPutPortOnly(t, srv, 9443)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		want := autoRestarts() // a pair is involved: restart where available
		if b, _ := resp["restarting"].(bool); b != want {
			t.Errorf("restarting = %v, want %v (pair installed, port moved)", b, want)
		}
		time.Sleep(400 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Errorf("restart calls = %d, want 1 — an existing pair whose port moved must schedule a restart", n)
		}
	})
}

// TestTLSPutUsesFreshCfgInsideLock pins m3 #3: the restart decision must
// run on the listener config re-read INSIDE tlsSettingsMu. A DELETE that
// completes between the PUT's pre-lock config load and the decision must
// not leave the PUT scheduling a restart for a pair that no longer exists
// (and reporting restarting=true for it).
func TestTLSPutUsesFreshCfgInsideLock(t *testing.T) {
	oldFn := tlsRestartFn
	oldBind := tlsTestBind
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		tlsTestBind = oldBind
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")
	atomic.StoreInt32(&tlsRestartPending, 0)

	// The DELETE lands inside the PUT's preflight bind probe — i.e. after
	// the pre-lock config load, before the in-lock decision. Wait for the
	// DELETE's OWN restart to fire and re-arm the flag, so a (buggy) PUT
	// schedule would not be swallowed by the dedupe guard.
	tlsTestBind = func(network, addr string) error {
		if code := tlsDelete(srv, t); code != http.StatusOK {
			t.Errorf("concurrent DELETE = %d, want 200", code)
		}
		waitForRestartCalls(t, &calls, 1)
		atomic.StoreInt32(&tlsRestartPending, 0)
		return nil
	}

	rec := tlsPutPortOnly(t, srv, 9443)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if b, _ := resp["restarting"].(bool); b {
		t.Errorf("restarting = true for a port-only PUT whose pair was deleted before the decision — the stale certPath reported a restart that will not happen")
	}
	time.Sleep(400 * time.Millisecond)
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (the DELETE's own restart only) — the PUT must not schedule on the stale config", n)
	}
}

// ---- consolidated from m14_live_listener_probe_linux_test.go ----

func TestTLSPutSkipsProbeOnLiveListenerPort(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1")

	// A real listener occupying the "live" port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	liveAddr := ln.Addr().String()
	_, livePortStr, _ := net.SplitHostPort(liveAddr)
	livePort, err := strconv.Atoi(livePortStr)
	if err != nil {
		t.Fatal(err)
	}

	var probes int32
	tlsTestBind = func(network, addr string) error {
		atomic.AddInt32(&probes, 1)
		if addr == httpsAddrFor(livePort) {
			return syscall.EACCES // pre-fix: probing our own live port rejects
		}
		return nil
	}

	old, _ := boundListenerAddr.Load().(string)
	boundListenerAddr.Store(liveAddr)
	t.Cleanup(func() { boundListenerAddr.Store(old) }) // "" restores the pre-first-bind shape

	certPEM, keyPEM, _ := m14aECFixture(t)
	put := func(port int) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"cert": certPEM, "key": keyPEM, "port": port})
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	// Same port as the live listener: the restart REPLACES the socket —
	// no probe, install succeeds.
	atomic.StoreInt32(&probes, 0)
	if rec := put(livePort); rec.Code != http.StatusOK {
		t.Fatalf("PUT cert on live listener port: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 0 {
		t.Fatalf("PUT cert on live listener port: %d probe(s) ran, want 0 (restart replaces the listener)", got)
	}

	// Control: a DIFFERENT port still probes (the skip must not disable
	// the probe for real conflicts).
	atomic.StoreInt32(&probes, 0)
	otherPort := livePort + 1
	if rec := put(otherPort); rec.Code != http.StatusOK {
		t.Fatalf("PUT cert on other port: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Fatalf("PUT cert on other port: %d probe(s), want 1 (probe must still fire for non-live ports)", got)
	}
}

// ---- consolidated from tls_rename_linux_test.go ----
func TestTLSCertRenameFailureOnlyRollsBackKey(t *testing.T) {
	srv, dir := newTLSTestServer(t)
	oldCert, oldKey, _ := makeTestCert(t, "ec")
	newCert, newKey, _ := makeTestCert(t, "ec")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte(oldCert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(oldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Unix(1_600_000_000, 0)
	if err := os.Chtimes(certPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	originalRename := tlsCertRename
	failed := false
	tlsCertRename = func(from, to string) error {
		if to == certPath && !failed {
			failed = true
			return errors.New("simulated cert rename failure")
		}
		return originalRename(from, to)
	}
	t.Cleanup(func() { tlsCertRename = originalRename })

	if code := tlsPut(srv, t, newCert, newKey); code != 500 {
		t.Fatalf("PUT after cert rename failure = %d, want 500", code)
	}
	if !failed {
		t.Fatal("cert rename failure seam was not exercised")
	}
	gotCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != oldCert {
		t.Fatal("cert.pem bytes changed after the cert rename failure")
	}
	info, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Errorf("cert.pem was rewritten during key-only rollback: mtime = %v, want %v", info.ModTime(), oldTime)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotKey) != oldKey {
		t.Error("key.pem was not restored to its pre-install bytes")
	}
}
