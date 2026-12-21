package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"pulsemon/internal/store"
)

// TLS certificate/key management from the dashboard (Settings → TLS).
//
// Uploads are validated IN MEMORY before anything touches disk: the
// cert must parse, the key must parse, and the key's public key must
// match the cert's. A mismatched or corrupt pair is rejected with 400
// and the running listener is left completely alone. Only a verified
// pair is written to <data>/tls/, the port setting updated, and a
// restart requested.

// tlsInfo is the GET /api/settings "tls" field.
type tlsInfo struct {
	Enabled  bool   `json:"enabled"`
	Source   string `json:"source"` // "env" | "dashboard" | ""
	Port     int    `json:"port"`
	Subject  string `json:"subject,omitempty"`
	Expiry   string `json:"expiry,omitempty"`
	HTTPAddr string `json:"http_addr"` // what the HTTP listener uses
}

// tlsPayload computes the TLS status for the settings payload. It reads
// the files (if present) so the dashboard can show subject/expiry even
// though the running listener was started before the last upload. The
// parse is memoized on (path, mtime, size) — see tlsCertCached — so a
// settings GET on the 5s cycle doesn't re-read and re-parse the cert
// file every time
func (s *Server) tlsPayload() tlsInfo {
	return s.tlsPayloadCtx(context.Background())
}

// tlsPayloadCtx is tlsPayload on the caller's context: the listener-port
// read goes through loadListenerCfgCtx/GetSettingCtx, so the settings
// PUT/DELETE responses do not read on a hidden Background context (the
// Store context rule).
func (s *Server) tlsPayloadCtx(ctx context.Context) tlsInfo {
	return s.tlsPayloadFrom(loadListenerCfgCtx(ctx, s.db))
}

// tlsPayloadFrom is the db-read-free core of tlsPayload: it takes an
// already-loaded listenerCfg so a settings GET can reuse its single
// snapshot.
func (s *Server) tlsPayloadFrom(c listenerCfg) tlsInfo {
	info := tlsInfo{Port: c.httpsPort, HTTPAddr: listenAddr()}
	if c.certPath != "" {
		info.Enabled = true
		info.Source = c.source
		if cert, ok := s.tlsCertCached(c.certPath); ok {
			// SAN-only certs have no CN — fall back to the first SAN
			// (DNS name, then IP) so the dashboard shows a subject.
			subj := cert.Subject.CommonName
			if subj == "" && len(cert.DNSNames) > 0 {
				subj = cert.DNSNames[0]
			}
			if subj == "" && len(cert.IPAddresses) > 0 {
				subj = cert.IPAddresses[0].String()
			}
			info.Subject = subj
			info.Expiry = cert.NotAfter.Format("2006-01-02")
		}
	}
	return info
}

// tlsCertMemo caches the parsed cert for tlsPayload, keyed on
// (path, mtime, size). Zero value = empty cache.
type tlsCertMemo struct {
	mu      sync.Mutex
	path    string
	modTime time.Time
	size    int64
	cert    *x509.Certificate
}

// tlsCertCached returns the parsed cert for path, re-parsing only when
// the file's mtime or size changed. An upload rewrites the file (new
// mtime) → next call re-parses; a repeated settings GET with an
// untouched file → cache hit. Read/parse failures are NOT cached: the
// file may be mid-write, and the next call retries.
func (s *Server) tlsCertCached(path string) (*x509.Certificate, bool) {
	s.tlsCert.mu.Lock()
	defer s.tlsCert.mu.Unlock()
	fi, err := os.Stat(path)
	if err != nil {
		return nil, false
	}
	if s.tlsCert.path == path && s.tlsCert.modTime.Equal(fi.ModTime()) && s.tlsCert.size == fi.Size() {
		return s.tlsCert.cert, true
	}
	cert, err := tlsX509Cert(path)
	if err != nil {
		return nil, false
	}
	s.tlsCert.path = path
	s.tlsCert.modTime = fi.ModTime()
	s.tlsCert.size = fi.Size()
	s.tlsCert.cert = cert
	return cert, true
}

// invalidateTLSCertCache drops the parsed-cert memo: the (path, mtime,
// size) key cannot tell a same-size replacement inside one coarse
// filetime tick (ext3/Windows ticks) from the cached cert, so every
// PUT/DELETE that changes the pair must drop the memo or tlsPayload
// serves the previous cert's Subject/Expiry.
// History: docs/DECISIONS.md -> m-batch-20261214-m23-tlsrollback.
func (s *Server) invalidateTLSCertCache() {
	s.tlsCert.mu.Lock()
	s.tlsCert.path = ""
	s.tlsCert.cert = nil
	s.tlsCert.mu.Unlock()
}

// tlsX509Cert parses the first CERTIFICATE block in a PEM file, skipping
// leading non-certificate blocks such as EC PARAMETERS and private keys.
// The 1 MiB read cap keeps malformed files from forcing an unbounded read.
// History: docs/DECISIONS.md → m11-tls-pem-bundle-and-key-rollback.
func tlsX509Cert(path string) (*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
		data = rest
	}
	return nil, errors.New("no PEM CERTIFICATE block found")
}

var keyPEMTypes = []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}

// tlsValidatePair checks certPEM + keyPEM: both parse, and the key's
// public key matches the cert's. Returns the parsed cert on success.
// PEM inputs may be base64 of the PEM text or raw base64 DER — both are
// accepted so users can paste either form.
func tlsValidatePair(certPEM, keyPEM string) (*x509.Certificate, error) {
	certBlock, err := pemBlockFromUpload(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, fmt.Errorf("certificate: %v", err)
	}
	keyBlock, err := pemBlockFromUpload(keyPEM, keyPEMTypes...)
	if err != nil {
		return nil, fmt.Errorf("private key: %v", err)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificate parse: %v", err)
	}
	if !time.Now().Before(cert.NotAfter) {
		return nil, fmt.Errorf("certificate expired on %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	pubKey, err := parsePrivateKey(keyBlock)
	if err != nil {
		return nil, fmt.Errorf("private key: %v", err)
	}
	if !pubKeyEquals(pubKey, cert.PublicKey) {
		return nil, errors.New("private key does not match certificate")
	}
	return cert, nil
}

// pemBlockFromUpload accepts a PEM block (with or without headers) or
// raw base64 DER, and returns a PEM block whose type matches one of
// wantTypes.
func pemBlockFromUpload(in string, wantTypes ...string) (*pem.Block, error) {
	if len(wantTypes) == 0 {
		return nil, fmt.Errorf("no PEM types given")
	}
	// 1. Direct PEM decode (text with headers, or with CRLF/whitespace junk).
	// WALK the blocks, not just the first — `openssl ecparam
	// -genkey` emits an EC PARAMETERS block BEFORE the EC PRIVATE KEY
	// block, and the first-block-only shape rejected that standard
	// export with "unexpected PEM type". Non-matching blocks are
	// skipped; the block that IS returned still gets fully parsed by
	// the caller (structure is validated downstream, never trusted
	// from the header alone). A pure type mismatch keeps its old
	// error shape.
	var firstSeen string
	rest := []byte(in)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if firstSeen == "" {
			firstSeen = block.Type
		}
		if pemTypeOK(block, wantTypes) {
			return block, nil
		}
	}
	if firstSeen != "" {
		return nil, fmt.Errorf("unexpected PEM type %q", firstSeen)
	}
	// 2. Base64 of PEM text (file pasted as one line). TrimSpace
	// first: pasted base64 carries trailing spaces/tabs and
	// StdEncoding.DecodeString is strict about everything but \r\n.
	// Same block walk as step 1.
	trimmed := strings.TrimSpace(in)
	if dec, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		rest = dec
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if pemTypeOK(block, wantTypes) {
				return block, nil
			}
		}
	}
	// 3. Raw base64 DER (no headers at all — the common "export" format).
	// the floor is >=32, not >100 — a standard PKCS#8 Ed25519 private
	// key (RFC 8410) is 48 bytes and a compact PKCS#8 P-256 key is ~67 bytes,
	// both valid. 32 bytes is below any real key/cert but above a typo; the
	// actual structure is validated by parsePrivateKey / x509.ParseCertificate.
	if der, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		if len(der) >= 32 {
			return &pem.Block{Type: wantTypes[0], Bytes: der}, nil
		}
	}
	first := wantTypes[0]
	for _, t := range wantTypes[1:] {
		first += "/" + t
	}
	return nil, fmt.Errorf("could not find a %s PEM block or base64 DER", first)
}

func pemTypeOK(b *pem.Block, wantTypes []string) bool {
	for _, t := range wantTypes {
		if b.Type == t {
			return true
		}
	}
	return false
}

// pubKeyEquals reports whether priv (a public key of some concrete type)
// matches certPub — the two types involved are *rsa.PublicKey and
// *ecdsa.PublicKey, each with its own Equal method.
func pubKeyEquals(priv, certPub any) bool {
	switch a := priv.(type) {
	case *rsa.PublicKey:
		b, ok := certPub.(*rsa.PublicKey)
		return ok && a.Equal(b)
	case *ecdsa.PublicKey:
		b, ok := certPub.(*ecdsa.PublicKey)
		return ok && a.Equal(b)
	case ed25519.PublicKey:
		// x509 yields ed25519.PublicKey by value.
		b, ok := certPub.(ed25519.PublicKey)
		return ok && a.Equal(b)
	case *ed25519.PublicKey:
		b, ok := certPub.(ed25519.PublicKey)
		return ok && a.Equal(b)
	default:
		return false
	}
}

// parsePrivateKey accepts PKCS8 ("PRIVATE KEY"), PKCS1 ("RSA PRIVATE KEY"),
// and SEC1 ("EC PRIVATE KEY") blocks, and returns the public key.
func parsePrivateKey(block *pem.Block) (any, error) {
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return pubKeyFromAny(key), nil
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &key.PublicKey, nil
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &key.PublicKey, nil
	default:
		return nil, fmt.Errorf("unsupported key PEM type %q", block.Type)
	}
}

func pubKeyFromAny(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	// PKCS8 Ed25519 keys parse to ed25519.PrivateKey; the default case
	// passed the PRIVATE key through, so pubKeyEquals never matched and a
	// valid Ed25519 pair was rejected.
	case ed25519.PrivateKey:
		return k.Public()
	case *ed25519.PrivateKey:
		return k.Public()
	default:
		return key
	}
}

// tlsCreateTemp is the pair-install temp-file creator (os.CreateTemp;
// tests inject a failing creator to exercise the write-failure cleanup
// paths).
var tlsCreateTemp = os.CreateTemp

// tlsRemoveTemp is the temp-file remover on the install-failure cleanup
// paths (tests inject a recorder to assert the file is CLOSED before it
// is removed — on Windows a Remove of a still-open file is a sharing
// violation and the .pem.tmp residue is left on disk).
var tlsRemoveTemp = os.Remove

// tlsInstallBetweenRenames is a no-op hook between the key and cert
// renames (tests inject a barrier to deterministically interleave a
// concurrent DELETE into the install window — the mismatched / one-file
// state that tlsSettingsMu forbids).
var tlsInstallBetweenRenames func()

// tlsCertRename is the install-time certificate rename seam for deterministic
// failure tests; production uses os.Rename unchanged.
var tlsCertRename = os.Rename

// tlsTestBind is the pre-install port probe (net.Listen + Close; tests
// inject a simulated failure — a real privileged-port bind in a test is
// environment-dependent).
var tlsTestBind = func(network, addr string) error {
	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// tlsPreLockSeam is a test seam, called after the pre-flight bind probe
// and before tlsSettingsMu is taken (nil in production; tests set it and
// MUST restore it). It pins the pre-lock→lock window a concurrent PUT's
// commit must land in to race the effective port (the cert-only vs
// port-only pair).
var tlsPreLockSeam func(s *Server)

// tlsSettingsMu serializes TLS pair installs (POST) and removals
// (DELETE). The disk mutations (temp writes, renames, removes) and the
// restart scheduling must be atomic with respect to each other: a
// DELETE's os.Remove interleaved with a PUT's os.Rename leaves a
// MISMATCHED certA + keyB pair from two different uploads on disk
// (certFatal on the next boot), and two concurrent requests each
// schedule their own restart. Validation is pure in-memory work and
// happens OUTSIDE the lock; the lock covers the disk/DB/restart
// critical section only.
var tlsSettingsMu sync.Mutex

// tlsRestartPending deduplicates rapid PUT/DELETE restart
// scheduling — only the first schedules a restart, so two fast TLS
// changes can't schedule two independent restarts whose first
// SIGTERM/re-exec fires mid-rename of the second install (booting onto
// a mismatched key/cert pair). tlsRestartFn is a test seam for
// requestRestart (platform-specific, not stubbable otherwise).
var tlsRestartPending int32

// tlsRestartFires counts scheduleTLSRestart goroutines that are scheduled
// but not yet finished (bump at schedule time, release on goroutine exit).
// Tests use it to drain in-flight fires DETERMINISTICALLY: the 200ms fire
// delay can outlive a cleanup's fixed sleep under load, and a fire landing
// after the flag clear would set tlsRestarting and 503 the NEXT test's TLS
// mutation for up to tlsRestartExpiry — the CI flake that hit the
// first-install pin on 2026-12-11 (runner load + Go 1.27.5 timing).
var tlsRestartFires int32

var tlsRestartFn = requestRestart

// tlsRestarting marks a restart as IN FLIGHT: the restart goroutine sets
// it under tlsSettingsMu when tlsRestartFn reports the process is being
// replaced (restarted=true). Concurrent TLS mutations fail with 503
// instead of renaming files under a restart already underway.
// Guarded by tlsSettingsMu.
var tlsRestarting bool

// tlsRestartingUntil is when tlsRestarting EXPIRES (guarded by
// tlsSettingsMu, stamped together with the flag). The systemd path
// reports restarted=true as soon as the DETACHED helper process starts —
// if the helper's `systemctl restart` then fails, the process is never
// replaced, and a bare flag would stick forever, 503-ing every TLS
// mutation until a manual restart. Every
// genuine restarted=true path replaces the process well inside
// tlsRestartExpiry (SIGTERM from systemctl's stop phase, container
// self-SIGTERM, re-exec + self-SIGTERM), so by the deadline a
// still-set flag means the restart FAILED: tlsRestartGate clears it and
// re-arms the dedupe flag so the next mutation's restart schedules.
var tlsRestartingUntil time.Time

// tlsRestartExpiry bounds how long tlsRestarting may block TLS mutations
// without the process being replaced. 60s: orders of magnitude beyond
// every genuine restart path's death window (all are sub-second SIGTERM
// or re-exec handoffs), so a still-set flag at the deadline can only
// mean the detached restart failed — the stuck endpoint self-heals on
// the next TLS request instead of demanding a service restart.
const tlsRestartExpiry = 60 * time.Second

// scheduleTLSRestart schedules a single delayed restart. The
// atomic guard deduplicates (only the first call schedules); the 200ms
// delay gives net/http time to flush the response; and tlsSettingsMu is
// held ACROSS tlsRestartFn() so the restart fires after any in-progress
// install's renames complete AND cannot overlap a mutation that starts
// after it — a concurrent TLS PUT/DELETE that acquires the lock while
// the restart is underway sees tlsRestarting and gets a 503 instead of
// renaming a new pair under the restart (the mismatched-pair boot race
// the mutex exists to prevent). History: docs/DECISIONS.md →
// tls-upload-delete-race-and-data-dir-hardening.
func scheduleTLSRestart() {
	atomic.AddInt32(&tlsRestartFires, 1)
	go func() {
		defer atomic.AddInt32(&tlsRestartFires, -1)
		if !atomic.CompareAndSwapInt32(&tlsRestartPending, 0, 1) {
			return
		}
		time.Sleep(200 * time.Millisecond)
		tlsSettingsMu.Lock()
		out := tlsRestartFn()
		if out.restarted {
			// The process is going away (SIGTERM via systemctl, or
			// re-exec): mark the restart in flight so later mutations
			// 503 instead of mutating disk under it. The deadline is
			// stamped WITH the flag: a detached helper whose restart
			// never lands must not pin the flag forever
			// (tlsRestartGate).
			tlsRestarting = true
			tlsRestartingUntil = time.Now().Add(tlsRestartExpiry)
		} else {
			// A restart that did NOT happen must re-arm the dedupe flag,
			// or every later TLS change is silently dropped until the
			// process dies. History: docs/DECISIONS.md → m3-tls-restart-state.
			atomic.StoreInt32(&tlsRestartPending, 0)
		}
		tlsSettingsMu.Unlock()
		if out.hint != "" {
			log.Printf("TLS config applied but auto-restart unavailable: %s", out.hint)
		}
	}()
}

// tlsRestartGate reports whether a TLS mutation must 503 because a
// restart is genuinely in flight. The caller MUST hold tlsSettingsMu.
// A flag past its deadline means the detached restart never completed
// (the systemd helper's `systemctl restart` failed — the process is
// still here): the flag and deadline clear, the dedupe flag re-arms so
// this request's restart can actually schedule, and the mutation
// proceeds (a failed helper must not 503 the
// endpoint forever).
func tlsRestartGate() bool {
	if !tlsRestarting {
		return false
	}
	until := tlsRestartingUntil
	if time.Now().Before(until) {
		return true // a genuine restart is underway — hold mutations off
	}
	tlsRestarting = false
	tlsRestartingUntil = time.Time{}
	atomic.StoreInt32(&tlsRestartPending, 0)
	log.Printf("TLS: restart-in-flight flag stale (set ~%s ago, process never replaced) — treating the detached restart as failed and re-arming the restart gate", time.Since(until.Add(-tlsRestartExpiry)).Round(time.Second))
	return false
}

// tlsSetListenerPort persists the new HTTPS port; a var so a test can
// force the post-install save-failure path (rollback pin). ctx
// first — the save runs under the request's cancellation.
var tlsSetListenerPort = func(ctx context.Context, db *store.Store, port int) error {
	return db.SetSettingCtx(ctx, "listener_https_port", fmt.Sprintf("%d", port))
}

// tlsRollbackFile restores one file to its pre-install bytes (or removes
// it when this request installed the first file) using temp + Sync + rename.
// History: docs/DECISIONS.md → r-tls-rollback-atomic,
// m11-tls-pem-bundle-and-key-rollback.
func tlsRollbackFile(dir, name string, data []byte, had bool) {
	path := filepath.Join(dir, name)
	if !had {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("TLS: ROLLBACK failed to remove %s — disk pair diverged from DB: %v", name, err)
		}
		return
	}
	tmp, err := tlsCreateTemp(dir, "."+name+".rollback.tmp*")
	if err != nil {
		log.Printf("TLS: ROLLBACK failed to stage %s — disk pair diverged from DB: %v", name, err)
		return
	}
	tmpName := tmp.Name()
	fail := func(op string, err error) {
		_ = tmp.Close() // Close twice is a harmless ErrClosed (install-path rule)
		_ = tlsRemoveTemp(tmpName)
		log.Printf("TLS: ROLLBACK failed to restore %s (%s) — disk pair diverged from DB: %v", name, op, err)
	}
	if _, err := tmp.Write(data); err != nil {
		fail("write", err)
		return
	}
	if err := tmp.Sync(); err != nil { // durable before rename
		fail("sync", err)
		return
	}
	if err := tmp.Close(); err != nil {
		fail("close", err)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		fail("rename", err)
	}
}

// tlsRollbackPair restores the pair to its pre-install bytes (or removes
// it when this request installed the first pair) after a post-rename
// failure — a port save that fails AFTER install() renamed the new
// pair into place must not leave disk and DB diverged (new pair on disk,
// old port in the DB, no restart to reconcile). Best effort by design:
// each step logs on failure and the handler's 500 names the save error;
// a failed rollback leaves the divergence for the operator (re-install
// the certificate, or set the port again). Key-first order matches the
// DELETE contract — a partial rollback stays retryable.
// History: docs/DECISIONS.md → r-tls-rollback-atomic.
func tlsRollbackPair(dir string, oldCert []byte, hadCert bool, oldKey []byte, hadKey bool) {
	tlsRollbackFile(dir, "key.pem", oldKey, hadKey)
	tlsRollbackFile(dir, "cert.pem", oldCert, hadCert)
}

// tlsBindConflictMsg builds the 409 message for a failed target-port
// bind probe — shared by the preflight probe and the in-lock re-probe
// so both reject with the same wording.
func tlsBindConflictMsg(targetPort int, err error) string {
	msg := "cannot bind to " + httpsAddrFor(targetPort)
	switch {
	case errors.Is(err, syscall.EACCES):
		msg = fmt.Sprintf("port %d requires root privileges (CAP_NET_BIND_SERVICE); use a port above 1024 such as 8443, or run with the capability", targetPort)
	case errors.Is(err, syscall.EADDRINUSE):
		msg = fmt.Sprintf("port %d is already in use", targetPort)
	default:
		msg += ": " + err.Error()
	}
	return msg
}

// handleTLSSettingsPut: POST /api/settings/tls
// Body: {"cert": "<pem-or-base64>", "key": "<pem-or-base64>", "port": 443}
// cert+key together = install/replace the pair; port alone = change port.
func (s *Server) handleTLSSettingsPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		Port *int   `json:"port"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := decodeJSONBody(dec, &req); err != nil {
		code, msg := requestBodyErr(err)
		respondWithError(w, code, msg)
		return
	}
	if req.Cert == "" && req.Key == "" && req.Port == nil {
		respondWithError(w, http.StatusBadRequest, "nothing to update: send cert+key or a port")
		return
	}

	// A pair install while env serves TLS is dead storage (PULSEMON_CERT
	// wins at boot) — refuse it the way DELETE does: no unused key on
	// disk, no pointless restart. The config read is FAIL-LOUD: a DB
	// error reported as the 443 default would falsely trip the
	// root-port conflict path on 8443 installs.
	// History: docs/DECISIONS.md -> r-tls-fail-loud-cfg
	c, cfgErr := loadListenerCfgErrCtx(r.Context(), s.db)
	if cfgErr != nil {
		respondInternal(w, "read listener config", cfgErr)
		return
	}
	if req.Cert != "" && c.source == "env" {
		respondWithError(w, http.StatusConflict, "TLS is configured by environment (PULSEMON_CERT/PULSEMON_KEY); stop those to use the dashboard upload")
		return
	}

	// Pair validation comes FIRST: when a cert+key arrive together with a
	// port, a rejected pair must not have silently moved the stored port
	// already (the running listener would then differ from the stored
	// config with no restart applied to reconcile them).
	cert := req.Cert
	key := req.Key
	if (cert == "") != (key == "") {
		respondWithError(w, http.StatusBadRequest, "cert and key must be sent together")
		return
	}
	var parsed *x509.Certificate
	var err error
	var chainPEM string
	if cert != "" {
		parsed, err = tlsValidatePair(cert, key)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "invalid certificate/key pair: "+err.Error())
			return
		}
		// the full-chain canonicalization is pure CPU over the
		// uploaded bytes — it belongs in the UPFRONT validation pass
		// with tlsValidatePair. The old shape ran it inside
		// tlsSettingsMu AFTER the preflight bind probe, so a malformed
		// chain (a corrupt intermediate under a valid leaf header)
		// 400'd only after the mutex was taken and the port probed.
		chainPEM, err = fullchainPEM(cert)
		if err != nil {
			respondWithError(w, http.StatusBadRequest, "invalid certificate: "+err.Error())
			return
		}
	}

	// Port range validation. Persistence happens AFTER the files are in
	// place (below), so a failed pair upload can never leave a new port
	// stored alongside the old pair.
	if req.Port != nil {
		if *req.Port < 1 || *req.Port > 65535 {
			respondWithError(w, http.StatusBadRequest, "port out of range (1-65535)")
			return
		}
	}

	// Preflight the port the RESTARTED process will bind: an unprivileged
	// install (Docker USER 1000, systemd user unit) gets EACCES on 443,
	// and write-pair-then-restart turns that into a crash loop. Skip the
	// probe when this process already serves HTTPS on the target port —
	// probing our own live port would report EADDRINUSE by us. ALSO skip
	// when the target port IS the live listener's address: pulsemon binds
	// exactly ONE socket and the restart REPLACES it, so a same-port
	// HTTP->HTTPS upgrade (Docker -p 9299:9299) or a pre-restart port
	// revert is the same port, not a conflict. probedTarget records
	// whether the target port was validated (probe ran clean, or the
	// live-listener skip) — the in-lock re-probe below relies on it.
	// History: docs/DECISIONS.md ->
	// m-batch-20261214-m14-live-listener-probe.
	targetPort := c.httpsPort
	if req.Port != nil {
		targetPort = *req.Port
	}
	liveAddr, liveOK := boundListenerAddr.Load().(string)
	targetLive := liveOK && liveAddr == httpsAddrFor(targetPort)
	probedTarget := targetLive
	// probedPort is the port probedTarget validates — the in-lock
	// re-probe below compares it against the EFFECTIVE port (a
	// concurrent PUT can move the port under the lock).
	probedPort := targetPort
	if !targetLive {
		switch {
		case c.certPath != "" && c.httpsPort == targetPort:
			// DB-cert same-port skip: safe without a probe; the
			// in-lock re-probe treats it as validated.
			probedTarget = true
		case cert != "" || (req.Port != nil && c.certPath != ""):
			if err := tlsTestBind("tcp", httpsAddrFor(targetPort)); err != nil {
				respondWithError(w, http.StatusConflict, tlsBindConflictMsg(targetPort, err))
				return
			}
			probedTarget = true
		}
	}
	if tlsPreLockSeam != nil {
		tlsPreLockSeam(s)
	}

	// Serialize the disk/DB/restart critical section against concurrent
	// PUT/DELETE (tlsSettingsMu) — see the mutex's doc comment. The
	// response WRITE (respondWithJSON + Flush) happens AFTER the unlock:
	// client network I/O must not block concurrent TLS mutations or the
	// restart goroutine. The critical section runs in a closure so
	// its defers (temp-fd cleanup) stay panic-safe inside the lock.
	var (
		failOp     string // set after the section → respondInternal(failOp, failErr)
		failErr    error
		errCode    int // set after the section → respondWithError(errCode, errMsg)
		errMsg     string
		respBody   map[string]any
		restartNow bool
	)
	func() {
		tlsSettingsMu.Lock()
		defer tlsSettingsMu.Unlock()
		if tlsRestartGate() {
			errCode, errMsg = http.StatusServiceUnavailable, "TLS restart in flight; the process is being replaced — retry once it is back"
			return
		}
		// Re-read the listener config INSIDE the lock: a concurrent PUT/DELETE
		// that completed between the pre-lock load and now changed what is on
		// disk, and the restart decision below must see the fresh state — a
		// stale certPath reports and schedules a restart for a pair that no
		// longer exists (or misses one that just appeared). The preflight bind
		// above keeps the pre-lock snapshot on purpose: it is advisory.
		// History: docs/DECISIONS.md → m3-tls-restart-state.
		// r-tls-fail-loud-cfg: in-lock read is fail-loud too — a swallowed
		// DB error here would feed the restart decision a phantom 443.
		c, cerr := loadListenerCfgErrCtx(r.Context(), s.db)
		if cerr != nil {
			failOp, failErr = "read listener config", cerr
			return
		}
		restartNow = c.certPath != "" || cert != ""
		// Re-probe the EFFECTIVE port: the pre-flight above validated
		// the port as of the PRE-LOCK snapshot; a concurrent PUT that
		// moved the port under the lock (a cert-only PUT probed the OLD
		// port; a port-only PUT saw no cert and skipped the probe) must
		// not restart onto an unprobed target. The live-listener skip
		// and a same-port clean probe both stand.
		// History: docs/DECISIONS.md ->
		// m-batch-20261214-m14-live-listener-probe, m15-tls-effport-reprobe.
		effPort := c.httpsPort
		if req.Port != nil {
			effPort = *req.Port
		}
		effAddr, effOK := boundListenerAddr.Load().(string)
		effLive := effOK && effAddr == httpsAddrFor(effPort)
		if restartNow && !effLive && !(probedTarget && probedPort == effPort) {
			if err := tlsTestBind("tcp", httpsAddrFor(effPort)); err != nil {
				errCode, errMsg = http.StatusConflict, tlsBindConflictMsg(effPort, err)
				return
			}
		}

		// snapshot the pre-install pair BEFORE any rename lands — if
		// the port save below fails AFTER install() renamed the new pair
		// into place, disk and DB must not diverge: the pair goes back to
		// these bytes (or is removed entirely on a first install).
		var (
			oldCert, oldKey []byte
			hadCert, hadKey bool
			pairInstalled   bool // install() renamed a new pair into place in THIS request
		)

		if cert != "" {
			// What lands on disk: the FULL chain (leaf + every intermediate),
			// canonical PEM — computed in the upfront validation pass.
			certFile := chainPEM
			dir := tlsDir(s.db)
			// Owner-only: key.pem is a private key and the dir lives next to
			// the secret-holding DB.
			if err := os.MkdirAll(dir, 0o700); err != nil {
				failOp, failErr = "create cert dir", err
				return
			}
			certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			// Rollback snapshot: read failures are fatal HERE —
			// before the renames touch disk — not during the rollback.
			if b, err := os.ReadFile(certPath); err == nil {
				oldCert, hadCert = b, true
			} else if !errors.Is(err, os.ErrNotExist) {
				failOp, failErr = "read existing cert", err
				return
			}
			if b, err := os.ReadFile(keyPath); err == nil {
				oldKey, hadKey = b, true
			} else if !errors.Is(err, os.ErrNotExist) {
				failOp, failErr = "read existing key", err
				return
			}
			// Atomic install: write BOTH files to temp files in the same dir
			// (0600, as CreateTemp makes them), re-validate the pair as it
			// will land on disk (tls.LoadX509KeyPair on the temps), then
			// rename key then cert into place. A failure anywhere before the
			// renames leaves the previously installed pair untouched — no
			// mismatched pair, no boot crash loop.
			//
			// Crash safety (minimum-acceptable variant): both temps are
			// fsynced BEFORE close and the directory is fsynced after the
			// renames, so a crash loses at most the window between the two
			// renames (microseconds) — and that window is NOT symmetric: the
			// key rename OVERWRITES the old key, so inside the window (and
			// after a crash inside it, or a cert-rename failure) the on-disk
			// pair is NEW key + OLD cert: mismatched and not loadable; the
			// next boot fails the pair check. Recovery is a re-install of the
			// certificate — loud in the failure log below, and the mismatch
			// cannot silently serve a wrong pair (LoadX509KeyPair refuses it).
			// The generation-dir+symlink design was not used
			// because the existing install test pins the flat-file rename
			// contract (a directory at the key target must fail the install
			// and leave the old pair).
			tmpCert, err := tlsCreateTemp(dir, ".cert.pem.tmp*")
			if err != nil {
				failOp, failErr = "temp cert", err
				return
			}
			certName := tmpCert.Name()
			// Both temps get a deferred Close so EVERY early-return path
			// (including install()'s write/sync failures) releases the fd;
			// install()'s explicit closes stay, because a Close error there
			// is data loss and must be checked. (*os.File).Close after an
			// explicit Close is a harmless ErrClosed.
			defer tmpCert.Close()
			tmpKey, err := tlsCreateTemp(dir, ".key.pem.tmp*")
			if err != nil {
				_ = tmpCert.Close() // before the remove: on Windows a Remove of
				// a still-open file is a sharing violation that leaves the
				// .tmp residue behind (the deferred Close runs too late).
				tlsRemoveTemp(certName)
				failOp, failErr = "temp key", err
				return
			}
			keyName := tmpKey.Name()
			defer tmpKey.Close()
			install := func() error {
				if _, err := tmpCert.Write([]byte(certFile)); err != nil {
					return err
				}
				if err := tmpCert.Sync(); err != nil { // durable before rename
					return err
				}
				if err := tmpCert.Close(); err != nil {
					return err
				}
				if _, err := tmpKey.Write([]byte(normPEM(key, keyPEMType(key)))); err != nil {
					return err
				}
				if err := tmpKey.Sync(); err != nil { // durable before rename
					return err
				}
				if err := tmpKey.Close(); err != nil {
					return err
				}
				if _, err := tls.LoadX509KeyPair(certName, keyName); err != nil {
					return err
				}
				if err := os.Rename(keyName, keyPath); err != nil {
					return err
				}
				if tlsInstallBetweenRenames != nil {
					tlsInstallBetweenRenames()
				}
				if err := tlsCertRename(certName, certPath); err != nil {
					// The key rename already landed, but the cert rename failed
					// before cert.pem changed. Restore only the key; rewriting
					// the intact certificate would touch an untouched file.
					// History: docs/DECISIONS.md ->
					// m-batch-20261214-m23-tlsrollback,
					// m11-tls-pem-bundle-and-key-rollback.
					tlsRollbackFile(tlsDir(s.db), "key.pem", oldKey, hadKey)
					s.invalidateTLSCertCache()
					log.Printf("TLS: certificate install FAILED after the key was swapped — key rolled back to its pre-install state; re-install the certificate: %v", err)
					return err
				}
				// Make the two renames durable (best effort — some
				// filesystems do not support directory fsync). Skip on
				// Windows, where FlushFileBuffers on a directory handle fails
				// with Access Denied (a spurious error log on every install).
				if runtime.GOOS != "windows" {
					if d, derr := os.Open(dir); derr == nil {
						if serr := d.Sync(); serr != nil {
							log.Printf("TLS: directory fsync after install failed: %v", serr)
						}
						d.Close()
					}
				}
				return nil
			}
			if err := install(); err != nil {
				// Close BEFORE remove: on Windows a Remove of a still-open
				// file is a sharing violation that leaves the .pem.tmp
				// residue on disk (the deferred Close runs after this return,
				// which is too late).
				_ = tmpCert.Close()
				_ = tmpKey.Close()
				tlsRemoveTemp(certName)
				tlsRemoveTemp(keyName)
				failOp, failErr = "install cert", err
				return
			}
			pairInstalled = true
			log.Printf("TLS: certificate installed (%s, expires %s, %d PEM block(s))",
				logSafe(parsed.Subject.CommonName), parsed.NotAfter.Format("2006-01-02"), countPEMBlocks(certFile))
		}

		// Persist the port ONLY after the pair is in place (or when only the
		// port changed): the running listener must never be left with a port
		// that belongs to a pair it does not have.
		if req.Port != nil {
			if err := tlsSetListenerPort(r.Context(), s.db, *req.Port); err != nil {
				// the new pair is already on disk but the port did not
				// save — roll the pair back to its pre-install state so disk
				// and DB never diverge (a 500 with no restart would otherwise
				// leave the listener serving the OLD config against a NEW
				// pair and a NEW port request that silently vanished).
				if pairInstalled {
					tlsRollbackPair(tlsDir(s.db), oldCert, hadCert, oldKey, hadKey)
					s.invalidateTLSCertCache()
				}
				failOp, failErr = "save port", err
				return
			}
		}

		// Drop the parsed-cert memo before the response payload: the
		// just-installed pair must not be served through a stale
		// same-size/same-tick cache entry.
		// History: docs/DECISIONS.md -> m-batch-20261214-m23-tlsrollback.
		s.invalidateTLSCertCache()
		respBody = map[string]any{
			"status":     "applied",
			"restarting": restartNow && autoRestarts(),
			"tls":        s.tlsPayloadCtx(r.Context()),
		}
	}()
	// the response write happens OUTSIDE tlsSettingsMu — the
	// critical section's defers have run and the lock is released, so
	// client network I/O cannot block a concurrent TLS mutation or the
	// restart goroutine.
	switch {
	case failErr != nil:
		respondInternal(w, failOp, failErr)
		return
	case errCode != 0:
		respondWithError(w, errCode, errMsg)
		return
	}
	// The response is flushed BEFORE the restart is triggered: the
	// restart kills this process (SIGTERM via systemctl, or os.Exit via
	// re-exec), so the client must already have the answer. The 200ms
	// delay gives net/http time to write the response to the wire.
	respondWithJSON(w, http.StatusOK, respBody)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// a plain-HTTP port-only change (no dashboard cert installed
	// and no pair in this request) does not touch the active listener —
	// the HTTPS port is unused — so a restart would only kick out
	// in-memory sessions for no effect. Restart only when a TLS pair is
	// involved (a new install, a replace, or an existing pair whose port
	// moved). restartNow is computed from the IN-LOCK config re-read.
	if restartNow {
		scheduleTLSRestart()
	}
}

// handleTLSSettingsDelete: DELETE /api/settings/tls — remove the
// dashboard-installed cert/key, fall back to plain HTTP on the HTTP port.
// Refuses when the pair comes from env (PULSEMON_CERT) — that is an
// install-time choice the dashboard must not clobber.
func (s *Server) handleTLSSettingsDelete(w http.ResponseWriter, r *http.Request) {
	// Same mutex as the PUT path: a DELETE interleaved with an install's
	// renames is exactly the certA+keyB mismatch (plus a double restart).
	// The response WRITE happens AFTER the unlock — client network
	// I/O must not block concurrent TLS mutations or the restart
	// goroutine; the critical section runs in a closure.
	var (
		failOp   string // set after the section → respondInternal(failOp, failErr)
		failErr  error
		errCode  int // set after the section → respondWithError(errCode, errMsg)
		errMsg   string
		respBody map[string]any
	)
	func() {
		tlsSettingsMu.Lock()
		defer tlsSettingsMu.Unlock()
		if tlsRestartGate() {
			errCode, errMsg = http.StatusServiceUnavailable, "TLS restart in flight; the process is being replaced — retry once it is back"
			return
		}
		// r-tls-fail-loud-cfg: fail-loud read — the env-source check below
		// must not run on a phantom config from a failed DB read.
		c, cerr := loadListenerCfgErrCtx(r.Context(), s.db)
		if cerr != nil {
			failOp, failErr = "read listener config", cerr
			return
		}
		if c.source == "env" {
			errCode, errMsg = http.StatusConflict, "TLS is configured by environment (PULSEMON_CERT/PULSEMON_KEY); stop those to use the dashboard upload"
			return
		}
		dir := tlsDir(s.db)
		// Either file present is enough to proceed: a PARTIAL state (one file
		// removed, the other's removal failed) must stay retryable. Gating on
		// source == "dashboard" — which loadListenerCfg sets only when BOTH
		// files exist — would 409 the retry and orphan the remaining file.
		if !fileExists(filepath.Join(dir, "cert.pem")) && !fileExists(filepath.Join(dir, "key.pem")) {
			errCode, errMsg = http.StatusConflict, "no dashboard-installed certificate to remove"
			return
		}
		// remove key.pem FIRST. If cert.pem were removed first and the
		// key removal then failed, loadListenerCfg would see cert.pem missing
		// (source == "") and a subsequent DELETE would 409 — orphaning the
		// private key on disk, unremovable via the API. Key-first means a
		// partial failure leaves cert.pem in place, so a retry completes.
		if err := os.Remove(filepath.Join(dir, "key.pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
			failOp, failErr = "remove key", err
			return
		}
		if err := os.Remove(filepath.Join(dir, "cert.pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
			failOp, failErr = "remove cert", err
			return
		}
		// Drop the parsed-cert memo: the pair is gone — a stale entry
		// would serve the removed cert's Subject/Expiry (and a
		// same-size/same-tick re-install must not hit it either).
		// History: docs/DECISIONS.md -> m-batch-20261214-m23-tlsrollback.
		s.invalidateTLSCertCache()
		log.Printf("TLS: certificate removed — reverting to plain HTTP on %s", listenAddr())
		respBody = map[string]any{
			"status":     "removed",
			"restarting": autoRestarts(),
			// Carry the post-delete payload (it has the STORED port):
			// the frontend re-renders the TLS panel from it instead of
			// a synthetic object that reset the port field to 443.
			// History: docs/DECISIONS.md ->
			// m-batch-20261214-m35-delete-tls-payload.
			"tls": s.tlsPayloadCtx(r.Context()),
		}
	}()
	// the response write happens OUTSIDE tlsSettingsMu (see the PUT
	// path's note).
	switch {
	case failErr != nil:
		respondInternal(w, failOp, failErr)
		return
	case errCode != 0:
		respondWithError(w, errCode, errMsg)
		return
	}
	respondWithJSON(w, http.StatusOK, respBody)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	scheduleTLSRestart()
}

// normPEM returns canonical PEM text (header + wrapped base64 + footer)
// for whatever accepted form was uploaded.
func normPEM(in, wantType string) string {
	if block, _ := pemBlockFromUpload(in, wantType); block != nil {
		return string(pem.EncodeToMemory(block))
	}
	return in
}

// fullchainPEM returns canonical PEM text containing ALL CERTIFICATE blocks
// in the upload, in order. A first-block-only normalization would store a
// leaf-only file for a fullchain upload (leaf + intermediates, the normal
// "cat leaf.pem intermediate.pem" form), and clients would fail with
// "unknown authority". Accepts the same input forms as
// pemBlockFromUpload: direct PEM text (multiple blocks), base64 of PEM
// text, or raw base64 DER (a single certificate — no chain possible).
// Validation (tlsValidatePair) still checks the FIRST block (the leaf)
// against the key, as before; this only changes what gets stored.
func fullchainPEM(in string) (string, error) {
	var raw []byte
	if b, _ := pem.Decode([]byte(in)); b != nil {
		raw = []byte(in)
	} else if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in)); err == nil {
		if b, _ := pem.Decode(dec); b != nil {
			raw = dec
		}
	}
	if raw != nil {
		var blocks []*pem.Block
		rest := raw
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				return "", fmt.Errorf("unexpected PEM type %q in certificate", b.Type)
			}
			// Every block must PARSE, not just carry the header: a
			// corrupt intermediate (garbage bytes under a valid
			// CERTIFICATE header) passed the type-only check, got
			// written to disk, and failed later at the post-write
			// re-validation with a 500 instead of a clean 400 at upload.
			if _, err := x509.ParseCertificate(b.Bytes); err != nil {
				return "", fmt.Errorf("corrupt certificate in block %d: %v", len(blocks)+1, err)
			}
			blocks = append(blocks, b)
		}
		if len(blocks) == 0 {
			return "", errors.New("no PEM CERTIFICATE block found")
		}
		var out []byte
		for _, b := range blocks {
			out = append(out, pem.EncodeToMemory(b)...)
		}
		return string(out), nil
	}
	// Raw base64 DER (no headers at all — the common "export" format):
	// exactly one certificate. Parsed for the same reason as the PEM
	// blocks above — a garbage blob must be a 400 at upload, not a 500
	// at the post-write re-validation.
	if der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in)); err == nil && len(der) > 100 {
		if _, err := x509.ParseCertificate(der); err != nil {
			return "", fmt.Errorf("corrupt certificate: %v", err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
	}
	return "", errors.New("no PEM CERTIFICATE block found")
}

// countPEMBlocks counts the PEM blocks in text (log line: lets an operator
// see at a glance whether the stored cert kept its intermediates).
func countPEMBlocks(text string) int {
	n := 0
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return n
		}
		n++
	}
}

// keyPEMType returns the PEM type the uploaded key block had, so the
// written file keeps the format OpenSSL and Go both expect.
func keyPEMType(in string) string {
	// the same block walk as pemBlockFromUpload — an ecparam
	// export leads with an EC PARAMETERS block, and the old
	// first-block-only shape reported that lead-in type, writing the
	// key file under a label it does not carry. Skip everything that
	// is not a known key type (the same keyPEMTypes list
	// tlsValidatePair validates against) and return the KEY block's
	// type.
	keyTypeIn := func(src []byte) (string, bool) {
		rest := src
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				return "", false
			}
			if pemTypeOK(block, keyPEMTypes) {
				return block.Type, true
			}
		}
	}
	if t, ok := keyTypeIn([]byte(in)); ok {
		return t
	}
	// TrimSpace before the base64 attempt (pasted base64 carries
	// trailing whitespace — see pemBlockFromUpload step 2).
	if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in)); err == nil {
		if t, ok := keyTypeIn(dec); ok {
			return t
		}
	}
	return "PRIVATE KEY"
}
