package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// review-m12 (2026-12-10 external review batch, updater lifecycle): the
// updater's HTTP fetches ran on context.Background() — a SIGTERM mid-update
// closed the store while the handler's download/install kept running;
// hotReloadCert started cold although tlsKeyPairOK had already validated the
// pair (a renewal mid-write at the first handshake failed the client);
// startListener didn't report whether the port bound (the Windows SCM reported
// Running for an unbound socket); and PULSEMON_RESTARTING leaked into every
// child process. These pins lock all four fixes.

// --- 1. request-context propagation -----------------------------------------

// TestReviewM12FetchReleaseHonorsCtx: a cancelled request context must abort
// the release fetch. Pre-review-m12, fetchRelease built its request on
// context.Background(), so a shutdown could not stop an in-flight fetch —
// the handler kept downloading/installing after the DB closed.
func TestReviewM12FetchReleaseHonorsCtx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hold the response until the client gives up (5s is the test guard).
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()

	oldBase := releaseBase
	releaseBase = srv.URL
	t.Cleanup(func() { releaseBase = oldBase })

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	_, err := fetchRelease(ctx, newUpdaterClient(5*time.Second), "latest")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("fetchRelease with a cancelled ctx = %v, want context.Canceled — the fetch must honour the request context (review-m12)", err)
	}
}

// TestReviewM12UpdaterFetchesThreadCtx: source pin — the API handler threads
// the request context into every updater fetch, and the fetch helpers build
// their requests with NewRequestWithContext (no context-free request left in
// the fetch path).
func TestReviewM12UpdaterFetchesThreadCtx(t *testing.T) {
	api := readSource(t, "update_api.go")
	for _, want := range []string{
		"fetchRelease(r.Context(), client, version)",
		"downloadAsset(r.Context(), sel.assetURL",
		"verifyDownloadedAsset(r.Context(), client, sel, tmp)",
	} {
		if !strings.Contains(api, want) {
			t.Errorf("update_api.go no longer threads the request context: missing %q (review-m12)", want)
		}
	}

	src := readSource(t, "update_verify.go")
	if n := strings.Count(src, "http.NewRequestWithContext(ctx,"); n != 4 {
		t.Errorf("update_verify.go: %d NewRequestWithContext(ctx, ...) sites, want 4 (fetchRelease, fetchChecksumSidecar, downloadAsset, fetchReleaseSignature) (review-m12)", n)
	}
	if strings.Contains(src, "http.NewRequest(") {
		t.Error("update_verify.go still builds a context-free request with http.NewRequest (review-m12)")
	}
}

// --- 2. hot-reload seed ------------------------------------------------------

// TestReviewM12HotReloadCertSeedServesFirstHandshake: tlsKeyPairOK validates
// the pair at startup and DISCARDED it, so hotReloadCert started cold — a
// renewal mid-write when the first client connects failed the handshake even
// though a validated pair was right there. The seed must serve the first
// handshake from the validated pair.
func TestReviewM12HotReloadCertSeedServesFirstHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pulsemon-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// What tlsKeyPairOK does at startup: load + validate the pair.
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load validated pair: %v", err)
	}

	// Renewal mid-write: both files half-written AFTER validation.
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE\nhalf-written"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("half-written"), 0o600); err != nil {
		t.Fatal(err)
	}

	get := hotReloadCert(certPath, keyPath, &pair)
	cert, err := get(&tls.ClientHelloInfo{ServerName: "pulsemon-test"})
	if err != nil {
		t.Fatalf("first handshake on a seeded hotReloadCert = %v, want the validated pair served (review-m12)", err)
	}
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatal("first handshake returned no certificate (review-m12)")
	}
	if !bytes.Equal(cert.Certificate[0], der) {
		t.Error("first handshake served a different certificate than the seeded pair (review-m12)")
	}
}

// --- 3. bound reporting ------------------------------------------------------

// TestReviewM12StartListenerReportsUnboundOnStop: shutdown lands before the
// first bind — startListener must report false so the Windows SCM's onReady
// does not report Running for a socket that never bound.
func TestReviewM12StartListenerReportsUnboundOnStop(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12unbound.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	close(stop) // shutdown already landed — nothing can bind

	if bound := startListener(srv, db, stop); bound {
		t.Error("startListener reported bound although shutdown landed before the first bind (review-m12)")
	}
}

// TestReviewM12RestartingEnvUnsetAfterRead: PULSEMON_RESTARTING marks a
// re-exec child; leaving it set leaks it into every child the process spawns
// (and accumulates across further re-execs). startListener must unset it
// right after reading.
func TestReviewM12RestartingEnvUnsetAfterRead(t *testing.T) {
	t.Setenv("PULSEMON_RESTARTING", "1")

	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12env.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	close(stop)
	startListener(srv, db, stop)

	if v := os.Getenv("PULSEMON_RESTARTING"); v != "" {
		t.Errorf("PULSEMON_RESTARTING = %q after startListener read it, want unset (review-m12)", v)
	}
}

// TestReviewM12OnReadyGatedOnBound: source pin — the SCM's onReady fires only
// for a port that actually bound, and the lifecycle seams stay in place.
func TestReviewM12OnReadyGatedOnBound(t *testing.T) {
	mg := readSource(t, "main.go")
	if !strings.Contains(mg, "bound := startListener(srv, db, stop)") {
		t.Error("main.go no longer captures startListener's bound report (review-m12)")
	}
	if !strings.Contains(mg, "if bound && onReady != nil {") {
		t.Error("main.go no longer gates onReady on a successful bind (review-m12)")
	}
	if !strings.Contains(mg, `os.Unsetenv("PULSEMON_RESTARTING")`) {
		t.Error(`main.go no longer unsets PULSEMON_RESTARTING after reading it (review-m12)`)
	}
	if !strings.Contains(mg, "func startListener(srv *http.Server, db *store.Store, stop <-chan struct{}) bool {") {
		t.Error("startListener no longer returns the bound report (review-m12)")
	}
	if !strings.Contains(mg, "GetCertificate: hotReloadCert(cfg.certPath, cfg.keyPath, pair)") {
		t.Error("main.go no longer seeds hotReloadCert with the validated pair (review-m12)")
	}
}
