package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCertFreshnessReusesConn(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Extract the host key the probe will use.
	hostKey := "https://" + srv.Listener.Addr().String()

	// 1. First probe: no entry in ct.readTimes → req.Close = true
	//    (fresh handshake). After the probe, ct.readTimes must have an
	//    entry for the host.
	res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("first probe lost: %+v", res)
	}
	if res.CertExpiry == nil {
		t.Fatal("first probe: no cert expiry captured")
	}
	firstRead, ok := ct.readTimes[hostKey]
	if !ok {
		t.Fatalf("cert tracker has no entry for %q after first probe", hostKey)
	}

	// 2. Second probe (immediately after): cert is fresh → req.Close =
	//    false (pooled transport). Probe 1's conn was on the no-reuse
	//    transport (probe 1 had no entry → req.Close), so nothing is
	//    pooled yet — this probe dials fresh ON the pooled transport, a
	//    real handshake, so the timestamp advances. The keep-alive-reuse
	//    case (which must NOT advance it) is pinned in
	//    TestCertReadTimesNotRefreshedOnKeepAliveReuse.
	time.Sleep(5 * time.Millisecond) // ensure a distinguishable timestamp
	res = probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("second probe lost: %+v", res)
	}
	secondRead, ok := ct.readTimes[hostKey]
	if !ok {
		t.Fatal("cert tracker entry disappeared after second probe")
	}
	if !secondRead.After(firstRead) {
		t.Errorf("cert tracker not updated: first=%v second=%v", firstRead, secondRead)
	}

	// 3. Simulate staleness: backdate the entry past ct.freshness.
	//    The next probe must force a fresh handshake again (req.Close =
	//    true). We verify this indirectly: the entry is updated again.
	ct.readTimes[hostKey] = time.Now().Add(-ct.freshness - time.Second)
	time.Sleep(5 * time.Millisecond)
	res = probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("third probe (stale cert) lost: %+v", res)
	}
	thirdRead := ct.readTimes[hostKey]
	if thirdRead.IsZero() || thirdRead.Before(time.Now().Add(-time.Second)) {
		t.Errorf("stale cert not re-read: entry=%v, want recent", thirdRead)
	}
}

// TestCertReadKeyIsOriginalTarget pins the redirect cert-cache key: for an
// HTTPS target that redirects cross-host, the cert read is recorded under
// the ORIGINAL target (req.URL, the first hop) — the same key probeHTTP
// reads — not the final hop. Keying it on the final hop would split read
// and write across different keys and force a fresh handshake on every
// probe for a redirecting target. (M7: the write is gated on the FIRST
// hop's conn being freshly dialed AND https — an http first hop writes
// nothing at all; pinned in m7_cert_first_hop_test.go.)
func TestCertReadKeyIsOriginalTarget(t *testing.T) {
	originHost := "certkey-origin.example.test"
	const targetHost = "certkey-target.example.test"
	certO := selfSignedTLSForHost(t, originHost)
	certT := selfSignedTLSForHost(t, targetHost)

	// TLS target first: the origin's redirect handler needs its port.
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{certT}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	targetPort := tlsSrv.Listener.Addr().(*net.TCPAddr).Port

	// HTTPS origin 302s to the cross-host TLS target; the first hop is
	// freshly dialed (no gate entry), so the read lands under the origin.
	originSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("https://%s:%d/", targetHost, targetPort), http.StatusFound)
	}))
	originSrv.TLS = &tls.Config{Certificates: []tls.Certificate{certO}}
	originSrv.StartTLS()
	defer originSrv.Close()
	originPort := originSrv.Listener.Addr().(*net.TCPAddr).Port

	startFakeDNS(t, "10.99.99.50") // target → RFC1918 (passes the redirect guard)
	oldDialer := probeDialer
	probeDialer = loopbackDialer{}
	t.Cleanup(func() { probeDialer = oldDialer })

	originKey := "https://" + originHost + fmt.Sprintf(":%d", originPort)
	target := "https://" + originHost + fmt.Sprintf(":%d", originPort) + "/"

	ct := newCertTracker()
	res := probeHTTP(context.Background(), target, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("probe lost, want 200: %+v", res)
	}
	if res.CertExpiry == nil {
		t.Fatal("no cert captured (the TLS hop was not reached)")
	}
	_, origOK := ct.readTimes[originKey]
	var keys []string
	for k := range ct.readTimes {
		keys = append(keys, k)
	}
	_, finalOK := ct.readTimes["https://"+fmt.Sprintf("%s:%d", targetHost, targetPort)]
	if !origOK {
		t.Fatalf("cert tracker not keyed under the original target %q; got %v", originKey, keys)
	}
	if finalOK {
		t.Errorf("cert tracker keyed under the final hop")
	}
}

// TestStaleCertProbeForcesFreshDial proves the stale-cert refresh lands in
// the SAME probe, not one probe late: probe 1 (no cert entry) dials and
// closes, probe 2 (fresh cert) keep-alives into the pool, the entry is then
// backdated past ct.freshness, and probe 3 (req.Close set) must open a
// THIRD connection — a fresh handshake whose cert is the one reported. On
// the pooled transport req.Close rides probe 2's idle conn (getConn serves
// it regardless of the flag; verified on Go 1.26), so the "fresh handshake"
// the flag claimed to force was a lie until the flagged-request routing
// (probeFreshTransport) made it real.
func TestStaleCertProbeForcesFreshDial(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})

	hostKey := "https://" + srv.Listener.Addr().String()

	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe %d lost: %+v", i, res)
		}
	}
	ct.readTimes[hostKey] = time.Now().Add(-ct.freshness - time.Second)
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("stale-cert probe lost: %+v", res)
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 3 {
		t.Fatalf("server saw %d distinct connections over 3 probes, want 3 — the stale-cert probe rode the pooled conn (cert re-read lags one probe)", n)
	}
}

// TestCertRefreshEvictsPooledConn proves the pool rotates when the target
// RENEWS its cert: probe 1 dials (no cert entry), probe 2 keep-alives the
// pre-renewal conn into the pooled transport, the target then renews and
// the entry is backdated past ct.freshness, so probe 3 forces a fresh
// handshake (must see the NEW cert) and probe 4 (entry fresh again,
// req.Close = false) must NOT reuse probe 2's old conn — it must report
// the new cert. A pooled pre-renewal conn would let
// probe 4 flip the reported cert_expiry back to the old cert for up to
// IdleConnTimeout (10 min) after every renewal, oscillating until the
// target closed the idle socket. The server's cert slice is swapped at
// renewal, so each fresh dial presents the new cert while existing conns
// keep the cert from their original handshake.
func TestCertRefreshEvictsPooledConn(t *testing.T) {
	ct := newCertTracker()
	oldCert := testSelfSigned(t, time.Now().Add(24*time.Hour))
	newCert := testSelfSigned(t, time.Now().Add(72*time.Hour))
	newLeaf, err := x509.ParseCertificate(newCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	// Certificates is PRE-SEEDED: Go 1.27's StartTLS injects a default
	// test cert whenever the slice is empty - and a non-empty Certificates
	// takes precedence over GetCertificate (which it then never calls),
	// so the GetCertificate hot-swap trick no longer works. Replacing the
	// slice is the renewal hook: the next handshake presents the new cert
	// while existing conns keep their original-handshake cert.
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{oldCert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		probeTransport.CloseIdleConnections()
	})

	hostKey := "https://" + srv.Listener.Addr().String()

	ctx := context.Background()
	// Probe 1: no cert entry -> fresh dial on the no-reuse transport.
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 1 lost: %+v", res)
	}
	// Probe 2: entry fresh -> pooled transport dials and keep-alives the
	// pre-renewal conn into the idle pool.
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 2 lost: %+v", res)
	}
	// The target renews its cert, and the freshness window elapses.
	srv.TLS.Certificates = []tls.Certificate{newCert}
	ct.readTimes[hostKey] = time.Now().Add(-ct.freshness - time.Second)
	// Probe 3: stale entry -> forced fresh handshake: must see the NEW
	// cert (also proves the renewal landed before this probe's dial).
	res3 := probeHTTP(ctx, srv.URL, 5*time.Second, ct)
	if res3.Lost {
		t.Fatalf("probe 3 (stale) lost: %+v", res3)
	}
	if res3.CertExpiry == nil || !res3.CertExpiry.Equal(newLeaf.NotAfter) {
		t.Fatalf("probe 3 reported cert expiry %v, want the renewed cert's %v (the renewal must land in the same probe)", res3.CertExpiry, newLeaf.NotAfter)
	}
	// Probe 4: entry fresh again -> pooled transport. Reusing
	// probe 2's old conn would report the pre-renewal cert (the
	// cert_expiry oscillation).
	res4 := probeHTTP(ctx, srv.URL, 5*time.Second, ct)
	if res4.Lost {
		t.Fatalf("probe 4 lost: %+v", res4)
	}
	if res4.CertExpiry == nil || !res4.CertExpiry.Equal(newLeaf.NotAfter) {
		t.Fatalf("probe 4 reported cert expiry %v, want the renewed cert's %v — the pooled pre-renewal conn was not evicted on the cert refresh", res4.CertExpiry, newLeaf.NotAfter)
	}
}

// TestCertReadTimesPrunedOnWrite: the cert-read write path deletes entries
// older than ct.freshness. Pruning is loss-free (the only reader treats a
// stale entry exactly like a missing one — both force a fresh handshake),
// and it is what bounds the map by LIVE HTTPS hosts: without it, every
// edited or deleted sensor target leaves a permanent entry.
func TestCertReadTimesPrunedOnWrite(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	hostKey := "https://" + srv.Listener.Addr().String()
	// Seed stale ghost entries plus one fresh entry that must survive the
	// write-time prune.
	ct.readTimes = map[string]time.Time{
		"https://ghost-a.invalid:443": time.Now().Add(-ct.freshness - time.Minute),
		"https://ghost-b.invalid:443": time.Now().Add(-ct.freshness - time.Hour),
		"https://ghost-c.invalid:443": time.Now().Add(-time.Second), // fresh: must survive
	}
	// Prune-window precondition: the window has elapsed, so this write
	// MUST run the scan (pruning is throttled to once per window).
	ct.lastPrune = time.Time{}

	if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	if _, ok := ct.readTimes[hostKey]; !ok {
		t.Fatalf("live host %q not recorded: %v", hostKey, ct.readTimes)
	}
	for k := range ct.readTimes {
		if strings.HasPrefix(k, "https://ghost-a") || strings.HasPrefix(k, "https://ghost-b") {
			t.Errorf("stale entry %q survived the write-time prune", k)
		}
	}
	if _, ok := ct.readTimes["https://ghost-c.invalid:443"]; !ok {
		t.Error("fresh entry pruned: prune window must be ct.freshness, not every write")
	}
}

// ---- consolidated from cert_reuse_test.go ----

// cert-tracker regression pins:
//
//  1. A keep-alive reuse must NOT advance the freshness timestamp — the
//     cert it reports is the pooled conn's ORIGINAL handshake, so
//     refreshing on reuse defeated the freshness gate for any sensor
//     polling faster than the window (renewed/expired certs stale forever).
//  2. A continuously polling sensor must still get a fresh handshake at
//     least every freshness window.
//  3. The stale-entry scan runs at most once per freshness window, not on
//     every HTTPS probe (O(N) under the tracker's lock per probe).

// TestCertReadTimesNotRefreshedOnKeepAliveReuse: probe 1 dials on the
// no-reuse transport (no entry), probe 2 dials fresh on the pooled
// transport and pools its conn, probe 3 REUSES that pooled conn. The
// tracker's entry must be exactly probe 2's timestamp after probe 3
// — an overwrite with time.Now() on every successful probe (including
// reuses) would keep the stale gate from ever firing
// for fast pollers.
func TestCertReadTimesNotRefreshedOnKeepAliveReuse(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})

	hostKey := "https://" + srv.Listener.Addr().String()

	ctx := context.Background()
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 1 lost: %+v", res)
	}
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 2 lost: %+v", res)
	}
	t2 := ct.readTimes[hostKey]
	if t2.IsZero() {
		t.Fatalf("cert tracker has no entry for %q after probe 2 (a real handshake should have recorded it)", hostKey)
	}
	// Probe 3: fresh entry + pooled idle conn → keep-alive REUSE.
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 3 lost: %+v", res)
	}
	t3 := ct.readTimes[hostKey]
	if !t3.Equal(t2) {
		t.Fatalf("keep-alive reuse refreshed the tracker: t2=%v t3=%v — only a real handshake may advance the timestamp", t2, t3)
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("server saw %d distinct connections over 3 probes, want 2 (probe 3 must have reused the pooled conn for the timestamp to matter)", n)
	}
}

// TestCertFreshnessForcesHandshakeUnderContinuousPolling: a sensor that
// polls faster than ct.freshness must still force a fresh handshake at
// least once per window — otherwise a renewed cert stays invisible for
// the pooled conn's whole lifetime (which never goes idle while the
// poller keeps it warm). The window is shrunk to 150ms via the ct.freshness
// seam so the cadence is seconds, not 10 minutes: 4 distinct connections
// must appear within a 5s budget of ~40ms polling. A reuse that
// refreshed the timestamp on every probe would show only 2 connections
// and the gate would never fire.
func TestCertFreshnessForcesHandshakeUnderContinuousPolling(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})

	// Shrink this tracker's freshness window so the force-fresh cadence is
	// seconds, not 10 minutes.
	ct.freshness = 150 * time.Millisecond

	deadline := time.Now().Add(5 * time.Second)
	for {
		if res := probeHTTP(context.Background(), srv.URL, 2*time.Second, ct); res.Lost {
			t.Fatalf("probe lost: %+v", res)
		}
		mu.Lock()
		n := len(seen)
		mu.Unlock()
		if n >= 4 {
			return // the stale gate fired repeatedly: cadence is intact
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d distinct connections after 5s of continuous polling — keep-alive reuses kept refreshing the tracker, so the stale-cert gate never fired (a renewed cert would stay stale forever)", n)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

// TestCertReadTimesPruneThrottledToWindow: the stale-entry scan runs at
// most once per ct.freshness window. With the window elapsed, a write
// scans (stale ghosts are pruned, the prune watermark advances). With the
// window fresh, a write SKIPS the scan (stale ghosts survive until the
// next window) — without the throttle the full map would run on every
// probe.
func TestCertReadTimesPruneThrottledToWindow(t *testing.T) {
	ct := newCertTracker()
	const ghost = "https://ghost-stale.invalid:443"
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	seedGhost := func(pruneAt time.Time) {
		ct.readTimes = map[string]time.Time{
			ghost: time.Now().Add(-ct.freshness - time.Hour),
		}
		ct.lastPrune = pruneAt
	}
	ghostPresent := func() bool {
		_, ok := ct.readTimes[ghost]
		return ok
	}

	t.Run("windowElapsedScanRuns", func(t *testing.T) {
		seedGhost(time.Now().Add(-ct.freshness - time.Second))
		if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe lost: %+v", res)
		}
		if ghostPresent() {
			t.Fatal("stale entry survived: the elapsed prune window must scan on write")
		}
		pruned := ct.lastPrune
		if time.Since(pruned) > time.Minute {
			t.Fatalf("prune watermark not advanced by the scan: %v", pruned)
		}
	})

	t.Run("windowFreshScanSkipped", func(t *testing.T) {
		seedGhost(time.Now())
		if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe lost: %+v", res)
		}
		if !ghostPresent() {
			t.Fatal("stale entry pruned within the window: the scan must run at most once per ct.freshness window")
		}
	})
}

// ---- consolidated from cert_shapes_test.go ----

// fixSelfSignedCert builds a self-signed cert for ip with the given
// BasicConstraints / KeyUsage shape (the 9-shape matrix from the review).
func fixSelfSignedCert(t *testing.T, bcValid, isCA bool, ku x509.KeyUsage, ip net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "pulsemon-fix"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: ku, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{ip}, BasicConstraintsValid: bcValid, IsCA: isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestFix_M6_SelfSignedShapes pins the M6(a) fix: the old gate
// (leaf.CheckSignatureFrom(leaf)) demanded CA:TRUE plus a certSign-able key
// usage, so only 2 of the 9 real-world self-signed shapes were accepted —
// the common homelab shapes (CA:FALSE, digSig+keyEnc) got FALSE DOWN. The
// fix accepts a cert when issuer==subject AND the signature verifies with
// the leaf's OWN key, then the existing exact-hostname verify runs.
func TestFix_M6_SelfSignedShapes(t *testing.T) {
	ip := net.ParseIP("192.168.1.50")
	type bcv struct {
		n    string
		v    bool
		isCA bool
	}
	type kuv struct {
		n  string
		ku x509.KeyUsage
	}
	for _, b := range []bcv{
		{"no-BC-ext", false, false},
		{"CA:FALSE", true, false},
		{"CA:TRUE", true, true},
	} {
		for _, k := range []kuv{
			{"no-KU", 0},
			{"KU=digSig+keyEnc", x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
			{"KU=digSig+certSign", x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign},
		} {
			crt := fixSelfSignedCert(t, b.v, b.isCA, k.ku, ip)
			leaf, err := x509.ParseCertificate(crt.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyHTTPCert([]*x509.Certificate{leaf}, ip.String(), nil, false); err != nil {
				t.Errorf("SELFSIGNED %-10s %-20s => REJECT (%v), want ACCEPT (real self-signed server cert shape)", b.n, k.n, err)
			}
		}
	}

	// Forged cert: the SAME subject/issuer names as a self-signed cert for
	// the target, but signed by a DIFFERENT key. issuer==subject holds, so
	// the name equality alone must not be enough — the signature must verify
	// with the leaf's own key. REJECT.
	name := pkix.Name{CommonName: "pulsemon-fix"}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: name, Issuer: name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{ip},
	}
	forgedDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := x509.ParseCertificate(forgedDER)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(forged.RawIssuer, forged.RawSubject) {
		t.Fatalf("test setup: forged cert must have issuer==subject names")
	}
	if err := verifyHTTPCert([]*x509.Certificate{forged}, ip.String(), nil, false); err == nil {
		t.Error("FORGED cert (same names, signed by a different key) was ACCEPTED — the self-signed gate must verify the signature with the leaf's own key")
	}

	// The exact-hostname rule on the self-signed path must stay: a
	// self-signed cert for a DIFFERENT ip is still a reject.
	other := fixSelfSignedCert(t, true, false, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, net.ParseIP("10.1.2.3"))
	otherLeaf, _ := x509.ParseCertificate(other.Certificate[0])
	if err := verifyHTTPCert([]*x509.Certificate{otherLeaf}, ip.String(), nil, false); err == nil {
		t.Error("self-signed cert for a different ip was ACCEPTED for this target — exact match must be preserved")
	}
}

// fixLanIP returns this machine's private IPv4, or skips the test.
func fixLanIP(t *testing.T) net.IP {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && ipn.IP.IsPrivate() {
			return ipn.IP.To4()
		}
	}
	t.Skip("no private LAN ip available")
	return nil
}

// TestFix_M6_CrossHostRedirectVerifiesFinalHost pins the
// cross-host redirect verification: after a
// redirect, the presented cert belongs to the FINAL hop and must be
// verified against it — verifying against the ORIGINAL target host
// would make a valid self-signed cert
// for the final host a FALSE DOWN (repro: http://127.0.0.1:A -> 302 ->
// https://<lan-ip>:B, cert valid for <lan-ip>, Lost=true).
func TestFix_M6_CrossHostRedirectVerifiesFinalHost(t *testing.T) {
	ct := newCertTracker()
	lan := fixLanIP(t)

	// B: HTTPS on the LAN ip, cert valid for exactly that IP.
	b := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	b.Listener = ln
	b.TLS = &tls.Config{Certificates: []tls.Certificate{
		fixSelfSignedCert(t, true, true, x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign, lan),
	}}
	b.StartTLS()
	defer b.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	bURL := fmt.Sprintf("https://%s:%d/", lan, port)

	// Control: probing B directly works (cert is valid for B).
	r0 := probeHTTP(context.Background(), bURL, 5*time.Second, ct)
	if r0.Lost {
		t.Fatalf("control: direct probe of B lost: %v", r0.Err)
	}

	// A: plain HTTP on loopback that 302s to B (a different host — the
	// redirect guard allows RFC1918 cross-host hops).
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, bURL, 302)
	}))
	defer a.Close()
	r1 := probeHTTP(context.Background(), a.URL+"/", 5*time.Second, ct)
	if r1.Lost {
		t.Errorf("redirect A(127.0.0.1) -> B(https, valid self-signed cert for %s): lost=%v status=%v err=%v — the cert must be verified against the FINAL host, not the original",
			lan, r1.Lost, r1.Status, r1.Err)
	}
}

// ---- consolidated from certpaths_test.go ----

// withCertEnv sets the PULSEMON_CERT/KEY env vars (empty = unset) and
// returns a cleanup that restores the prior state.
func withCertEnv(t *testing.T, cert, key string) {
	t.Helper()
	t.Setenv("PULSEMON_CERT", cert)
	t.Setenv("PULSEMON_KEY", key)
}

func TestCertPathsPlainHTTP(t *testing.T) {
	withCertEnv(t, "", "")
	c, k := certPaths()
	if c != "" || k != "" {
		t.Fatalf("expected plain-HTTP (empty pair), got %q %q", c, k)
	}
}

func TestCertPathsBothSet(t *testing.T) {
	withCertEnv(t, "/c.pem", "/k.pem")
	c, k := certPaths()
	if c != "/c.pem" || k != "/k.pem" {
		t.Fatalf("expected /c.pem /k.pem, got %q %q", c, k)
	}
}

// A partial TLS env config must fail the process, not degrade to
// plaintext. certFatal is stubbed so log.Fatal does not exit the test.
func TestCertPathsPartialIsFatal(t *testing.T) {
	called := false
	old := certFatal
	certFatal = func(string) { called = true }
	t.Cleanup(func() { certFatal = old })

	for _, tc := range []struct {
		name, cert, key string
	}{
		{"cert-only", "/c.pem", ""},
		{"key-only", "", "/k.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			withCertEnv(t, tc.cert, tc.key)
			certPaths()
			if !called {
				t.Fatal("expected partial TLS config to hit certFatal, did not")
			}
		})
	}
}

// ---- consolidated from listenaddr_test.go ----

// TestListenAddr pins the listen-address resolution: the env override must win
// when set (any "host:port" value is passed through verbatim), and the default
// must be ":9299" (8080 was retired in v0.1.20 — it's heavily claimed by
// homelab dashboards and proxies).
func TestListenAddr(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("PULSEMON_ADDR", "")
		if got := listenAddr(); got != ":9299" {
			t.Fatalf("default addr = %q, want :9299", got)
		}
	})
	t.Run("port-only override", func(t *testing.T) {
		t.Setenv("PULSEMON_ADDR", ":7777")
		if got := listenAddr(); got != ":7777" {
			t.Fatalf("addr = %q, want :7777", got)
		}
	})
	t.Run("host+port override", func(t *testing.T) {
		t.Setenv("PULSEMON_ADDR", "127.0.0.1:9999")
		if got := listenAddr(); got != "127.0.0.1:9999" {
			t.Fatalf("addr = %q, want 127.0.0.1:9999", got)
		}
	})
}

// ---- consolidated from listener_test.go ----

// TestHTTPSAddrFor pins the PULSEMON_ADDR → TLS-address derivation,
// including the IPv6 forms: the result must be a valid host:port with
// exactly one pair of brackets. A LastIndex split would keep the brackets
// in the host and JoinHostPort would double-wrap them — "[[::1]]:443" is an
// invalid address, so a TLS install with an IPv6 PULSEMON_ADDR could not
// bind.
func TestHTTPSAddrFor(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"", ":443"}, // unset → the binary's own ":9299" default
		{":8080", ":443"},
		{"127.0.0.1:8080", "127.0.0.1:443"},
		{"10.0.0.5:8443", "10.0.0.5:443"},
		{"[::1]:8080", "[::1]:443"},
		{"::1:8080", "[::1]:443"}, // unbracketed form
		{"8080", ":443"},          // bare port
	}
	for _, c := range cases {
		t.Setenv("PULSEMON_ADDR", c.addr)
		got := httpsAddrFor(443)
		if got != c.want {
			t.Errorf("httpsAddrFor(443) with PULSEMON_ADDR=%q = %q, want %q", c.addr, got, c.want)
		}
		// Every result must round-trip through SplitHostPort — an invalid
		// address (e.g. double brackets) fails here.
		if _, _, err := net.SplitHostPort(got); err != nil {
			t.Errorf("httpsAddrFor(443) with PULSEMON_ADDR=%q = %q is not a valid host:port: %v", c.addr, got, err)
		}
	}
}

// ---- consolidated from m13_service_startup_test.go ----

// TestM13ServiceStartupWaitHintAndCheckpoints pins review [m13]: the SCM
// startup wait must (1) post StartPending with WaitHint 30000 (never the
// bare WaitHint-0 default shape), (2) emit CheckPoints while StartPending,
// and (3) consume Stop/Shutdown change requests during startup — closing
// stop for a clean shutdown and posting StopPending — instead of a bare
// ready/done select. Pre-fix shape: a startup exceeding the SCM's default
// window (InitSchema, warmStats, the 45s reexec bind deadline) was killed
// with Error 1053, and a stop request during startup was never read.
//
// Source-shape pin by design: the gate box is Linux and x/sys/windows/svc
// is windows-only, so Execute's protocol cannot be exercised behaviorally
// there — GOOS=windows vet/build (this commit's gate) plus CI's first
// test-windows run (M17's job) are the compile/runtime halves. Anchors
// follow TestServiceReportsRunningOnlyWhenListening's convention:
// receiver-form method anchor, comment-stripped source, and ordering
// checks search AFTER the specific anchor line (the !ok teardown arm also
// closes stop, so a file-wide presence check would pass on that arm alone).
func TestM13ServiceStartupWaitHintAndCheckpoints(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	i := strings.Index(src, "func (h *pulsemonHandler) Execute(")
	if i < 0 {
		t.Fatal("main_windows.go must define pulsemonHandler.Execute")
	}
	j := strings.Index(src[i:], "\n}")
	if j < 0 {
		t.Fatal("cannot find the end of pulsemonHandler.Execute")
	}
	body := src[i : i+j+2]

	// 1. StartPending carries WaitHint 30000; the bare (SCM-default-window)
	// shape must be absent everywhere in Execute.
	if strings.Contains(body, "svc.Status{State: svc.StartPending}") {
		t.Error("Execute posts StartPending without WaitHint — the SCM's default startup window kills a slow-but-progressing startup (Error 1053)")
	}
	if !strings.Contains(body, "svc.Status{State: svc.StartPending, WaitHint: 30000}") {
		t.Error("Execute must post StartPending with WaitHint: 30000 (startup budget: InitSchema + warmStats + the 45s reexec bind deadline)")
	}

	// 2. CheckPoint ticks while StartPending (re-arm the window).
	if !strings.Contains(body, "CheckPoint:") {
		t.Error("Execute never emits a svc.Status CheckPoint during startup — a startup longer than WaitHint is killed even while progressing")
	}

	// 2b. EVERY StartPending status carries the hint (R1 follow-up,
	// 2026-12-10): the 5s checkpoint tick posted a bare status whose
	// implicit WaitHint 0 overwrote the 30000 hint after the first
	// tick — the same 1053 failure one tick late. Count-matched:
	// every "State: svc.StartPending" literal must be the hinted form.
	nStart := strings.Count(body, "State: svc.StartPending")
	nHinted := strings.Count(body, "State: svc.StartPending, WaitHint: 30000")
	if nStart != nHinted {
		t.Errorf("Execute posts %d StartPending statuses but only %d carry WaitHint: 30000 — an unhinted StartPending (e.g. a checkpoint tick without the hint) resets the SCM startup window", nStart, nHinted)
	}

	// 3. The startup region (StartPending post -> Running post) keeps the
	// ready gate, consumes change requests, and its Stop arm closes stop +
	// posts StopPending.
	sp := strings.Index(body, "State: svc.StartPending, WaitHint: 30000")
	rn := strings.Index(body, "State: svc.Running,")
	if sp < 0 || rn < 0 || sp > rn {
		t.Fatalf("cannot locate the startup region (StartPending idx %d, Running idx %d)", sp, rn)
	}
	startup := body[sp:rn]
	if !strings.Contains(startup, "case <-ready:") {
		t.Error("startup region no longer selects on ready — the Running-only-when-listening contract regressed")
	}
	// "<-r:" (not "<-r") — "<-ready:" contains "<-r" as a substring.
	if !strings.Contains(startup, "<-r:") {
		t.Error("startup wait does not consume SCM change requests — a Stop/Shutdown during startup is never read (SCM retry -> 1053 kill)")
	}
	stopArm := strings.Index(startup, "case svc.Stop, svc.Shutdown:")
	if stopArm < 0 {
		t.Fatal("startup region has no svc.Stop/svc.Shutdown arm")
	}
	armEnd := strings.Index(startup[stopArm:], "case <-tick.C:")
	if armEnd < 0 {
		armEnd = len(startup) - stopArm
	}
	arm := startup[stopArm : stopArm+armEnd]
	if !strings.Contains(arm, "close(stop)") {
		t.Error("the startup Stop/Shutdown arm does not close(stop) — runServer never gets the shutdown request during startup")
	}
	if !strings.Contains(arm, "StopPending") {
		t.Error("the startup Stop/Shutdown arm does not post StopPending — the SCM keeps its stop timer running against the draining service")
	}
}

// ---- consolidated from m14_tls_http_test.go ----

// m14a regression pins — the TLS PEM upload, HTTP protocol, and
// provider-validation gaps from the 2026-12-10 review ([m14] items 1-4).
// Each pin fails against the pre-fix shape and passes after; the
// sabotage harness (sab_m14a.py) reverts each fix one at a time and
// requires the named pin to go red.

// m14aECFixture builds the shapes the old first-block-only parser
// choked on: a self-signed leaf, its SEC1 "EC PRIVATE KEY" block, and
// the `openssl ecparam -genkey` export shape (an EC PARAMETERS block
// leading the key block).
func m14aECFixture(t *testing.T) (certPEM, keySEC1PEM, ecparamUpload string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "m14a.test.pulsemon"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keySEC1PEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	// The ecparam export shape: parameters block FIRST, key block
	// second. Bytes of the parameters block are never parsed (the
	// walker skips non-matching blocks; the key block is what gets
	// validated downstream).
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x21, 0x01}})
	ecparamUpload = string(params) + keySEC1PEM
	return certPEM, keySEC1PEM, ecparamUpload
}

// TestM14aPEMUploadWalksBlocksAndTrims pins items 1-2 of the finding:
// pemBlockFromUpload/keyPEMType walk PEM blocks (skipping EC PARAMETERS
// lead-ins) and TrimSpace before the base64 attempts (pasted base64
// carries trailing whitespace). The old first-block-only shape rejected
// the standard ecparam export with "unexpected PEM type" and failed on
// trailing-space base64.
func TestM14aPEMUploadWalksBlocksAndTrims(t *testing.T) {
	certPEM, keySEC1PEM, ecparamUpload := m14aECFixture(t)

	// The ecparam export shape must yield the KEY block, not error on
	// the EC PARAMETERS lead-in.
	blk, err := pemBlockFromUpload(ecparamUpload, keyPEMTypes...)
	if err != nil {
		t.Fatalf("pemBlockFromUpload(ecparam export): %v", err)
	}
	if blk.Type != "EC PRIVATE KEY" {
		t.Errorf("pemBlockFromUpload(ecparam export) type = %q, want EC PRIVATE KEY", blk.Type)
	}

	// keyPEMType must report the KEY block's type (the written file
	// carries the label OpenSSL and Go expect), not the lead-in's.
	if got := keyPEMType(ecparamUpload); got != "EC PRIVATE KEY" {
		t.Errorf("keyPEMType(ecparam export) = %q, want EC PRIVATE KEY", got)
	}

	// Base64 of PEM text with trailing whitespace (the paste shape):
	// StdEncoding.DecodeString is strict, so the trim must happen
	// before decoding.
	b64Key := base64.StdEncoding.EncodeToString([]byte(keySEC1PEM))
	blk, err = pemBlockFromUpload(b64Key+"  \t", keyPEMTypes...)
	if err != nil {
		t.Fatalf("pemBlockFromUpload(base64+trailing space): %v", err)
	}
	if blk.Type != "EC PRIVATE KEY" {
		t.Errorf("pemBlockFromUpload(base64+trailing space) type = %q, want EC PRIVATE KEY", blk.Type)
	}
	if got := keyPEMType(b64Key + " "); got != "EC PRIVATE KEY" {
		t.Errorf("keyPEMType(base64+trailing space) = %q, want EC PRIVATE KEY", got)
	}

	// fullchainPEM trims too (same paste shape).
	chain, err := fullchainPEM(base64.StdEncoding.EncodeToString([]byte(certPEM)) + " ")
	if err != nil {
		t.Fatalf("fullchainPEM(base64+trailing space): %v", err)
	}
	if !strings.Contains(chain, "BEGIN CERTIFICATE") {
		t.Errorf("fullchainPEM(base64+trailing space) output lacks a certificate block")
	}

	// Control: a PURE type mismatch keeps its old error shape (the
	// walk must not turn mismatches into silent accepts).
	if _, err := pemBlockFromUpload(certPEM, "PRIVATE KEY"); err == nil ||
		!strings.Contains(err.Error(), "unexpected PEM type") {
		t.Errorf("pemBlockFromUpload(cert as key) err = %v, want unexpected-PEM-type", err)
	}
}

// TestM14aStaticHEADContentLength pins item 2: HEAD gets Content-Length
// and no body. The old shape called w.Write on a HEAD writer —
// net/http returns ErrBodyNotAllowed (ignored) and leaves CL unset, so
// clients and caches cannot size the representation.
func TestM14aStaticHEADContentLength(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	get := httptest.NewRecorder()
	mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET /index.html = %d, want 200", get.Code)
	}
	wantCL := strconv.Itoa(get.Body.Len())

	head := httptest.NewRecorder()
	mux.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/index.html", nil))
	if head.Code != http.StatusOK {
		t.Fatalf("HEAD /index.html = %d, want 200", head.Code)
	}
	if got := head.Header().Get("Content-Length"); got != wantCL {
		t.Errorf("HEAD Content-Length = %q, want %q (representation size)", got, wantCL)
	}
	if head.Body.Len() != 0 {
		t.Errorf("HEAD body = %d bytes, want 0 (bodyless by definition)", head.Body.Len())
	}
}

// TestM14aStaticIfNoneMatchMultiValue pins item 2: the revalidation set
// is read with r.Header.Values — a client may send If-None-Match as
// multiple field lines (RFC 9110: equivalent to one comma-joined list).
// The old shape used r.Header.Get, which sees only the FIRST line, so a
// matching tag on a later line was missed and the full body re-sent.
func TestM14aStaticIfNoneMatchMultiValue(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	get := httptest.NewRecorder()
	mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	etag := get.Header().Get("ETag")
	if etag == "" {
		t.Fatal("GET /index.html set no ETag")
	}

	req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.Header.Add("If-None-Match", `"stale-tag-that-does-not-match"`)
	req.Header.Add("If-None-Match", etag)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Errorf("multi-line If-None-Match with a match = %d, want 304", rec.Code)
	}

	// Control: the single-line form keeps working.
	req2 := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified {
		t.Errorf("single-line If-None-Match = %d, want 304", rec2.Code)
	}
}

// TestM14aAPIPathJSON404 pins item 2: an /api/ path reaching the static
// catch-all (an unregistered endpoint) answers with the JSON error
// envelope, not the text/plain 404 page a browser gets. Static misses
// keep the plain 404.
func TestM14aAPIPathJSON404(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/definitely-not-a-route", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/definitely-not-a-route = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("GET /api/... Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Errorf("GET /api/... body is not JSON: %v (%q)", err, rec.Body.String())
	} else if _, ok := body["error"]; !ok {
		t.Errorf("GET /api/... body lacks the error field: %q", rec.Body.String())
	}

	// Control: a static miss keeps the plain 404 (the JSON branch is
	// scoped to /api/).
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/nope-not-an-asset", nil))
	if rec2.Code != http.StatusNotFound {
		t.Errorf("GET /nope-not-an-asset = %d, want 404", rec2.Code)
	}
	if ct := rec2.Header().Get("Content-Type"); strings.Contains(ct, "application/json") {
		t.Errorf("static miss Content-Type = %q, want non-JSON", ct)
	}
}

// TestM14aVaryOnIdentityAPIResponse pins item 2: Vary:
// Accept-Encoding goes on EVERY /api/ response, including identity ones
// (no Accept-Encoding header) and HEAD. The old shape only tagged the
// gzip arm, so a cache could key an identity response independently of
// the gzip variant. Dispatch goes through authGate — the gzip/Vary
// middleware lives there, above the mux.
func TestM14aVaryOnIdentityAPIResponse(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	gate := srv.authGate()

	// Identity request: no Accept-Encoding at all.
	rec := httptest.NewRecorder()
	gate.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/healthz = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
		t.Errorf("identity /api/ response Vary = %q, want Accept-Encoding", got)
	}

	// Control: the gzip arm still tags AND still compresses.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req2.Header.Set("Accept-Encoding", "gzip")
	gate.ServeHTTP(rec2, req2)
	if got := rec2.Header().Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
		t.Errorf("gzip /api/ response Vary = %q, want Accept-Encoding", got)
	}
	if b := rec2.Body.Bytes(); len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Errorf("gzip /api/ response is not gzip-compressed (first bytes % x)", b[:min(2, len(b))])
	}
}

// TestM14aGzipQParseTrims pins item 3: the q-parameter parser trims
// whitespace around '=' — "gzip; q = 0" is a legal q=0 decline (OWS
// around the parameter value). The old shape compared the untrimmed
// "q " and ParseFloat'd " 0" (both fail), so the decline was missed
// and gzip rode onto a client that refused it.
func TestM14aGzipQParseTrims(t *testing.T) {
	cases := []struct {
		ae   string
		want bool
	}{
		{"gzip; q = 0", false},  // OWS around '=' — the missed decline
		{"gzip;q = 0", false},   // space before '=' only
		{"gzip; q= 0", false},   // space after '=' only
		{"GZIP; Q = 0", false},  // case-insensitive name + OWS
		{"gzip;q=0", false},     // existing form, unchanged
		{"gzip; q = 1", true},   // explicit accept
		{"gzip; q = 0.5", true}, // fractional accept
		{"identity", false},     // no gzip at all
		{"", false},             // no header
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.ae != "" {
			r.Header.Set("Accept-Encoding", c.ae)
		}
		if got := acceptsGzip(r); got != c.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", c.ae, got, c.want)
		}
	}
}

// TestM14aSMTPMaskPasswordParity pins item 4: the preflight credential
// check resolves the UI's password mask ("keep the stored value") the
// same way guardSMTPNoCredsOverTLSInTx and the write path do. The old
// shape read the mask LITERALLY, so a tls_mode=none save with a masked
// password and NOTHING stored 400'd here while the in-tx guard would
// have passed the same state.
func TestM14aSMTPMaskPasswordParity(t *testing.T) {
	const mask = "••••••••"
	url := "mail.example.com"

	// The discriminator: masked password + tls_mode=none + nothing
	// stored => NO credential => the save must pass preflight (parity
	// with the in-tx guard, which resolves mask -> stored -> "").
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"password": mask, "tls_mode": "none"}, map[string]string{}, false); err != nil {
		t.Errorf("mask + none + nothing stored: err = %v, want nil (parity with guardSMTPNoCredsOverTLSInTx)", err)
	}

	// Control: a REAL username over tls_mode=none is still rejected.
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"username": "user", "tls_mode": "none"}, map[string]string{}, false); err == nil {
		t.Error("real username + none: err = nil, want errSMTPNoneWithCreds")
	}

	// Control: mask over a STORED password is still a credential (the
	// mask resolves to the stored value, which is present).
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"password": mask, "tls_mode": "none"}, map[string]string{"password": "real-pass"}, false); err == nil {
		t.Error("mask + stored password + none: err = nil, want errSMTPNoneWithCreds")
	}
}

// ---- consolidated from m15_tls_partial_delete_test.go ----

// m15 pins: a PARTIAL TLS state (key.pem removed, cert.pem removal failed —
// or vice versa) must stay retryable via DELETE /api/settings/tls. The
// handler gated on source == "dashboard", which loadListenerCfg sets only
// when BOTH files exist, so the retry 409'd and orphaned the remaining
// file forever — breaking the key-first retry contract the removal order
// exists to provide.

// m15SetupTLSDir points PULSEMON_DB at a temp dir (tlsDir is env-derived
// and ignores its store arg) and creates the tls dir, returning its path.
func m15SetupTLSDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(base, "data", "pulsemon.db"))
	dir := filepath.Join(base, "data", "tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// m15StubRestart swaps tlsRestartFn and returns the call counter. The
// scheduled goroutine sleeps 200ms before calling it, so m15WaitRestart
// must run before the caller's defer restores the real requestRestart.
func m15StubRestart(t *testing.T) *int32 {
	t.Helper()
	atomic.StoreInt32(&tlsRestartPending, 0)
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	t.Cleanup(func() {
		m15WaitRestart(t, &calls)
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	})
	return &calls
}

// m15WaitRestart waits for the scheduled restart goroutine to fire the
// fake fn (up to 2s) plus a settle margin, so the cleanup never restores
// requestRestart while the goroutine is still in flight.
func m15WaitRestart(t *testing.T, calls *int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(calls) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
}

// TestTLSSettingsDeleteRetryAfterPartialFailure pins the m15 defect: with
// only cert.pem left (the key already removed, the cert removal failed),
// the DELETE retry must complete instead of 409ing on source == "".
func TestTLSSettingsDeleteRetryAfterPartialFailure(t *testing.T) {
	dir := m15SetupTLSDir(t)
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	calls := m15StubRestart(t)

	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE on a partial TLS state: %d, want 200 (the retry must complete), body %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("cert.pem still present after the delete: %v", err)
	}
	if n := atomic.LoadInt32(calls); n < 1 {
		// The wait below guarantees the fire; this is a belt-and-braces
		// read for the race detector's sake.
		m15WaitRestart(t, calls)
	}

	// A DELETE with truly nothing left still 409s (the admin_gate contract).
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("DELETE with no TLS files: %d, want 409, body %s", w.Code, w.Body.String())
	}
}

// TestTLSSettingsDeleteRemovesFullPair is the regression control: the
// normal dashboard pair (both files) deletes exactly as before.
func TestTLSSettingsDeleteRemovesFullPair(t *testing.T) {
	dir := m15SetupTLSDir(t)
	for _, f := range []string{"cert.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	m15StubRestart(t)

	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE on a full dashboard pair: %d, want 200, body %s", w.Code, w.Body.String())
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s still present after delete: %v", f, err)
		}
	}
}

// ---- consolidated from m3_cert_failclosed_test.go ----

// m3 (W2-A) pins: verifyHTTPCert fails closed on zero peer certs / unknown
// peer; isPublicProbeIP keeps the cloud metadata addresses "public" even
// under the CGNAT opt-out / inside ULA.

func TestVerifyHTTPCertZeroPeerCertsFailsClosed(t *testing.T) {
	for _, peer := range []net.IP{nil, net.ParseIP("192.168.1.50")} {
		err := verifyHTTPCert(nil, "router.local", peer, false)
		if err == nil {
			t.Fatalf("peer %v: zero peer certs accepted; must fail closed", peer)
		}
		var cv *certVerifyError
		if !errors.As(err, &cv) {
			t.Fatalf("want a typed certVerifyError, got %T", err)
		}
		if cv.leaf != nil {
			t.Fatal("no leaf exists to carry")
		}
	}
	if err := verifyHTTPCert([]*x509.Certificate{}, "router.local", nil, false); err == nil {
		t.Fatal("empty (non-nil) slice accepted")
	}
}

func TestVerifyHTTPCertHostnameUnknownPeerRefusesSelfSigned(t *testing.T) {
	leaf := selfSignedDNSCert(t, "router.local")
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "router.local", nil, false); err == nil {
		t.Fatal("self-signed cert for a hostname with an unknown peer accepted; must fail closed")
	}
	// zero-length (non-nil) peer address is the same unknown
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "router.local", net.IP{}, false); err == nil {
		t.Fatal("empty peer IP accepted")
	}
	// control: a known private peer keeps the homelab acceptance
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "router.local", net.ParseIP("192.168.1.50"), false); err != nil {
		t.Fatalf("private peer control regressed: %v", err)
	}
	// control: an IP-literal target never needs a peer IP
	ipLeaf := selfSignedWithSANs(t, []net.IP{net.ParseIP("192.168.1.50")}, nil)
	if err := verifyHTTPCert([]*x509.Certificate{ipLeaf}, "192.168.1.50", nil, false); err != nil {
		t.Fatalf("IP-literal control regressed: %v", err)
	}
}

func TestIsPublicProbeIPMetadataAddresses(t *testing.T) {
	old := allowCGNAT
	defer func() { allowCGNAT = old }()
	for _, opt := range []bool{false, true} {
		allowCGNAT = opt
		for _, h := range []string{imdsAlibabaV4Lit, imdsAWSV6Lit, "::ffff:" + imdsAlibabaV4Lit} {
			if !isPublicProbeIP(h) {
				t.Errorf("allowCGNAT=%v: isPublicProbeIP(%q)=false; metadata must never read as private", opt, h)
			}
		}
	}
	// controls: neighbours keep their classification
	allowCGNAT = true
	if isPublicProbeIP("100.100.100.201") || isPublicProbeIP("100.64.0.1") {
		t.Error("CGNAT neighbours must stay private under the opt-out")
	}
	if isPublicProbeIP("fd00:ec2::253") || isPublicProbeIP("fd12::1") {
		t.Error("ULA neighbours must stay private")
	}
	allowCGNAT = false
	if !isPublicProbeIP("100.64.0.1") {
		t.Error("CGNAT without the opt-out stays public")
	}
}

// A self-signed cert from the metadata address is refused even under the
// opt-out (end-to-end through verifyHTTPCert).
func TestVerifyHTTPCertSelfSignedFromMetadataRefused(t *testing.T) {
	old := allowCGNAT
	defer func() { allowCGNAT = old }()
	allowCGNAT = true
	leaf := selfSignedWithSANs(t, []net.IP{net.ParseIP(imdsAlibabaV4Lit)}, nil)
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, imdsAlibabaV4Lit, nil, false); err == nil {
		t.Fatal("self-signed cert from the Alibaba metadata address accepted under ALLOW_CGNAT")
	}
}

// lanPeer is a private resolved peer address for tests that exercise the
// hostname-matching rules of the self-signed branch (an unknown peer now
// refuses that branch outright, m3 W2-A).
var lanPeer = net.ParseIP("192.168.1.50")

// ---- consolidated from m7_cert_first_hop_test.go ----

// M7 pins: cross-host HTTPS redirects must not defeat the certTracker
// freshness gate. Two defect shapes:
//
//  1. "Last hop wins": GotConn overwrote connReused on every hop, and
//     CheckRedirect forces req.Close on every https hop — so a redirecting
//     sensor's FINAL hop always reported Reused == false and refreshed
//     readTimes[orig] every tick even while hop 0 reused its pooled conn.
//     The freshness gate never expired, hop 0's stale pooled TLS conn was
//     reused indefinitely, and an expiring/rotated cert on the original
//     host was never re-verified.
//  2. Dead keys: an http:// → https:// redirect wrote "http://..." entries
//     into readTimes/notAfter that the gate never reads (the lookup only
//     runs for https targets) — rewritten every tick, so never pruned.

// m7SelfSigned issues a self-signed cert for host expiring at notAfter.
// The two hops get DISTINCT expiries so the pins can tell WHICH hop's cert
// was recorded (a short-lived origin cert vs a long-lived target cert).
func m7SelfSigned(t *testing.T, host string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		DNSNames:              []string{host},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestM7RedirectReusedFirstHopDoesNotRefreshCertGate pins defect shape 1
// end to end: an HTTPS origin that cross-host-redirects to an HTTPS target.
// Probe 1 (no gate entry) forces a fresh hop 0 and records the gate under
// the ORIGINAL target with the ORIGIN's cert expiry. Probe 2 dials fresh on
// the pooled transport and pools its hop-0 conn. Probe 3 REUSES that pooled
// conn for hop 0 — the gate timestamp must NOT advance (only a fresh hop-0
// dial re-read the cert). The old last-hop-wins gate saw the always-fresh
// FINAL hop's Reused == false and refreshed here, keeping the gate
// permanently fresh: hop 0's stale pooled conn lived forever and hop 0's
// cert was never re-verified. The positive control (probe 4) proves the
// write path still fires when hop 0 IS freshly dialed, so the pin cannot
// pass by "never write".
func TestM7RedirectReusedFirstHopDoesNotRefreshCertGate(t *testing.T) {
	originHost := "m7-origin.example.test"
	targetHost := "m7-target.example.test"
	originNA := time.Now().Add(2 * time.Hour)  // short-lived origin cert
	targetNA := time.Now().Add(48 * time.Hour) // long-lived target cert — distinct expiries tell the hops apart
	certO := m7SelfSigned(t, originHost, originNA)
	certT := m7SelfSigned(t, targetHost, targetNA)

	var mu sync.Mutex
	connsO := map[string]bool{}

	// Target server first: the origin's redirect handler needs its port.
	srvT := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srvT.TLS = &tls.Config{Certificates: []tls.Certificate{certT}}
	srvT.StartTLS()
	defer srvT.Close()
	targetPort := srvT.Listener.Addr().(*net.TCPAddr).Port

	srvO := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connsO[r.RemoteAddr] = true
		mu.Unlock()
		if r.URL.Path == "/" {
			http.Redirect(w, r, fmt.Sprintf("https://%s:%d/", targetHost, targetPort), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srvO.TLS = &tls.Config{Certificates: []tls.Certificate{certO}}
	srvO.StartTLS()
	defer srvO.Close()
	originPort := srvO.Listener.Addr().(*net.TCPAddr).Port

	startFakeDNS(t, "10.99.99.50") // cross-host hop → RFC1918 (passes the redirect guard)
	oldDialer := probeDialer
	probeDialer = loopbackDialer{}
	t.Cleanup(func() { probeDialer = oldDialer })
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})

	ct := newCertTracker()
	target := fmt.Sprintf("https://%s:%d/", originHost, originPort)
	hostKeyO := "https://" + originHost + fmt.Sprintf(":%d", originPort)
	hostKeyT := "https://" + targetHost + fmt.Sprintf(":%d", targetPort)
	ctx := context.Background()

	// Probe 1: no gate entry → hop 0 forced fresh (probeFreshTransport, NOT
	// pooled); first hop freshly dialed → gate written under the original.
	res := probeHTTP(ctx, target, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("probe 1 lost: %+v", res)
	}
	t1, ok := ct.readTimes[hostKeyO]
	if !ok || t1.IsZero() {
		t.Fatalf("no cert gate entry under original target %q after probe 1 (keys: %v)", hostKeyO, ct.readTimes)
	}
	// The recorded expiry must be the ORIGIN's (~2h), not the redirect
	// target's (~48h): notAfter[orig] tracks the cert hop 0's pooled conn
	// handshaked against, or the renewal-eviction comparison is nonsense.
	if naO := ct.notAfter[hostKeyO]; naO.IsZero() || absDur(naO.Sub(originNA)) > 2*time.Second {
		t.Errorf("notAfter[%q] = %v, want the origin cert expiry ~%v — a redirect target's cert was recorded", hostKeyO, naO, originNA)
	}
	if _, bad := ct.readTimes[hostKeyT]; bad {
		t.Errorf("tracker keyed under the redirect target %q; want the original target only", hostKeyT)
	}

	// Probe 2: gate fresh → pooled transport, pool empty (probe 1's hop 0
	// conn rode probeFreshTransport) → hop 0 dials fresh again, conns get
	// pooled after the 302, gate advances.
	time.Sleep(5 * time.Millisecond)
	if res := probeHTTP(ctx, target, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 2 lost: %+v", res)
	}
	t2 := ct.readTimes[hostKeyO]
	if !t2.After(t1) {
		t.Fatalf("probe 2 (fresh hop-0 dial) did not advance the gate: t1=%v t2=%v", t1, t2)
	}

	// Probe 3: gate fresh → hop 0 MUST reuse probe 2's pooled conn; the
	// timestamp must not move (a reuse reports the pooled conn's ORIGINAL
	// handshake cert — advancing here is the M7 defect).
	time.Sleep(5 * time.Millisecond)
	if res := probeHTTP(ctx, target, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 3 lost: %+v", res)
	}
	mu.Lock()
	nO := len(connsO)
	mu.Unlock()
	if nO != 2 {
		t.Fatalf("origin saw %d distinct connections over 3 probes, want 2 — probe 3 must reuse the pooled hop-0 conn for this pin to mean anything", nO)
	}
	if t3 := ct.readTimes[hostKeyO]; !t3.Equal(t2) {
		t.Errorf("reused first hop refreshed the cert gate: t2=%v t3=%v — only a fresh hop-0 dial may advance the timestamp", t2, t3)
	}

	// Positive control: backdate the gate past freshness; the next probe's
	// hop 0 must dial fresh AND re-record — the write path still works.
	ct.readTimes[hostKeyO] = time.Now().Add(-ct.freshness - time.Second)
	time.Sleep(5 * time.Millisecond)
	if res := probeHTTP(ctx, target, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 4 (stale gate) lost: %+v", res)
	}
	mu.Lock()
	nO = len(connsO)
	mu.Unlock()
	if nO != 3 {
		t.Errorf("stale-gate probe did not force a fresh hop-0 dial: origin saw %d connections, want 3", nO)
	}
	if t4 := ct.readTimes[hostKeyO]; t4.IsZero() || !t4.After(t2) {
		t.Errorf("stale-gate fresh hop-0 dial did not refresh the gate: t2=%v t4=%v", t2, t4)
	}
	if naO := ct.notAfter[hostKeyO]; absDur(naO.Sub(originNA)) > 2*time.Second {
		t.Errorf("notAfter[%q] after re-read = %v, want ~%v", hostKeyO, naO, originNA)
	}
}

// TestM7HTTPToHTTPSRedirectWritesNoDeadKeys pins defect shape 2: an http
// origin redirecting to https must write NOTHING into the tracker. The
// first hop is plain http — no cert was read for the keyed (original)
// target, and the gate only ever looks up https keys, so any "http://..."
// entry is dead weight the old code rewrote every tick (never pruned).
// Positive control: the probe must actually reach the TLS hop (CertExpiry
// set), so the absence of keys cannot pass because the redirect never ran.
func TestM7HTTPToHTTPSRedirectWritesNoDeadKeys(t *testing.T) {
	targetHost := "m7-dst.example.test"
	certT := m7SelfSigned(t, targetHost, time.Now().Add(48*time.Hour))
	srvT := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srvT.TLS = &tls.Config{Certificates: []tls.Certificate{certT}}
	srvT.StartTLS()
	defer srvT.Close()
	targetPort := srvT.Listener.Addr().(*net.TCPAddr).Port

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("https://%s:%d/", targetHost, targetPort), http.StatusFound)
	}))
	defer origin.Close()

	startFakeDNS(t, "10.99.99.50")
	oldDialer := probeDialer
	probeDialer = loopbackDialer{}
	t.Cleanup(func() { probeDialer = oldDialer })

	ct := newCertTracker()
	res := probeHTTP(context.Background(), origin.URL, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	if res.CertExpiry == nil {
		t.Fatal("no cert captured — the https hop was not reached; absence of keys would pass for the wrong reason")
	}
	if len(ct.readTimes) != 0 {
		t.Errorf("http→https redirect wrote %d readTimes entries (dead keys the gate never reads): %v", len(ct.readTimes), ct.readTimes)
	}
	if len(ct.notAfter) != 0 {
		t.Errorf("http→https redirect wrote %d notAfter entries (dead keys): %v", len(ct.notAfter), ct.notAfter)
	}
}

// absDur returns |d| without importing math (one-liner helper for the
// sub-second-tolerant cert-expiry comparisons above).
func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// ---- consolidated from main_cert_reload_test.go ----

// TestHotReloadCertSizeFingerprint pins the size-fingerprint contract:
// a repair
// that lands with the SAME mtime as the broken state (in-place write inside
// one coarse mtime tick) must be picked up as soon as the file SIZE differs.
// mtime-only fingerprinting would pin the last-good pair forever
// here — the half-written stat and the final write share a tick, so the
// "retry on change" trigger never fires.
func TestHotReloadCertSizeFingerprint(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	c1, err := get(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	keyMT := statMT(t, keyPath)

	// Break the cert at a fixed mtime T.
	broken := time.Now().Add(time.Hour)
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, time.Time{}, broken); err != nil {
		t.Fatal(err)
	}
	if c, err := get(nil); err != nil || !sameCert(c, c1) {
		t.Fatalf("broken reload must keep the last good pair, got err=%v", err)
	}

	// Repair in place: new pair, cert mtime forced back to the SAME tick,
	// key rewritten (writeTestCertPEM) then its mtime + content fingerprint
	// restored. Only the cert SIZE changed.
	writeTestCertPEM(t, certPath, keyPath)
	if err := os.Chtimes(certPath, time.Time{}, broken); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, time.Time{}, keyMT); err != nil {
		t.Fatal(err)
	}
	c2, err := get(nil)
	if err != nil {
		t.Fatalf("reload after same-tick repair: %v", err)
	}
	if sameCert(c1, c2) {
		t.Fatal("same-tick repair (size changed, mtime unchanged) was not picked up — the fingerprint must include size")
	}
}

// TestHotReloadCertBackoffRecoversSameTickSameSize pins the backoff
// half: a repair that lands in the same mtime tick AND keeps the same
// file size is invisible to the (mtime, size) fingerprint. certReloadRetry
// must re-attempt the reload on the backoff even with an unchanged
// fingerprint, so a renewal cannot be pinned out forever.
func TestHotReloadCertBackoffRecoversSameTickSameSize(t *testing.T) {
	oldRetry := certReloadRetry
	certReloadRetry = 30 * time.Millisecond
	defer func() { certReloadRetry = oldRetry }()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	c1, err := get(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	keyMT := statMT(t, keyPath)

	// Generate the renewal pair in a sibling dir and capture its bytes.
	dir2 := t.TempDir()
	c2Path := filepath.Join(dir2, "cert.pem")
	k2Path := filepath.Join(dir2, "key.pem")
	writeTestCertPEM(t, c2Path, k2Path)
	newCert, err := os.ReadFile(c2Path)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := os.ReadFile(k2Path)
	if err != nil {
		t.Fatal(err)
	}

	// Break the cert IN PLACE with content padded to the renewal's exact
	// size, at a fixed mtime T. The failed reload records fp(T, len(newCert)).
	tick := time.Now().Add(time.Hour)
	garbage := "garbage" + strings.Repeat("\n", len(newCert)-len("garbage"))
	if err := os.WriteFile(certPath, []byte(garbage), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, time.Time{}, tick); err != nil {
		t.Fatal(err)
	}
	if c, err := get(nil); err != nil || !sameCert(c, c1) {
		t.Fatalf("broken reload must keep the last good pair, got err=%v", err)
	}

	// The renewal lands INSIDE THE SAME TICK, same size: the fingerprint
	// cannot see it.
	if err := os.WriteFile(certPath, newCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, time.Time{}, tick); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, time.Time{}, keyMT); err != nil {
		t.Fatal(err)
	}

	// Inside the backoff: fast cached path (no reload churn per handshake).
	if c, err := get(nil); err != nil || !sameCert(c, c1) {
		t.Fatal("inside the backoff window the cached pair must be served without reload")
	}

	// After the backoff: the renewal is picked up even though the
	// fingerprint NEVER changed.
	time.Sleep(50 * time.Millisecond)
	c2, err := get(nil)
	if err != nil {
		t.Fatalf("reload after backoff: %v", err)
	}
	if sameCert(c1, c2) {
		t.Fatal("same-tick, same-size repair pinned the old pair forever — the failed reload must be re-attempted on the certReloadRetry backoff")
	}
}

func statMT(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.ModTime()
}

// ---- consolidated from private_ca_trust_test.go ----

// Private-CA trust for HTTPS sensors: the documented SSL_CERT_FILE path.

// TestProbeHTTPPrivateCAFile pins the supported private-CA path
// end-to-end: a CA-signed (NOT self-signed) leaf reads as a loss by
// default, and PULSEMON_CA_FILE pointing at the CA bundle flips the
// verdict to UP — the mechanism README documents for step-ca-style
// internal roots, including inside the FROM scratch image (no /etc/ssl
// at all: the bundle IS the probe trust store). The same test asserts
// both directions, so only the bundle can be what flipped it.
func TestProbeHTTPPrivateCAFile(t *testing.T) {
	ct := newCertTracker()
	notAfter := time.Now().Add(48 * time.Hour)

	// CA + CA-signed leaf valid for 127.0.0.1 (mirrors testTLSChain, plus
	// the CA PEM we need on disk).
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pulsemon private CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pulsemon private-CA leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()

	// 1. Without the bundle: CA-signed, not self-signed -> loss (the
	// exact path step-ca users hit today).
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); !r.Lost {
		t.Fatal("CA-signed cert without a trust bundle read UP; the default probe trust store must not know this CA")
	}

	// 2. Same probe, CA bundle published via SSL_CERT_FILE -> UP.
	bundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PULSEMON_CA_FILE", bundle)
	if err := initProbeCA(); err != nil {
		t.Fatalf("initProbeCA: %v", err)
	}
	t.Cleanup(func() { probeCAPool = nil })
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); r.Lost {
		t.Fatalf("private-CA sensor with PULSEMON_CA_FILE=%s read lost (err=%v): the documented trust path is broken", bundle, r.Err)
	}
	// Loud failure on a bundle with no certificates (fail-loud contract).
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PULSEMON_CA_FILE", empty)
	if err := initProbeCA(); err == nil {
		t.Fatal("initProbeCA accepted a bundle with no certificates")
	}
}

// ---- consolidated from shutdown_close_test.go ----

// n4: when srv.Shutdown's 5s drain budget expires, Shutdown returns the
// ctx error and leaves the active connections OPEN — a handler that
// ignores its request context (a stuck third-party dial) would then run
// past the shutdown while the process tears down the worker and the DB.
// The Shutdown error branch must force-close the stragglers with
// srv.Close(). Source-shape pin (the n5.2 precedent): driving a real
// 5s drain timeout in a unit test is a slow, flaky way to pin a
// one-line teardown order.
func TestShutdownForciblyClosesOnDrainTimeout(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	s := string(src)
	i := strings.Index(s, "srv.Shutdown(shutdownCtx)")
	if i < 0 {
		t.Fatal("main.go: the srv.Shutdown(shutdownCtx) call is gone — the pin cannot locate the shutdown block")
	}
	// The shutdown block runs from the Shutdown call to the baseCancel
	// that follows it.
	block := s[i:]
	j := strings.Index(block, "baseCancel()")
	if j < 0 {
		t.Fatal("main.go: baseCancel() after the Shutdown call is gone — refusing to scan the rest of the file as the shutdown block")
	}
	block = block[:j]
	if !strings.Contains(block, "srv.Close()") {
		t.Fatal("the Shutdown timeout branch must srv.Close() the stragglers (Shutdown alone leaves active connections open past the drain budget)")
	}
}

// ---- consolidated from startlistener_test.go ----

// TestBindServeWithRetryFailsFastWhenNotRetrying pins the fail-fast
// contract: on normal startup (!retry) the FIRST bind failure (port conflict,
// EACCES on :443) must be fatal immediately. Gating the
// fatal on time.Now().After(deadline) would retry an immediate failure
// for a full 30s before dying — despite the comment saying "fail fast".
//
// bindFatal is stubbed to PANIC (not just record): the real log.Fatal exits
// the process, so a recording stub would return control to the retry loop
// and spin it forever.
func TestBindServeWithRetryFailsFastWhenNotRetrying(t *testing.T) {
	orig := bindFatal
	bindFatal = func(msg string) { panic(msg) }
	t.Cleanup(func() { bindFatal = orig })

	start := time.Now()
	var msg string
	func() {
		defer func() { msg, _ = recover().(string) }()
		bindServeWithRetry(false, make(chan struct{}), ":9299", func() error {
			return errors.New("bind: address already in use")
		})
	}()
	if msg == "" {
		t.Fatal("expected a fatal on the first bind failure in non-retry mode")
	}
	if !strings.Contains(msg, "address already in use") {
		t.Fatalf("fatal message %q must carry the bind error", msg)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("non-retry mode must fail fast, took %v", elapsed)
	}
}

// TestBindServeWithRetryDiesAtDeadline pins the zombie contract: in re-exec mode
// (retry), a bind that never succeeds must be fatal at the deadline.
// Logging "listener stopped" and returning normally would leave the
// process alive as a headless zombie — probe worker running, DB open, no
// listener, no self-recovery. (bindFatal stubbed to panic, same reason as
// above.)
func TestBindServeWithRetryDiesAtDeadline(t *testing.T) {
	origFatal := bindFatal
	origDeadline := reexecBindDeadline
	bindFatal = func(msg string) { panic(msg) }
	reexecBindDeadline = 700 * time.Millisecond
	t.Cleanup(func() { bindFatal = origFatal; reexecBindDeadline = origDeadline })

	attempts := 0
	start := time.Now()
	var msg string
	func() {
		defer func() { msg, _ = recover().(string) }()
		bindServeWithRetry(true, make(chan struct{}), "TLS: :443", func() error {
			attempts++
			return errors.New("bind: address already in use")
		})
	}()
	if msg == "" {
		t.Fatal("expected a fatal at the deadline in re-exec mode")
	}
	if !strings.Contains(msg, "address already in use") {
		t.Fatalf("fatal message %q must carry the bind error", msg)
	}
	if attempts < 2 {
		t.Fatalf("re-exec mode must retry the bind, got %d attempts", attempts)
	}
	if elapsed := time.Since(start); elapsed < 600*time.Millisecond {
		t.Fatalf("gave up before the deadline: %v", elapsed)
	}
}

// TestBindServeWithRetrySucceedsAfterRetries pins the re-exec happy path:
// the parent releases the port after a couple of attempts, the bind
// succeeds, and no fatal fires.
func TestBindServeWithRetrySucceedsAfterRetries(t *testing.T) {
	orig := bindFatal
	bindFatal = func(msg string) { t.Errorf("unexpected fatal: %s", msg) }
	t.Cleanup(func() { bindFatal = orig })

	attempts := 0
	bindServeWithRetry(true, make(chan struct{}), ":9299", func() error {
		attempts++
		if attempts < 3 {
			return errors.New("bind: address already in use")
		}
		return nil
	})
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (two failures then success)", attempts)
	}
}

// TestBindServeWithRetryNormalExits pins the success paths: a successful
// serve (nil) and a clean shutdown (http.ErrServerClosed) both return
// without a fatal — normal startup and shutdown are unchanged.
func TestBindServeWithRetryNormalExits(t *testing.T) {
	orig := bindFatal
	bindFatal = func(msg string) { t.Errorf("unexpected fatal: %s", msg) }
	t.Cleanup(func() { bindFatal = orig })

	bindServeWithRetry(false, make(chan struct{}), ":9299", func() error { return nil })
	bindServeWithRetry(true, make(chan struct{}), ":9299", func() error { return http.ErrServerClosed })
}

// TestFix_m2_UnreadableTLSPairIsFatal pins the unreadable-pair contract: a TLS pair that is
// CONFIGURED (env) but unreadable must go fatal (via certFatal) — the old
// behavior (WARNING + serve plain HTTP) silently ran plaintext when the
// operator believed TLS was on.
func TestFix_m2_UnreadableTLSPairIsFatal(t *testing.T) {
	t.Setenv("PULSEMON_CERT", "/nonexistent/cert.pem")
	t.Setenv("PULSEMON_KEY", "/nonexistent/key.pem")
	t.Setenv("PULSEMON_ALLOW_PLAINTEXT_FALLBACK", "")

	fatals := make(chan string, 1)
	oldCert, oldBind := certFatal, bindFatal
	// The stubs must NOT return: the real log.Fatal exits the process, so a
	// returning stub would let the listener's retry loop keep going and
	// fire the REAL fatal (restored by cleanup) 500ms later. select {}
	// mimics the non-returning semantics.
	certFatal = func(msg string) { fatals <- msg; select {} }
	bindFatal = func(msg string) { fatals <- msg; select {} } // must NOT be reached
	t.Cleanup(func() { certFatal, bindFatal = oldCert, oldBind })

	db, err := store.NewStore(filepath.Join(t.TempDir(), "m2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// The cert check (and its fatal) is SYNCHRONOUS in startListener, so
	// the blocking certFatal stub parks startListener's own
	// goroutine — run it detached and watch the channel from here.
	detachedSrv, _, _ := newHTTPServer(http.NewServeMux())
	go startListener(detachedSrv, db, make(chan struct{}))

	select {
	case msg := <-fatals:
		if !strings.Contains(msg, "/nonexistent/cert.pem") {
			t.Fatalf("fatal %q must name the missing cert", msg)
		}
		if !strings.Contains(msg, "PULSEMON_ALLOW_PLAINTEXT_FALLBACK") {
			t.Fatalf("fatal %q must mention the opt-out env", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("configured-but-unreadable TLS pair did not go fatal")
	}
}

// TestFix_m2_PlaintextFallbackEnv pins the opt-out: with
// PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 a configured-but-unreadable pair
// warns and falls through to the plain-HTTP listener (no certFatal).
// PULSEMON_ADDR points at an invalid port so the plain listener fails
// fast via bindFatal and the test leaves no listener behind.
func TestFix_m2_PlaintextFallbackEnv(t *testing.T) {
	t.Setenv("PULSEMON_CERT", "/nonexistent/cert.pem")
	t.Setenv("PULSEMON_KEY", "/nonexistent/key.pem")
	t.Setenv("PULSEMON_ALLOW_PLAINTEXT_FALLBACK", "1")
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:99999") // invalid port: fails even as root

	binds := make(chan string, 1)
	oldCert, oldBind := certFatal, bindFatal
	certFatal = func(msg string) { t.Errorf("unexpected certFatal: %s", msg) }
	// select {} after the send: a returning stub would let the retry loop
	// call bindFatal again (now the real one) and kill the test process.
	bindFatal = func(msg string) { binds <- msg; select {} }
	t.Cleanup(func() { certFatal, bindFatal = oldCert, oldBind })

	db, err := store.NewStore(filepath.Join(t.TempDir(), "m2b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	boundSrv, _, _ := newHTTPServer(http.NewServeMux())
	// startListener now BLOCKS until the first bind (or stop) — the
	// m6 onReady gate — so run it detached like the unreadable-pair
	// test above and watch the fatal channel.
	go startListener(boundSrv, db, make(chan struct{}))

	select {
	case msg := <-binds:
		if !strings.Contains(msg, "Listen (127.0.0.1:99999)") {
			t.Fatalf("bindFatal %q, want the plain-HTTP listen attempt", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 did not fall through to the plain-HTTP listener")
	}
}

// TestBindServeWithRetryHonorsShutdown is the stop pin: a
// re-exec child stuck in the bind-retry loop (parent still holding the
// port) that receives a shutdown must RETURN CLEANLY — ignoring stop
// would keep the loop going to the 45s deadline, where bindFatal's
// os.Exit(1) skipped runServer's deferred db.Close() mid-shutdown.
func TestBindServeWithRetryHonorsShutdown(t *testing.T) {
	origFatal := bindFatal
	bindFatal = func(msg string) { panic(msg) }
	t.Cleanup(func() { bindFatal = origFatal })

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		bindServeWithRetry(true, stop, ":9299", func() error {
			return errors.New("bind: address already in use")
		})
	}()
	// Let a couple of retry cycles elapse, then shut down.
	time.Sleep(120 * time.Millisecond)
	close(stop)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not stop the bind retry loop")
	}
}

// TestStartListenerConfiguresServerBeforeServeGoroutine is the
// mutation-race pin (source-shape): srv.Shutdown reads srv.Addr and
// srv.TLSConfig, so every `srv.* =` assignment in prepareListener (the
// synchronous configuration helper used by startListener) must sit
// OUTSIDE the serve goroutine's function literal — inside it, the write
// races the concurrent shutdown read. A behavioral race test cannot see
// this deterministically (the race only fires on the interleaving), so the
// pin parses the AST: zero srv.* assignments inside any FuncLit, at least
// one outside (positive control: the pin is not vacuous).
func TestStartListenerConfiguresServerBeforeServeGoroutine(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "prepareListener" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("prepareListener not found in main.go")
	}
	srvAssign := func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == "srv"
	}
	inFuncLit, total := 0, 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			ast.Inspect(fl, func(m ast.Node) bool {
				if as, ok := m.(*ast.AssignStmt); ok {
					for _, lhs := range as.Lhs {
						if srvAssign(lhs) {
							inFuncLit++
						}
					}
				}
				return true
			})
			return false
		}
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if srvAssign(lhs) {
					total++
				}
			}
		}
		return true
	})
	if total == 0 {
		t.Fatal("no srv.* assignments found in prepareListener — pin is vacuous")
	}
	if inFuncLit > 0 {
		t.Fatalf("%d srv.* assignment(s) inside the serve goroutine — they race srv.Shutdown", inFuncLit)
	}
}

// TestTLSServeAdvertisesHTTP2 is the ALPN pin, end to end: the
// real startListener path (env pair + stored port) must negotiate "h2"
// with an h2-capable client. Leaving NextProtos empty (tls.NewListener +
// srv.Serve) would leave ALPN never advertising h2, and every dashboard tab would ride
// multiple HTTP/1.1
// connections for its 5s polls.
func TestTLSServeAdvertisesHTTP2(t *testing.T) {
	certPEM, keyPEM, _ := makeTestCert(t, "rsa")
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	// A free port for the TLS listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	db, err := store.NewStore(filepath.Join(t.TempDir(), "h2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("listener_https_port", strconv.Itoa(port)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PULSEMON_CERT", certPath)
	t.Setenv("PULSEMON_KEY", keyPath)

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	defer close(stop)
	startListener(srv, db, stop)

	deadline := time.Now().Add(5 * time.Second)
	var conn *tls.Conn
	for {
		var c net.Conn
		var err error
		c, err = tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err == nil {
			conn = c.(*tls.Conn)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TLS listener never came up on port %d: %v", port, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer conn.Close()
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("ALPN negotiated %q, want h2 (without it the dashboard is forced onto HTTP/1.1)", got)
	}
}

// TestStartListenerWaitsForFirstBind pins the first-bind contract:
// startListener must
// not return until the socket is ACTUALLY bound — runServer fires
// onReady right after it returns, and the Windows service handler
// reports svc.Running from there. Returning before the bind completes
// (the bind in a background goroutine) would let the SCM see
// a Running service whose port was not yet listening. The port is held
// by a blocker (the re-exec-parent scenario), so the first bind cannot
// succeed: startListener must stay blocked while the port is held and
// return only once it is bound.
func TestStartListenerWaitsForFirstBind(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	addr := blocker.Addr().String()
	t.Setenv("PULSEMON_ADDR", addr)
	t.Setenv("PULSEMON_RESTARTING", "1") // a held port must retry, not be fatal
	origDeadline := reexecBindDeadline
	reexecBindDeadline = 10 * time.Second
	t.Cleanup(func() { reexecBindDeadline = origDeadline })

	db, err := store.NewStore(filepath.Join(t.TempDir(), "m6.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	srv, _, _ := newHTTPServer(http.NewServeMux())
	stop := make(chan struct{})
	defer close(stop)

	done := make(chan struct{})
	go func() {
		defer close(done)
		startListener(srv, db, stop)
	}()

	// While the port is held, startListener must NOT have returned.
	select {
	case <-done:
		t.Fatal("startListener returned before the port was bound (onReady would post Running to the SCM with an unbound socket)")
	case <-time.After(300 * time.Millisecond):
	}

	// Release the port: the bind succeeds and startListener must return.
	blocker.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("startListener did not return after the port was released")
	}

	// The socket is bound: a dial must connect.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("the socket must be bound once startListener returns: %v", err)
	}
	conn.Close()
}

// ---- consolidated from tls_atomic_install_test.go ----

// TestFix_m3_TLSPutAtomicInstall pins the atomic-install contract: a
// pair install that
// fails partway must leave the OLD pair and the stored port untouched.
// The key target is made a directory so the key rename cannot succeed
// — a non-atomic install would not survive the failing second write: it
// would already have saved the port and written the cert, leaving a
// mismatched pair that crash-loops the next boot.
func TestFix_m3_TLSPutAtomicInstall(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dataDir, "pulsemon.db"))

	db, err := store.NewStore(dbPathFromEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	dir := tlsDir(db)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldCert, oldKey, _ := makeTestCert(t, "ec")
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(oldCert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(oldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("listener_https_port", "443"); err != nil {
		t.Fatal(err)
	}

	// Make the KEY target a directory: renaming the temp key over it must
	// fail, so the install dies before anything is renamed into place.
	if err := os.Remove(filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "key.pem"), 0o700); err != nil {
		t.Fatal(err)
	}

	newCert, newKey, _ := makeTestCert(t, "rsa")
	body, _ := json.Marshal(map[string]any{"cert": newCert, "key": newKey, "port": 8443})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with failing key install = %d, want 500", w.Code)
	}

	// Old cert untouched.
	if b, err := os.ReadFile(filepath.Join(dir, "cert.pem")); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(b, []byte(oldCert)) {
		t.Errorf("cert.pem changed after a failed install")
	}
	// Key target still the directory (untouched).
	fi, err := os.Stat(filepath.Join(dir, "key.pem"))
	if err != nil || !fi.IsDir() {
		t.Errorf("key.pem target = %v, %v; want the directory untouched", fi, err)
	}
	// Port NOT persisted.
	if p := db.GetSetting("listener_https_port"); p != "443" {
		t.Errorf("listener_https_port = %q, want 443 (unchanged)", p)
	}
	// No temp litter left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "cert.pem" || e.Name() == "key.pem" {
			continue
		}
		t.Errorf("leftover %q in the tls dir after a failed install", e.Name())
	}
}

// ---- consolidated from tls_fd_leak_test.go ----

func countOpenFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("count fds: %v", err)
	}
	return len(ents)
}

// TestTLSInstallWriteFailureClosesTempFDs pins that a pair install that
// fails at the FIRST temp write releases both temp descriptors. The
// injected creator hands out read-only files, so tmpCert.Write fails
// with EBADF and install() returns before any explicit Close. Closing
// the temps only on the paths that reach the
// explicit closes would leak up to two fds per failed PUT on every early-return failure
// (the caller removes the names, not the descriptors).
func TestTLSInstallWriteFailureClosesTempFDs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("counts /proc/self/fd")
	}
	dataDir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dataDir, "pulsemon.db"))

	db, err := store.NewStore(dbPathFromEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	origTestBind := tlsTestBind
	tlsTestBind = func(network, addr string) error { return nil }
	t.Cleanup(func() { tlsTestBind = origTestBind })

	cert, key, _ := makeTestCert(t, "rsa")
	body, _ := json.Marshal(map[string]any{"cert": cert, "key": key})

	n := 0
	orig := tlsCreateTemp
	t.Cleanup(func() { tlsCreateTemp = orig })
	tlsCreateTemp = func(dir, _ string) (*os.File, error) {
		n++
		return os.OpenFile(filepath.Join(dir, fmt.Sprintf(".leaktest-%d.tmp", n)),
			os.O_RDONLY|os.O_CREATE, 0o600)
	}

	base := countOpenFDs(t)
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("install with failing temp write = %d, want 500", w.Code)
	}
	if after := countOpenFDs(t); after > base {
		t.Fatalf("failed TLS install leaked %d fd(s): temps closed only on explicit-close paths", after-base)
	}
}

// ---- consolidated from tls_fullchain_test.go ----

// m13: every PEM block in an uploaded chain must PARSE as a certificate,
// not just carry a CERTIFICATE header. The type-only check let a corrupt
// intermediate (garbage bytes under a valid header) pass validation, get
// written to disk, and fail later at the post-write re-validation with a
// 500 instead of a clean 400 at upload.
func TestFullchainRejectsCorruptIntermediate(t *testing.T) {
	leafPEM, _, _ := makeTestCert(t, "rsa")

	corrupt := leafPEM + "\n" + "-----BEGIN CERTIFICATE-----\n" +
		strings.Repeat("a", 64) +
		"\n-----END CERTIFICATE-----"
	if _, err := fullchainPEM(corrupt); err == nil {
		t.Fatal("fullchainPEM accepted a corrupt intermediate (a CERTIFICATE header over garbage bytes) — every block must parse")
	}

	// A corrupt RAW DER blob (no headers) is the same class of defect:
	// it must be a 400 at upload, not a 500 at the post-write re-validation.
	if _, err := fullchainPEM(strings.Repeat("b", 512)); err == nil {
		t.Fatal("fullchainPEM accepted a garbage raw-DER blob — it must parse the certificate")
	}
}

// Positive control: a multi-block input in which every block parses must
// still pass (the fix must not break fullchain uploads — the whole point
// of the function is to keep leaf + intermediates).
func TestFullchainAcceptsValidMultiBlockChain(t *testing.T) {
	leafPEM, _, _ := makeTestCert(t, "rsa")
	out, err := fullchainPEM(leafPEM + "\n" + leafPEM)
	if err != nil {
		t.Fatalf("a multi-block chain whose blocks all parse must pass: %v", err)
	}
	if n := countPEMBlocks(out); n != 2 {
		t.Fatalf("output blocks = %d, want 2 (the chain must keep every block)", n)
	}
}

// ---- consolidated from tls_payload_memo_test.go ----

// tlsPayload must not re-read and re-parse the cert file on EVERY GET
// /api/settings. The parse result is memoized keyed on
// (path, mtime, size): an upload rewrites the file with a new mtime, so
// the cache self-invalidates, while repeated settings reads stay free.
// This test pins the mtime contract: unchanged mtime ⇒ the cached cert
// is served even if the content changed underneath; newer mtime ⇒
// re-parse.

// testCertWithCN generates a self-signed cert PEM with the given CN
// (makeTestCert in tls_validate_test.go pins the CN to test.pulsemon).
func testCertWithCN(t *testing.T, cn string) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
}

// padPEM pads a PEM string with trailing newlines to exactly targetLen bytes.
// The PEM parser (tlsX509Cert) reads the first CERTIFICATE block and ignores
// trailing data, so padding is safe. It lets a test hold the (path, mtime,
// size) memo key's size constant across two different certs — the two random
// certs otherwise differ in ECDSA signature length by a byte or two, which
// made TestTlsPayloadMemoizesOnMtime flaky in CI.
func padPEM(t *testing.T, pem string, targetLen int) []byte {
	t.Helper()
	if len(pem) > targetLen {
		t.Fatalf("PEM is %d bytes, exceeds target %d (padding cannot shrink)", len(pem), targetLen)
	}
	b := []byte(pem)
	for len(b) < targetLen {
		b = append(b, '\n')
	}
	return b
}

func TestTlsPayloadMemoizesOnMtime(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	db, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	certPath := filepath.Join(filepath.Dir(dbPath), "tls", "cert.pem")
	keyPath := filepath.Join(filepath.Dir(dbPath), "tls", "key.pem")
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Two different certs, padded to a common size so the (path, mtime, size)
	// memo key's size is identical for both — this isolates the mtime
	// dimension. (The raw certs differ in ECDSA signature length by a byte or
	// two, which would make this test flaky in CI.)
	alphaPEM := testCertWithCN(t, "alpha.lan")
	bravoPEM := testCertWithCN(t, "bravo.lan")
	targetLen := len(alphaPEM)
	if len(bravoPEM) > targetLen {
		targetLen = len(bravoPEM)
	}
	if err := os.WriteFile(certPath, padPEM(t, alphaPEM, targetLen), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	origMTime := fi.ModTime()

	if info := srv.tlsPayload(); info.Subject != "alpha.lan" {
		t.Fatalf("initial payload subject = %q, want alpha.lan", info.Subject)
	}

	// Swap in the other cert (same size) and restore the original mtime:
	// unchanged mtime+size ⇒ the cached cert is served (a real upload sets a
	// new mtime AND size).
	if err := os.WriteFile(certPath, padPEM(t, bravoPEM, targetLen), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, origMTime, origMTime); err != nil {
		t.Fatal(err)
	}
	if info := srv.tlsPayload(); info.Subject != "alpha.lan" {
		t.Fatalf("memoized payload re-read the file despite unchanged mtime: subject = %q, want alpha.lan", info.Subject)
	}

	// Advance the mtime (what an upload does) → the cache must be
	// invalidated and the new cert served. Forward-stamp well clear of
	// origMTime: Windows filetime ticks are coarse enough that time.Now()
	// can land in the same bucket (the 2afc62c class for
	// TestHotReloadCertStatMemo — windows-triage-wave-2).
	stamp := time.Now().Add(10 * time.Second)
	if err := os.Chtimes(certPath, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if info := srv.tlsPayload(); info.Subject != "bravo.lan" {
		t.Fatalf("payload after mtime change = %q, want bravo.lan", info.Subject)
	}
}

// ---- consolidated from tls_selfsigned_policy_test.go ----

// selfSignedIPCert builds a genuinely self-signed cert (issuer == subject)
// whose ONLY SAN is ip, expiring 48h out — the shape an on-path attacker
// mints in milliseconds when spoofing target ip.
func selfSignedIPCert(t *testing.T, ip net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon self-signed policy test"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IPAddresses:           []net.IP{ip},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestVerifyHTTPCertRefusesSelfSignedWithUserinfo pins the MITM-credential
// gate: a target carrying userinfo (https://user:pass@host) must NOT be
// served by an unpinned self-signed cert. An on-path attacker minting a
// matching self-signed cert takes milliseconds, passes the exact-SAN check,
// and would harvest the Authorization: Basic *** header — the exact threat
// probeDialTLS's pre-request verification exists to stop. The control (same
// cert, same private host, NO userinfo) must stay accepted: that is the
// homelab pattern the self-signed allowance exists for.
func TestVerifyHTTPCertRefusesSelfSignedWithUserinfo(t *testing.T) {
	cert := selfSignedIPCert(t, net.ParseIP("192.168.1.50"))
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// Control: no userinfo, private IP, valid self-signed -> accepted.
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "192.168.1.50", nil, false); err != nil {
		t.Fatalf("control: self-signed for a private IP without userinfo rejected: %v", err)
	}
	// Credential-bearing target -> refused.
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "192.168.1.50", nil, true); err == nil {
		t.Fatal("self-signed cert ACCEPTED for a credential-bearing target — a minted matching cert would harvest the Basic auth header")
	}
}

// TestVerifyHTTPCertRefusesSelfSignedPublicIP pins the public-IP gate: a
// self-signed cert presented on a globally routable IP is not an
// operator's device — refused even without userinfo. Private IPs keep the
// homelab acceptance.
func TestVerifyHTTPCertRefusesSelfSignedPublicIP(t *testing.T) {
	pub := selfSignedIPCert(t, net.ParseIP("93.184.216.34"))
	pubLeaf, err := x509.ParseCertificate(pub.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHTTPCert([]*x509.Certificate{pubLeaf}, "93.184.216.34", nil, false); err == nil {
		t.Fatal("self-signed cert for a PUBLIC ip accepted — want refuse (pin via PULSEMON_CA_FILE)")
	}
	priv := selfSignedIPCert(t, net.ParseIP("10.0.0.5"))
	privLeaf, err := x509.ParseCertificate(priv.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHTTPCert([]*x509.Certificate{privLeaf}, "10.0.0.5", nil, false); err != nil {
		t.Fatalf("control: self-signed cert for a private ip rejected: %v", err)
	}
}

// TestIsPublicProbeIP pins the public/private classification that the
// self-signed gate keys on.
func TestIsPublicProbeIP(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"10.0.0.1", false},            // RFC1918
		{"172.16.5.5", false},          // RFC1918
		{"172.15.0.1", true},           // just below 172.16/12
		{"172.32.0.1", true},           // just above 172.16/12
		{"192.168.1.1", false},         // RFC1918
		{"127.0.0.1", false},           // loopback
		{"169.254.1.1", false},         // link-local
		{"0.0.0.0", false},             // 0.0.0.0/8
		{"8.8.8.8", true},              // public
		{"93.184.216.34", true},        // public
		{"::1", false},                 // IPv6 loopback
		{"fe80::1", false},             // IPv6 link-local
		{"fd00::1", false},             // ULA
		{"fc00::1", false},             // ULA
		{"2606:4700:4700::1111", true}, // public
		{"::ffff:10.0.0.1", false},     // IPv4-mapped, private
		{"::ffff:8.8.8.8", true},       // IPv4-mapped, public
		{"example.com", false},         // hostname: not an IP literal
		{"router.local", false},        // hostname: homelab pattern
	}
	for _, c := range cases {
		if got := isPublicProbeIP(c.in); got != c.want {
			t.Errorf("isPublicProbeIP(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestProbeHTTPSUserinfoRefusesSelfSigned is the END-TO-END pin of the MITM
// hole: an https://user:pass@ target presenting a matching self-signed cert
// must be a LOSS with ZERO request bytes written — the cert is refused in
// probeDialTLS before the transport writes the Authorization header. The
// same target without userinfo must stay UP (the homelab pattern the gate
// preserves).
func TestProbeHTTPSUserinfoRefusesSelfSigned(t *testing.T) {
	ct := newCertTracker()
	// testSelfSigned's SANs are 127.0.0.1 + localhost — the exact cert an
	// attacker would mint for this target.
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var authSeen int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authSeen++
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	// Control: no userinfo -> the self-signed homelab pattern is accepted.
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); r.Lost {
		t.Fatalf("control: no-userinfo probe of a self-signed target lost: %v", r.Err)
	}

	// Credential-bearing: refused BEFORE any request byte goes out.
	target := strings.Replace(srv.URL, "://", "://user:pass@", 1)
	if r := probeHTTP(context.Background(), target, 5*time.Second, ct); !r.Lost {
		t.Fatal("credential-bearing probe of a self-signed target SUCCEEDED — the Basic auth header was exposed to a minted cert")
	} else if r.Err == nil || !strings.Contains(r.Err.Error(), "credentials") {
		t.Errorf("refusal should name the credentials rule, got: %v", r.Err)
	}
	if authSeen != 0 {
		t.Errorf("server saw an Authorization header %d time(s) — the cert gate must reject before the request is written", authSeen)
	}
}

// TestProbeHTTPSUserinfoNeverRidesPooledConn pins the pool-keying gap in
// the MITM gate: the pool is keyed (scheme, host:port) — NO userinfo — so
// a self-signed cert accepted for a no-userinfo probe can sit in an idle
// conn, and a later credential-bearing probe to the same host would ride
// that conn and ship the Authorization: Basic *** header over a
// handshake that never ran the userinfo rules. Two no-userinfo probes
// prime the state (the first stamps cert.readTimes, the second leaves the
// idle conn in the pool); the userinfo probe must refuse with the
// credentials rule and write zero request bytes.
func TestProbeHTTPSUserinfoNeverRidesPooledConn(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var authSeen int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authSeen++
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	// Probe 1 (no userinfo): stamps cert.readTimes — its conn dies
	// (stale-cert fresh transport, DisableKeepAlives), so the pool is
	// still empty.
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); r.Lost {
		t.Fatalf("probe 1 lost: %v", r.Err)
	}
	// Probe 2 (no userinfo): readTimes is fresh, so this one rides the
	// POOLED transport and leaves its conn idle in the pool — the exact
	// state a MITM'd self-signed host presents.
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); r.Lost {
		t.Fatalf("probe 2 lost: %v", r.Err)
	}
	// Probe 3 (userinfo, same host): must refuse the self-signed cert
	// BEFORE any request byte — riding probe 2's pooled conn would
	// expose the Basic auth header.
	target := strings.Replace(srv.URL, "://", "://user:pass@", 1)
	if r := probeHTTP(context.Background(), target, 5*time.Second, ct); !r.Lost {
		t.Fatal("credential-bearing probe SUCCEEDED after a no-userinfo probe — it rode the pooled conn's self-signed handshake")
	} else if r.Err == nil || !strings.Contains(r.Err.Error(), "credentials") {
		t.Errorf("refusal should name the credentials rule, got: %v", r.Err)
	}
	if authSeen != 0 {
		t.Errorf("server saw an Authorization header %d time(s) — the pooled-conn handshake skipped the userinfo cert gate", authSeen)
	}
}

// ---- consolidated from tls_settings_m11_test.go ----

// M11 regression pins: rapid TLS PUT/DELETEs must schedule at most ONE restart
// (the atomic guard), and DELETE must remove key.pem before cert.pem so a
// partial failure never orphans the private key.

// TestScheduleTLSRestartDeduplicates pins M11 #1: only the FIRST rapid
// scheduleTLSRestart() schedules a restart; the rest are dropped by the atomic
// guard. Without the guard, two fast TLS changes schedule two independent
// restarts whose first SIGTERM/re-exec can fire mid-rename of the second
// install (booting onto a mismatched key/cert pair).
func TestScheduleTLSRestartDeduplicates(t *testing.T) {
	atomic.StoreInt32(&tlsRestartPending, 0)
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

	scheduleTLSRestart()
	scheduleTLSRestart() // deduplicated
	scheduleTLSRestart() // deduplicated

	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&calls) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // let any (incorrect) second/third fire

	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (rapid TLS changes scheduled multiple restarts)", n)
	}
}

// TestTLSSettingsDeleteRemovesKeyBeforeCert pins M11 #4 (source shape):
// handleTLSSettingsDelete must remove key.pem BEFORE cert.pem, so if the cert
// removal fails the key is still present (a retry completes) and the private
// key is never orphaned on disk.
func TestTLSSettingsDeleteRemovesKeyBeforeCert(t *testing.T) {
	src, err := os.ReadFile("tls_settings.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	keyIdx := strings.Index(s, `os.Remove(filepath.Join(dir, "key.pem"))`)
	certIdx := strings.Index(s, `os.Remove(filepath.Join(dir, "cert.pem"))`)
	if keyIdx < 0 || certIdx < 0 {
		t.Fatalf("key/cert removal not found in handleTLSSettingsDelete (key=%d cert=%d)", keyIdx, certIdx)
	}
	if keyIdx > certIdx {
		t.Fatalf("DELETE removes cert.pem before key.pem \u2014 a partial failure orphans the private key and 409s the retry")
	}
}

// ---- consolidated from tls_validate_test.go ----

// makeTestCert generates a self-signed cert + key for tests.
func makeTestCert(t *testing.T, keyType string) (certPEM, keyPEM string, keyTypePEM string) {
	t.Helper()
	var (
		priv any
		der  []byte
		kt   string
	)
	switch keyType {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv = k
		der, err = x509.MarshalPKCS8PrivateKey(k)
		kt = "PRIVATE KEY"
	case "ec":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv = k
		der, err = x509.MarshalPKCS8PrivateKey(k)
		kt = "PRIVATE KEY"
	default:
		t.Fatalf("unknown key type %q", keyType)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.pulsemon"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubKeyFromAny(priv), priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: kt, Bytes: der}))
	return certPEM, keyPEM, kt
}

func TestTLSValidatePair(t *testing.T) {
	certPEM, keyPEM, _ := makeTestCert(t, "rsa")

	// 1. Happy path: PEM with headers.
	if _, err := tlsValidatePair(certPEM, keyPEM); err != nil {
		t.Errorf("PEM pair: %v", err)
	}

	// 2. Raw base64 DER (no headers) — the user's format.
	certBlock, _ := pem.Decode([]byte(certPEM))
	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if _, err := tlsValidatePair(base64.StdEncoding.EncodeToString(certBlock.Bytes), base64.StdEncoding.EncodeToString(keyBlock.Bytes)); err != nil {
		t.Errorf("raw base64 pair: %v", err)
	}

	// 3. Base64 of the PEM text.
	if _, err := tlsValidatePair(base64.StdEncoding.EncodeToString([]byte(certPEM)), base64.StdEncoding.EncodeToString([]byte(keyPEM))); err != nil {
		t.Errorf("base64-of-PEM pair: %v", err)
	}

	// 4. Mismatched pair: cert from one key, key from another.
	otherCert, otherKey, _ := makeTestCert(t, "ec")
	if _, err := tlsValidatePair(certPEM, otherKey); err == nil {
		t.Error("mismatched pair: expected error, got nil")
	}
	_ = otherCert

	// 5. Garbage input.
	if _, err := tlsValidatePair("not a cert", keyPEM); err == nil {
		t.Error("garbage cert: expected error")
	}
	if _, err := tlsValidatePair(certPEM, "not a key"); err == nil {
		t.Error("garbage key: expected error")
	}
}

func TestParsePort(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		err  bool
	}{
		{"443", 443, false}, {"80", 80, false}, {"65535", 65535, false},
		{"0", 0, true}, {"65536", 0, true}, {"abc", 0, true}, {"", 0, true},
	} {
		got, err := parsePort(tc.in)
		if tc.err && err == nil {
			t.Errorf("parsePort(%q): expected error", tc.in)
		}
		if !tc.err && (err != nil || got != tc.want) {
			t.Errorf("parsePort(%q) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
}

// TestTLSValidatePairEd25519 is the Ed25519 regression: a valid
// Ed25519 cert+key (PKCS8 "PRIVATE KEY") must be accepted. pubKeyFromAny
// would pass the ed25519.PrivateKey through unchanged, so pubKeyEquals
// never matched and the pair was rejected as mismatched. A different
// Ed25519 key must still be refused.
func TestTLSValidatePairEd25519(t *testing.T) {
	gen := func() (ed25519.PublicKey, string) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return pub, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	pub, keyPEM := gen()
	_, otherKeyPEM := gen()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pulsemon.lan"},
		DNSNames:     []string{"pulsemon.lan"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	// Self-signed needs the private key; re-derive it from the PEM.
	blk, _ := pem.Decode([]byte(keyPEM))
	priv, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	if _, err := tlsValidatePair(certPEM, keyPEM); err != nil {
		t.Fatalf("valid Ed25519 pair rejected: %v", err)
	}
	if _, err := tlsValidatePair(certPEM, otherKeyPEM); err == nil {
		t.Fatal("mismatched Ed25519 key accepted, want error")
	}
}

// ---- consolidated from waithealthy_tls_test.go ----

// TestWaitHealthyReachesTLSServer locks the TLS-only contract: once a cert
// is installed, pulsemon serves HTTPS ONLY (the plain-HTTP port is not
// bound). waitHealthy must still find the service after `pulsemon update
// --restart` on a TLS-only install. An http://-only poll would hit
// connection refused -> false "service is down" after every cert
// change. A regression fails this test.
func TestWaitHealthyReachesTLSServer(t *testing.T) {
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok","sensors":1}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	t.Setenv("PULSEMON_ADDR", u.Host)

	oldTimeout := healthzTimeout
	healthzTimeout = 3 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	ok, detail := waitHealthy(nil)
	if !ok {
		t.Fatalf("waitHealthy = false against a TLS-only healthz endpoint, want true: %s", detail)
	}
	if hits == 0 {
		t.Fatal("no request reached the TLS server")
	}
}

// TestWaitHealthyReachesTLSOnConfiguredPort locks the TLS-reach contract: the
// production shape the old code could NEVER find. PULSEMON_ADDR is the
// plain port — which a TLS install does NOT bind at all — and the healthz
// answers on the CONFIGURED listener_https_port (custom, not 443). The old
// waitHealthy polled only the plain port, so `pulsemon update --restart`
// timed out and exited 1 on every TLS install. This test fails against the
// old code.
func TestWaitHealthyReachesTLSOnConfiguredPort(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "tlsport.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.Write([]byte(`{"status":"ok","sensors":1}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, httpsPort, _ := net.SplitHostPort(u.Host)
	if _, err := db.Exec(`INSERT INTO settings (setting_key, value) VALUES ('listener_https_port', ?)`, httpsPort); err != nil {
		t.Fatalf("set listener_https_port: %v", err)
	}

	// PULSEMON_ADDR points at a port nothing listens on: the TLS install
	// serves only the HTTPS port, so the plain port is dead by design.
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1")

	oldTimeout := healthzTimeout
	healthzTimeout = 3 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	ok, detail := waitHealthy(db)
	if !ok {
		t.Fatalf("waitHealthy = false for a TLS install on a configured port, want true: %s", detail)
	}
	if !strings.HasPrefix(detail, "https://") {
		t.Errorf("healthy via %q, want the https candidate", detail)
	}
}

// TestWaitHealthyIgnoresNonPulsemonAnswers locks the payload check: a 2xx
// from some OTHER service on a candidate port (a reverse proxy on 443, a
// stale process on the HTTP port) must NOT be mistaken for the monitor.
// Without the body check, polling several candidate ports would produce
// false "healthy" results on any box where a candidate port is shared.
func TestWaitHealthyIgnoresNonPulsemonAnswers(t *testing.T) {
	// A stand-in for "something else on the HTTP port": 200 OK, but no
	// pulsemon healthz payload.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"service":"caddy"}`))
	}))
	defer other.Close()
	u, _ := url.Parse(other.URL)

	// PULSEMON_ADDR points at the imposter: its 200-without-payload is the
	// case under test. The 443 candidates are refused on a normal test box.
	t.Setenv("PULSEMON_ADDR", u.Host)

	oldTimeout := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oldTimeout })

	ok, _ := waitHealthy(nil)
	if ok {
		t.Fatal("waitHealthy = true against a 2xx that is not pulsemon's healthz, want false")
	}
}

// ---- consolidated from batch2_m3_m8_test.go ----

// selfSignedDNSCert builds a genuinely self-signed cert (issuer == subject)
// whose ONLY SAN is the hostname — the shape a captive-portal / MITM mints for
// a public name.
func selfSignedDNSCert(t *testing.T, hostname string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: hostname},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		DNSNames:              []string{hostname},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return leaf
}

// m3: a self-signed cert served for a PUBLIC hostname from a globally routable
// peer IP must now be REFUSED (the old code judged the name, which
// isPublicProbeIP can't parse, so it was accepted). The same cert from a
// PRIVATE peer IP stays accepted (the homelab pattern), and a nil peer IP
// (non-TCP RemoteAddr) is refused since m3 W2-A.
func TestVerifyHTTPCertPublicHostnameSelfSignedByPeerIP(t *testing.T) {
	leaf := selfSignedDNSCert(t, "example.com")

	// Public peer IP + self-signed public hostname -> REFUSED (the m3 fix).
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "example.com", net.ParseIP("93.184.216.34"), false); err == nil {
		t.Fatal("self-signed cert for a public hostname served from a public peer IP must be refused (m3)")
	}

	// Private peer IP + self-signed hostname -> ACCEPTED (homelab pattern).
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "example.com", net.ParseIP("192.168.1.50"), false); err != nil {
		t.Fatalf("self-signed cert for a hostname served from a private peer IP must stay accepted: %v", err)
	}

	// Nil peer IP (non-TCP RemoteAddr) + self-signed hostname -> REFUSED
	// (m3, W2-A: was the legacy name-based acceptance — a fail-open).
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "example.com", nil, false); err == nil {
		t.Fatal("self-signed cert for a hostname with an unknown peer must fail closed (m3 W2-A)")
	}
}

// m8: probeHTTP must (a) evict the idle pool on ANY expiry change (not just a
// later one — a long-lived cert replaced by a shorter-lived one must also
// evict), and (b) close the pool OUTSIDE cert.mu (CloseIdleConnections can
// block and must not hold the global cert lock).
func TestProbeHTTPCertEvictAnyChangeOutsideLock(t *testing.T) {
	src := readSource(t, "http.go")
	// (a) the eviction condition is "any change" (not na.After). M7 renamed
	// the compared variable to firstHopCertNA (the FIRST hop's leaf expiry —
	// the cert the pooled hop-0 conn was handshaken against); the any-change
	// semantics are unchanged.
	if !regexp.MustCompile(`evict := havePrev && !firstHopCertNA\.Equal\(prevNA\)`).MatchString(src) {
		t.Fatal("probeHTTP must evict the idle pool on ANY expiry change (evict := havePrev && !firstHopCertNA.Equal(prevNA)), not only a later expiry")
	}
	if regexp.MustCompile(`if havePrev && firstHopCertNA\.After\(prevNA\)`).MatchString(src) {
		t.Fatal("the old later-only eviction (firstHopCertNA.After(prevNA)) is still present — a shorter-lived replacement never evicts")
	}
	// (b) the close is gated on `evict` (decided under the lock, closed outside).
	if !regexp.MustCompile(`if evict \{[\s\S]*?probeTransport\.CloseIdleConnections\(\)`).MatchString(src) {
		t.Fatal("probeHTTP must close the idle pool via `if evict { probeTransport.CloseIdleConnections() }` after releasing cert.mu")
	}
}

// ---- consolidated from m23_tls_rollback_test.go ----

func TestM23CertRenameFailureRollsBackKey(t *testing.T) {
	src := readSource(t, "tls_settings.go")
	iBranch := strings.Index(src, "if err := tlsCertRename(certName, certPath); err != nil {")
	if iBranch < 0 {
		t.Fatal("cert-rename failure branch not found — update this pin")
	}
	branch := src[iBranch : iBranch+900]
	if !strings.Contains(branch, `tlsRollbackFile(tlsDir(s.db), "key.pem"`) {
		t.Error("the cert-rename failure branch no longer restores only the key — the intact cert.pem must not be rewritten")
	}
	if strings.Contains(branch, "tlsRollbackPair(") {
		t.Error("the cert-rename failure branch rolled back the whole pair, rewriting the intact cert.pem")
	}
	if !strings.Contains(branch, "s.invalidateTLSCertCache()") {
		t.Error("the cert-rename failure branch no longer invalidates the cert memo (m23)")
	}
}

func TestM23MemoInvalidatedOnPutAndDelete(t *testing.T) {
	src := readSource(t, "tls_settings.go")
	if n := strings.Count(src, "s.invalidateTLSCertCache()"); n != 4 {
		t.Errorf("invalidateTLSCertCache call sites = %d, want 4 (cert-rename failure, port-save rollback, PUT success, DELETE) — a missing site serves a stale memo (m23)", n)
	}
	// The DELETE response must carry the post-delete payload: the
	// frontend re-renders the TLS panel from it (stored port included).
	iDel := strings.Index(src, `"status":     "removed"`)
	if iDel < 0 {
		t.Fatal("DELETE respBody anchor not found — update this pin")
	}
	seg := src[iDel : iDel+400]
	if !strings.Contains(seg, `tlsPayloadCtx(r.Context())`) {
		t.Error("the DELETE response no longer carries the tls payload (m35-delete-tls-payload)")
	}
}

func TestM23InvalidateClearsMemo(t *testing.T) {
	s := &Server{tlsCert: tlsCertMemo{path: "/data/tls/cert.pem", cert: &x509.Certificate{}}}
	s.invalidateTLSCertCache()
	if s.tlsCert.path != "" || s.tlsCert.cert != nil {
		t.Error("invalidateTLSCertCache left the memo populated — a same-size/same-tick replacement would serve the stale cert (m23)")
	}
}

// ---- consolidated from listener_bind_test.go ----
func TestBindListenerWithRetryReturnsBindError(t *testing.T) {
	want := errors.New("bind failed")
	ln, err := bindListenerWithRetry(false, make(chan struct{}), func() (net.Listener, error) {
		return nil, want
	})
	if ln != nil {
		t.Fatal("bind error returned a listener")
	}
	if !errors.Is(err, want) {
		t.Fatalf("bind error = %v, want %v", err, want)
	}
}

func TestBindListenerWithRetryHonorsShutdownBeforeBind(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	called := false
	ln, err := bindListenerWithRetry(true, stop, func() (net.Listener, error) {
		called = true
		return nil, errors.New("must not dial after stop")
	})
	if ln != nil || err != nil {
		t.Fatalf("shutdown before bind returned (%v, %v), want (nil, nil)", ln, err)
	}
	if called {
		t.Fatal("bind was attempted after shutdown")
	}
}

func TestStartBoundListenerServesPreboundSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bound-ok"))
	})
	srv := &http.Server{Handler: mux}
	stop := make(chan struct{})
	defer close(stop)
	defer srv.Close()
	setup := listenerSetup{srv: srv, addr: ln.Addr().String(), stop: stop, label: ln.Addr().String()}
	bound := make(chan bool, 1)
	go func() { bound <- startBoundListener(setup, ln) }()
	select {
	case ok := <-bound:
		if !ok {
			t.Fatal("pre-bound listener was not reported bound")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("startBoundListener did not report the pre-bound socket")
	}
	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "bound-ok" {
		t.Fatalf("response body = %q, want bound-ok", body)
	}
	_ = srv.Shutdown(context.Background())
}

func TestStartBoundListenerShutdownReleasesPreboundSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv := &http.Server{Handler: http.NewServeMux()}
	stop := make(chan struct{})
	close(stop)
	setup := listenerSetup{srv: srv, addr: addr, stop: stop, label: addr}
	if startBoundListener(setup, ln) {
		t.Fatal("shutdown before serving reported a bound server")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		probe, err := net.Listen("tcp", addr)
		if err == nil {
			_ = probe.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pre-bound socket was not released: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunServerReturnsBindFailure(t *testing.T) {
	src := readSource(t, "main.go")
	start := strings.Index(src, "func runServer(")
	if start < 0 {
		t.Fatal("runServer not found")
	}
	body := src[start:]
	if !strings.Contains(body, "onReady func()) error {") {
		t.Fatal("runServer must return bind failures to its platform entry point")
	}
	if !strings.Contains(body, `return fmt.Errorf("listen (%s): %w"`) {
		t.Fatal("runServer must return the listener bind error")
	}
}

// ---- consolidated from tls_bundle_test.go ----
func TestTLSCertScansPastLeadingPEMBlocks(t *testing.T) {
	certPEM, keyPEM, _ := makeTestCert(t, "ec")
	leading := string(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{1, 2, 3}}))
	bundle := leading + keyPEM + certPEM
	path := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := tlsX509Cert(path)
	if err != nil {
		t.Fatalf("tlsX509Cert rejected a bundle with leading non-certificate blocks: %v", err)
	}
	if cert.Subject.CommonName != "test.pulsemon" {
		t.Fatalf("subject = %q, want test.pulsemon", cert.Subject.CommonName)
	}
}

func TestTLSCertReadIsCapped(t *testing.T) {
	certPEM, _, _ := makeTestCert(t, "ec")
	path := filepath.Join(t.TempDir(), "cert.pem")
	oversized := append(bytes.Repeat([]byte("x"), 1<<20), []byte("\n"+certPEM)...)
	if err := os.WriteFile(path, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsX509Cert(path); err == nil {
		t.Fatal("tlsX509Cert accepted a certificate beyond the 1 MiB read cap")
	}
}
