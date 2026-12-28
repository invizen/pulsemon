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
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func testTLSChain(t *testing.T, notAfter time.Time) (cert tls.Certificate, pool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon test CA"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkixName("pulsemon test leaf"),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}

func pkixName(cn string) pkix.Name {
	return pkix.Name{CommonName: cn}
}

// TestProbeHTTPSuccess: 2xx → not lost, status recorded, IP resolved.
func TestProbeHTTPSuccess(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("200 response marked lost: %+v", r)
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200", r.Status)
	}
	if r.IP == "" {
		t.Error("resolved IP empty, want 127.0.0.1")
	}
	if r.Err != nil {
		t.Errorf("unexpected transport error: %v", r.Err)
	}
}

// TestProbeHTTPFollowsRedirect: a 3xx chain is followed and the FINAL status
// decides. / → 302 → /other (200) is UP with status 200, which is the
// common shape of a web UI that redirects to its login page.
func TestProbeHTTPFollowsRedirect(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/other", http.StatusFound) // 302
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("redirect chain ending in 200 marked loss, want up")
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200 (final hop)", r.Status)
	}
}

// TestProbeHTTPRedirectLoopIsLoss: a host that redirects forever must not
// hang the probe — the cap leaves the last 3xx as the terminal status (loss).
func TestProbeHTTPRedirectLoopIsLoss(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path+"/", http.StatusFound) // 302 to self-ish, forever
	}))
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("redirect loop marked up, want loss")
	}
	if r.Status == nil || *r.Status != http.StatusFound {
		t.Fatalf("status = %v, want 302 (last hop)", r.Status)
	}
}

// TestProbeHTTPErrorsAreLoss: 4xx/5xx responses are losses, code recorded.
func TestProbeHTTPErrorsAreLoss(t *testing.T) {
	ct := newCertTracker()
	for _, code := range []int{http.StatusNotFound, http.StatusServiceUnavailable} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "x", code)
		}))
		r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
		srv.Close()
		if !r.Lost {
			t.Errorf("status %d marked up, want loss", code)
		}
		if r.Status == nil || *r.Status != code {
			t.Errorf("status = %v, want %d", r.Status, code)
		}
	}
}

// TestProbeHTTPTimeout: a slow handler must produce a clean loss with no
// status code when the per-probe deadline fires first.
func TestProbeHTTPTimeout(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	start := time.Now()
	r := probeHTTP(context.Background(), srv.URL, 400*time.Millisecond, ct)
	if !r.Lost {
		t.Fatalf("slow handler marked up, want loss")
	}
	if r.Status != nil {
		t.Errorf("status = %v, want nil (no response before deadline)", *r.Status)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("probe took %v, want ~400ms deadline", time.Since(start))
	}
}

// TestProbeHTTPUntrustedCACert: a cert from a CA that is NOT in the system
// roots is rejected (it is not self-signed, so verifyHTTPCert's allowance
// does not apply). The probe is a LOSS, but the presented cert is still
// captured so the card can show its expiry.
func TestProbeHTTPUntrustedCACert(t *testing.T) {
	ct := newCertTracker()
	// 2-day expiry: well inside the warning window.
	notAfter := time.Now().Add(48 * time.Hour)
	cert, pool := testTLSChain(t, notAfter)
	_ = pool // not trusted by the default client — that's the point

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("untrusted-CA cert marked up, want loss (verification failed)")
	}
	if r.CertExpiry == nil {
		t.Fatal("CertExpiry = nil, want the cert's NotAfter from the presented certs")
	}
	if diff := r.CertExpiry.Sub(notAfter); diff > time.Minute || diff < -time.Minute {
		t.Errorf("CertExpiry = %v, want ~%v", r.CertExpiry, notAfter)
	}
}

// testSelfSigned builds a genuinely self-signed cert (issuer == subject)
// valid for 127.0.0.1, expiring at notAfter. A self-signed cert is the
// homelab case verifyHTTPCert is meant to ACCEPT (when host + expiry hold).
func testSelfSigned(t *testing.T, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon test self-signed"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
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

// testSelfSignedSerial is testSelfSigned with an explicit serial, so two
// certs can share an expiry but differ by serial — the load balancer / CDN
// cert-rotation case the multi-cert pool-eviction pin needs (testSelfSigned
// is fixed to serial 1).
func testSelfSignedSerial(t *testing.T, serial int64, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkixName("pulsemon test self-signed"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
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

// selfSignedTLSForHost builds a genuinely self-signed tls.Certificate
// (issuer == subject) whose ONLY SAN is the DNS name host — no IP SAN —
// expiring 48h out. The no-IP-SAN property is what makes it a clean
// cross-host redirect test: verification against the pinned IP must fail,
// verification against the hostname must succeed. (testSelfSigned is fixed
// to 127.0.0.1/localhost; this one is parameterized by hostname.)
func selfSignedTLSForHost(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon test self-signed"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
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

// TestProbeHTTPSelfSignedAccepted: a valid self-signed cert whose host
// matches the target is ACCEPTED — the probe is UP and the expiry is
// captured. This is the homelab self-signed web-UI case the feature targets.
func TestProbeHTTPSelfSignedAccepted(t *testing.T) {
	ct := newCertTracker()
	notAfter := time.Now().Add(48 * time.Hour)
	cert := testSelfSigned(t, notAfter)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("valid self-signed cert marked loss, want up: err=%v", r.Err)
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200", r.Status)
	}
	if r.CertExpiry == nil {
		t.Fatal("CertExpiry = nil, want the self-signed cert's NotAfter")
	}
	if diff := r.CertExpiry.Sub(notAfter); diff > time.Minute || diff < -time.Minute {
		t.Errorf("CertExpiry = %v, want ~%v", r.CertExpiry, notAfter)
	}
}

// TestProbeHTTPEndToEndSNIRequired: a TLS server that presents its cert ONLY
// when the client sends the right SNI — the Cloudflare-fronted-host behavior
// that broke v0.4.0. probeDialTLS must set ServerName so the SNI is on the
// wire; without it the handshake fails with "remote error: tls: handshake
// failure" and every HTTPS sensor on an SNI-dependent host reads down. The
// target is a hostname (localhost), not an IP literal, because IP literals
// never carry SNI (RFC 6066 §3) and so cannot exercise this path.
func TestProbeHTTPEndToEndSNIRequired(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hi.ServerName != "localhost" {
				return nil, errors.New("server requires SNI=localhost, got " + hi.ServerName)
			}
			return &cert, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	r := probeHTTP(context.Background(), url, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("SNI-dependent host marked loss (probeDialTLS not sending SNI): %v", r.Err)
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200", r.Status)
	}
}

// TestProbeHTTPSelfSignedExpiredRejected: a self-signed cert that is
// EXPIRED is still rejected — self-signed acceptance enforces expiry. The
// probe is a loss and the cert expiry is captured.
func TestProbeHTTPSelfSignedExpiredRejected(t *testing.T) {
	ct := newCertTracker()
	notAfter := time.Now().Add(-24 * time.Hour) // already expired
	cert := testSelfSigned(t, notAfter)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("expired self-signed cert marked up, want loss (expiry enforced)")
	}
	if r.CertExpiry == nil {
		t.Fatal("CertExpiry = nil, want the expired cert's NotAfter")
	}
}

// TestProbeHTTPUntrustedCertSendsNoRequest: an untrusted cert must abort
// the handshake BEFORE any request bytes are written. An InsecureSkipVerify +
// post-Do verifyHTTPCert design would send the full request —
// including an Authorization: Basic *** derived from a user:pass@
// target's userinfo (docs/DEFERRED.md documents such targets) — to the
// unverified peer before rejecting it; an ARP/DNS spoofer on the LAN
// collected the credentials while the probe "correctly" read lost. This
// test fails on that code: the server's handler runs (request received)
// before the post-hoc verify rejects.
func TestProbeHTTPUntrustedCertSendsNoRequest(t *testing.T) {
	ct := newCertTracker()
	var gotRequests int32
	cert, _ := testTLSChain(t, time.Now().Add(48*time.Hour)) // untrusted CA

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&gotRequests, 1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("untrusted-CA cert marked up, want loss")
	}
	if n := atomic.LoadInt32(&gotRequests); n != 0 {
		t.Fatalf("server received %d request(s) despite failed verification — request sent before cert check", n)
	}
	// The card's expiry note survives the handshake abort: the failing
	// leaf's NotAfter rides back on the typed certVerifyError.
	if r.CertExpiry == nil {
		t.Error("CertExpiry = nil, want the failing cert's NotAfter (card expiry note)")
	}
}

// TestProbeHTTPRedirectHopUntrustedCertSendsNoRequest: verification is
// per-handshake, so a redirect HOP to an untrusted https target is refused
// at the hop's handshake — its handler never runs. A post-hoc
// check judging only the FINAL hop's cert would never verify a bad intermediate hop
// at all (the request to it would be written regardless).
func TestProbeHTTPRedirectHopUntrustedCertSendsNoRequest(t *testing.T) {
	ct := newCertTracker()
	var hopRequests int32
	cert, _ := testTLSChain(t, time.Now().Add(48*time.Hour))

	hop := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hopRequests, 1)
		w.WriteHeader(http.StatusOK)
	}))
	hop.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	hop.StartTLS()
	defer hop.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, hop.URL, http.StatusFound) // 302 → untrusted https hop
	}))
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("redirect to untrusted https hop marked up, want loss")
	}
	if n := atomic.LoadInt32(&hopRequests); n != 0 {
		t.Fatalf("untrusted https hop received %d request(s) — hop cert not verified before the request", n)
	}
}

// TestProbeHTTPIPMismatchSelfSignedRejected: an IP-literal target is
// verified against the URL's host, not whatever the handshake SNI carried
// (empty for IP literals — see TestVerifyConnectionServerNameBlanksIPLiterals):
// a self-signed cert for 10.9.9.9 presented on 127.0.0.1 must be rejected.
// This is the case the VerifyConnection-based fix would have gotten wrong
// (empty ServerName → no host to verify against).
func TestProbeHTTPIPMismatchSelfSignedRejected(t *testing.T) {
	ct := newCertTracker()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon test self-signed"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("10.9.9.9")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !r.Lost {
		t.Fatalf("self-signed cert for a DIFFERENT IP accepted on 127.0.0.1, want loss")
	}
}

// TestVerifyConnectionServerNameBlanksIPLiterals: documents the stdlib
// behavior that rules out the "obvious" fix for verify-before-write —
// tls.Config.VerifyConnection judging cs.ServerName. On this Go version
// the CLIENT's ConnectionState.ServerName is the SNI name, and
// hostnameInSNI (crypto/tls, RFC 6066 §3) blanks IP literals: an
// https://IP handshake reports ServerName "" (hostnames report the name).
// So a VerifyConnection-based verifyHTTPCert(presented, cs.ServerName)
// would reject EVERY https://IP target. That is why probeDialTLS verifies
// at dial time against the dial address's host instead. Verified on the
// toolchain's Go (go.mod: go 1.26); if a future Go populates cs.ServerName
// for IP literals, this test fails — re-evaluate the simpler hook then.
func TestVerifyConnectionServerNameBlanksIPLiterals(t *testing.T) {
	var mu sync.Mutex
	var names []string
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					mu.Lock()
					names = append(names, cs.ServerName)
					mu.Unlock()
					return nil
				},
			},
		},
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.StartTLS()
	defer srv.Close()

	resp, err := client.Get(srv.URL) // https://127.0.0.1:PORT
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(names) != 1 {
		t.Fatalf("VerifyConnection called %d times, want 1", len(names))
	}
	if names[0] != "" {
		t.Errorf("client cs.ServerName for IP-literal URL = %q, want \"\" (the premise that blocks the VerifyConnection approach)", names[0])
	}
}

// probeConnCount runs three probes against srv and returns how many
// DISTINCT client connections the server saw (by source address: a reused
// connection keeps its source port, a fresh one gets a new ephemeral port).
func probeConnCount(t *testing.T, url string, seen map[string]bool, mu *sync.Mutex, ct *certTracker) int {
	t.Helper()
	for i := 0; i < 3; i++ {
		r := probeHTTP(context.Background(), url, 5*time.Second, ct)
		if r.Lost {
			t.Fatalf("probe %d lost: %v", i, r.Err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	return len(seen)
}

// TestProbeHTTPKeepAlive: three plain-HTTP probes to the same host must reuse
// one TCP connection. This pins the bounded body-drain — without it,
// net/http discards the connection after an unread body and every probe
// reconnects. (HTTPS deliberately does NOT reuse — see
// TestProbeHTTPTLSFreshHandshake.)
func TestProbeHTTPKeepAlive(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	if n := probeConnCount(t, srv.URL, seen, &mu, ct); n != 1 {
		t.Fatalf("server saw %d distinct client connections over 3 same-host probes, want 1 (keep-alive reuse)", n)
	}
}

// TestProbeHTTPTLSFreshHandshake: the first HTTPS probe to a host forces a
// fresh TLS handshake (no cert in ct.readTimes), and subsequent probes
// within the freshness window (10 min) reuse the pooled connection — saving the
// handshake cost while keeping the cert as fresh as the pool's
// IdleConnTimeout. This replaces the old per-probe-fresh-handshake test
// (M5), which paid one handshake per probe.
func TestProbeHTTPTLSFreshHandshake(t *testing.T) {
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))

	// Fresh (empty) tracker: the first probe finds no cert record and
	// forces a fresh handshake, exactly as clearing the map used to.
	ct := newCertTracker()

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
	if n := probeConnCount(t, srv.URL, seen, &mu, ct); n != 2 {
		t.Fatalf("server saw %d distinct client connections over 3 HTTPS probes, want 2 (probe 1 fresh+closed, probes 2-3 reuse probe 2's pooled conn)", n)
	}
}

// TestVerifyHTTPCert: direct unit coverage of the self-signed allowance —
// valid self-signed accepted, expired self-signed rejected, and an empty
// presented slice (plain HTTP) accepted with nothing to verify.
func TestVerifyHTTPCert(t *testing.T) {
	valid := testSelfSigned(t, time.Now().Add(48*time.Hour))
	expired := testSelfSigned(t, time.Now().Add(-24*time.Hour))

	// Parse the leaf certs out of the tls.Certificates for verifyHTTPCert.
	leaf, _ := x509.ParseCertificate(valid.Certificate[0])
	expLeaf, _ := x509.ParseCertificate(expired.Certificate[0])

	// Valid self-signed matching 127.0.0.1 -> accepted.
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "127.0.0.1", nil, false); err != nil {
		t.Errorf("valid self-signed rejected: %v", err)
	}
	// Expired self-signed -> rejected (self-signed acceptance enforces expiry).
	if err := verifyHTTPCert([]*x509.Certificate{expLeaf}, "127.0.0.1", nil, false); err == nil {
		t.Error("expired self-signed accepted, want reject")
	}
	// No presented certs: verifyHTTPCert runs only inside the TLS dial, so
	// zero peer certs is a handshake that proved nothing -> fail closed
	// (m3, W2-A; was accepted as "plain HTTP").
	if err := verifyHTTPCert(nil, "127.0.0.1", nil, false); err == nil {
		t.Error("empty presented certs accepted, want fail-closed")
	}
	// Wrong host -> rejected.
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "10.9.9.9", nil, false); err == nil {
		t.Error("wrong-host self-signed accepted, want reject")
	}
}

// TestVerifyHTTPCertSelfSignedExactMatchOnly: BOTH verification branches
// require an EXACT hostname (or IP) match — NO www/bare variant fallback.
// The operator generated a self-signed cert and controls its SANs, so a
// homelab cert carries the probed hostname itself; a www-variant SAN is a
// public-CDN pattern that must not be accepted, where hostname match is the
// only security control (no CA chain). Self-signed certs are used so the
// test is fully deterministic (no system trust store).
//
// A www fallback (once restricted to the system-trusted path) is gone
// from there too, so exact matching applies everywhere (see
// TestVerifyHTTPCertNoWWWVariant).
func TestVerifyHTTPCertSelfSignedExactMatchOnly(t *testing.T) {
	certFor := func(dns ...string) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkixName("pulsemon test exact"),
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			DNSNames:              dns,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("cert: %v", err)
		}
		return x509MustParse(t, der)
	}
	wwwCert := certFor("www.example.com")
	bareCert := certFor("example.com")

	// Exact match still works (no fallback needed).
	if err := verifyHTTPCert([]*x509.Certificate{wwwCert}, "www.example.com", lanPeer, false); err != nil {
		t.Errorf("exact match rejected: %v", err)
	}
	if err := verifyHTTPCert([]*x509.Certificate{bareCert}, "example.com", lanPeer, false); err != nil {
		t.Errorf("exact match rejected: %v", err)
	}
	// www-variant SAN vs bare target -> now REJECTED on the self-signed path
	// (the www fallback is system-trusted-only).
	if err := verifyHTTPCert([]*x509.Certificate{wwwCert}, "example.com", lanPeer, false); err == nil {
		t.Error("bare target vs www SAN accepted, want reject (no www fallback on self-signed)")
	}
	// bare SAN vs www target -> now REJECTED on the self-signed path.
	if err := verifyHTTPCert([]*x509.Certificate{bareCert}, "www.example.com", lanPeer, false); err == nil {
		t.Error("www target vs bare SAN accepted, want reject (no www fallback on self-signed)")
	}
	// A different domain must NOT be accepted.
	if err := verifyHTTPCert([]*x509.Certificate{wwwCert}, "other.com", lanPeer, false); err == nil {
		t.Error("unrelated host accepted, want reject")
	}
}

// TestVerifyHTTPCertNoWWWVariant: the www/bare variant fallback is gone
// from the SYSTEM-TRUSTED branch too,
// so a certificate covering only the www variant no longer passes for the
// bare target (or vice versa) on ANY branch — matching what a browser does.
// A monitoring tool must not be more permissive than the user's browser: a
// www-only cert for a bare host is a real misconfiguration the operator
// should be alerted to, not silently accepted.
//
// Self-signed certs are used so the test is deterministic (no system trust
// store). Both cross-variant directions must be rejected; the exact-match
// controls must be accepted. If this ever fails, a www-variant acceptance
// path has been re-introduced — restore exact matching (see F13 in
// verifyHTTPCert's doc).
func TestVerifyHTTPCertNoWWWVariant(t *testing.T) {
	wwwOnly := selfSignedWithSANs(t, nil, []string{"www.example.com"})
	bareOnly := selfSignedWithSANs(t, nil, []string{"example.com"})

	// Control: exact match is accepted.
	if err := verifyHTTPCert([]*x509.Certificate{wwwOnly}, "www.example.com", lanPeer, false); err != nil {
		t.Errorf("exact www match rejected: %v", err)
	}
	if err := verifyHTTPCert([]*x509.Certificate{bareOnly}, "example.com", lanPeer, false); err != nil {
		t.Errorf("exact bare match rejected: %v", err)
	}
	// F13: www-only cert vs bare target -> REJECTED (was accepted pre-F13 on
	// the system-trusted branch).
	if err := verifyHTTPCert([]*x509.Certificate{wwwOnly}, "example.com", lanPeer, false); err == nil {
		t.Error("www-only cert accepted for bare target, want reject (F13: no www variant fallback)")
	}
	// F13: bare-only cert vs www target -> REJECTED.
	if err := verifyHTTPCert([]*x509.Certificate{bareOnly}, "www.example.com", lanPeer, false); err == nil {
		t.Error("bare-only cert accepted for www target, want reject (F13: no www variant fallback)")
	}
}

func x509MustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

// selfSignedWithSANs builds a genuine self-signed cert with the given SANs
// (parsed), for direct verifyHTTPCert unit tests. 48h validity.
func selfSignedWithSANs(t *testing.T, ips []net.IP, dns []string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkixName("pulsemon test self-signed"),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IPAddresses:           ips,
		DNSNames:              dns,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	return x509MustParse(t, der)
}

// TestVerifyHTTPCertIPLiteral: regression guard settling the "DNSName can't
// match IP SANs" misdiagnosis. x509.Verify routes a DNSName that parses as
// an IP to IP-SAN-only matching (RFC 6125 B.2) — it does NOT fall back to
// DNS SANs. Pins:
//   - self-signed cert with a matching IP SAN → accepted,
//   - self-signed cert with a non-matching IP SAN → rejected,
//   - DNS-only SAN vs an IP target → rejected (no DNS fallback),
//   - UNTRUSTED-CA cert with a matching IP SAN → rejected.
//
// The last case is what a naive "leaf.VerifyHostname(host)" check would
// accept (VerifyHostname does NO trust validation), which is why that
// approach must not replace the InsecureSkipVerify + manual-verify design:
// "untrusted CA = loss" is a load-bearing property.
func TestVerifyHTTPCertIPLiteral(t *testing.T) {
	ipCert := selfSignedWithSANs(t, []net.IP{net.ParseIP("10.1.2.3")}, nil)
	dnsCert := selfSignedWithSANs(t, nil, []string{"internal.example.com"})

	// Matching IP SAN → accepted (branch (b), self-signed + IP SAN).
	if err := verifyHTTPCert([]*x509.Certificate{ipCert}, "10.1.2.3", nil, false); err != nil {
		t.Errorf("self-signed cert with matching IP SAN rejected: %v", err)
	}
	// Non-matching IP → rejected.
	if err := verifyHTTPCert([]*x509.Certificate{ipCert}, "10.9.9.9", nil, false); err == nil {
		t.Error("self-signed cert with non-matching IP SAN accepted")
	}
	// DNS-only SAN vs an IP target: the IP literal must be matched against
	// IP SANs only; a DNS SAN for internal.example.com must NOT cover it.
	if err := verifyHTTPCert([]*x509.Certificate{dnsCert}, "10.1.2.3", nil, false); err == nil {
		t.Error("DNS-only cert accepted for an IP target (DNS fallback must not exist)")
	}
	// Untrusted CA (throwaway, not in system roots) whose leaf carries a
	// matching IP SAN → rejected. testTLSChain's leaf is exactly this:
	// CA-signed, IPAddresses [127.0.0.1]. VerifyHostname alone would accept
	// it — this assertion is the guard against that regression.
	leafCert, _ := testTLSChain(t, time.Now().Add(48*time.Hour))
	leaf, err := x509.ParseCertificate(leafCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse test leaf: %v", err)
	}
	if err := verifyHTTPCert([]*x509.Certificate{leaf}, "127.0.0.1", nil, false); err == nil {
		t.Error("untrusted-CA cert with matching IP SAN accepted (trust validation lost)")
	}
}

// TestProbeHTTPPublicCertWithIntermediate: regression guard for the
// system-trust branch. Real web servers (CDN front ends) present a LEAF +
// INTERMEDIATE chain to a trusted root; chain building requires that
// intermediate, and verifyHTTPCert must feed it to Verify via
// Intermediates. The v0.1.29 bug checked the leaf against system roots
// with an EMPTY Intermediates pool, so every such cert read "not trusted"
// and the probe was a loss — even though a standard TLS client accepts it.
// The regression's signature is the exact "not trusted" error; a network
// failure is a different error and just skips the test.
func TestProbeHTTPPublicCertWithIntermediate(t *testing.T) {
	ct := newCertTracker()
	const target = "https://pulsemon.net"
	r := probeHTTP(context.Background(), target, 10*time.Second, ct)
	if r.Err != nil && strings.Contains(r.Err.Error(), "not trusted") {
		t.Fatalf("%s rejected as untrusted (chain-building regression): %v", target, r.Err)
	}
	if r.Lost {
		// No network / target down in this environment — not a regression.
		t.Skipf("skipping: no usable response from %s: %v", target, r.Err)
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("%s status = %v, want 200", target, r.Status)
	}
}

// TestValidURL: the save-time gate for HTTP targets.
func TestValidURL(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"https://example.com/health", true},
		{"http://10.0.0.5:8080/x", true},
		{"https://[::1]:9443/", true},
		{"https://example.com", true},
		{"http://nas:8080", true},            // single-label internal host + explicit port
		{"https://myhost:8443/health", true}, // single-label + port
		{"https://router", true},             // single-label host: same stance as validTarget (F11)
		{"http://9", false},                  // bare numeric label is not a hostname
		{"ftp://example.com", false},
		{"example.com", false}, // no scheme
		{"http://", false},     // no host
		{"", false},
	}
	for _, c := range cases {
		if got := validURL(c.in); got != c.want {
			t.Errorf("validURL(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestAPIHTTPTargetValidation: the POST gate — an HTTP sensor must carry a
// URL, an ICMP sensor must not carry a bare host, and a mixed pair is
// rejected with a clear 400.
func TestAPIHTTPTargetValidation(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "httpapi.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/sensors", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		return w.Code
	}

	if code := post(`{"name":"ok-http","target":"https://example.com/health","type":"http"}`); code != http.StatusCreated {
		t.Errorf("http sensor with URL: %d, want 201", code)
	}
	if code := post(`{"name":"bad-http","target":"example.com","type":"http"}`); code != http.StatusBadRequest {
		t.Errorf("http sensor with bare host: %d, want 400", code)
	}
	if code := post(`{"name":"bad-icmp","target":"https://example.com/health","type":"icmp"}`); code != http.StatusBadRequest {
		t.Errorf("icmp sensor with URL: %d, want 400 (URL is not an IP/hostname)", code)
	}
	// Omitted type must default to icmp (legacy clients).
	if code := post(`{"name":"legacy","target":"10.0.0.5"}`); code != http.StatusCreated {
		t.Errorf("omitted type: %d, want 201", code)
	}

	// Read back: the created HTTP sensor must report type http + its URL.
	var got Sensor
	if err := db.QueryRow("SELECT name, target, type FROM sensors WHERE name = ?", "ok-http").
		Scan(&got.Name, &got.Target, &got.Type); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if got.Type != "http" || got.Target != "https://example.com/health" {
		t.Errorf("read back = %+v, want type=http target=https://example.com/health", got)
	}
}

// TestAPIHTTPViewFields: GET /api/sensors carries http_status + cert_expiry
// for an HTTP sensor only when the probe worker has a result; ICMP sensors
// omit both.
func TestAPIHTTPViewFields(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "httpview.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('hsens','h','https://example.com', 'http', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('csens','c','10.0.0.5', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	// Seed the worker's last-probe state the way doProbe does.
	pw.mu.Lock()
	code := 503
	exp := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	pw.sensors["hsens"] = &ProbeState{lastHTTPStatus: &code, lastCertExpiry: &exp}
	pw.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/sensors: %d", w.Code)
	}
	var views []SensorView
	if err := json.Unmarshal(w.Body.Bytes(), &views); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var httpView, icmpView *SensorView
	for i := range views {
		switch views[i].ID {
		case "hsens":
			httpView = &views[i]
		case "csens":
			icmpView = &views[i]
		}
	}
	if httpView == nil || icmpView == nil {
		t.Fatalf("views missing sensors: %d", len(views))
	}
	if httpView.HTTPStatus == nil || *httpView.HTTPStatus != 503 {
		t.Errorf("http http_status = %v, want 503", httpView.HTTPStatus)
	}
	if httpView.CertExpiry == nil || !httpView.CertExpiry.Equal(exp) {
		t.Errorf("http cert_expiry = %v, want %v", httpView.CertExpiry, exp)
	}
	if icmpView.HTTPStatus != nil || icmpView.CertExpiry != nil {
		t.Errorf("icmp sensor must omit http fields: status=%v cert=%v", icmpView.HTTPStatus, icmpView.CertExpiry)
	}
}

// TestProbeTargetDispatch: realProbeTarget routes by type — http sensors call
// probeHTTP (status + cert captured), icmp sensors go through pingHost.
func TestProbeTargetDispatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	o := realProbeTarget(context.Background(), "http", srv.URL, 5*time.Second)
	if o.lost || o.httpCode == nil || *o.httpCode != 200 || o.certExpiry != nil {
		t.Errorf("http dispatch = %+v, want up 200 no-cert (plain http)", o)
	}
	if o.rttMs < 0 {
		t.Errorf("http rttMs = %v, want >= 0", o.rttMs)
	}

	// ICMP: 127.0.0.1 loopback should answer on any sane host. (If the test
	// box has ICMP blocked, the lost flag may be true — both are valid
	// outcomes; what matters is NO http fields leak into an icmp probe.)
	oi := realProbeTarget(context.Background(), "icmp", "127.0.0.1", 2*time.Second)
	if oi.httpCode != nil || oi.certExpiry != nil {
		t.Errorf("icmp dispatch leaked http fields: %+v", oi)
	}

	// Unknown type falls through to icmp (the default).
	ou := realProbeTarget(context.Background(), "nonsense", "127.0.0.1", 2*time.Second)
	if ou.httpCode != nil {
		t.Errorf("unknown type leaked http fields: %+v", ou)
	}
}

// TestPingNowHTTPSensor: Pulse Now on an HTTP sensor makes an HTTP request
// (via realProbeTarget), records the row with http_status, and does NOT derive
// status.
func TestPingNowHTTPSensor(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "pnowhttp.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pnow','pnow','https://127.0.0.1:1/never', 'http', 60, 1000, 25, 1, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	pw := NewProbeWorker(db)

	// down_after=1: a single lost probe WOULD error the sensor if PingNow
	// derived status. It must not.
	o, err := pw.PingNow(context.Background(), "pnow")
	if err != nil {
		t.Fatalf("PingNow: %v", err)
	}
	if !o.lost {
		t.Errorf("unroutable target marked up, want loss")
	}

	var rtt sql.NullFloat64
	if err := db.QueryRow("SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "pnow").Scan(&rtt); err != nil {
		t.Fatalf("read rtt_ms: %v", err)
	}
	if rtt.Valid {
		t.Errorf("recorded rtt_ms = %v, want NULL (lost probe)", rtt.Float64)
	}
	var status string
	if err := db.QueryRow("SELECT status FROM sensors WHERE id = ?", "pnow").Scan(&status); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status != "up" {
		t.Errorf("status after pulse = %q, want up (manual probe must not flip status)", status)
	}
}

// TestProbeHTTPIp6TargetRecordsResolvedIP locks the resolved-IP contract: an IPv6
// target (validURL explicitly allows https://[::1]:9443/) must record its
// resolved_ip. The old pre-flight resolver was IPv4-only
// (resolveIPAddr filters To4() != nil), so an IPv6-only host
// resolved the probe fine but recorded an EMPTY resolved_ip. This test
// a regression fails this test.
func TestProbeHTTPIp6TargetRecordsResolvedIP(t *testing.T) {
	ct := newCertTracker()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback unavailable on this host")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("IPv6 loopback probe marked lost: %+v", r)
	}
	if r.IP != "::1" {
		t.Errorf("resolved_ip = %q, want ::1 (IPv6 targets must record their IP)", r.IP)
	}
}

// TestProbeHTTPDNSErrorBoundedByProbeTimeout locks the other half of the
// resolved-IP contract: a DNS failure must be bounded by the PROBE timeout (the
// lookup now runs inside the request context), not by a separate 5s
// pre-flight stacked on top of it. A guaranteed-NXDOMAIN host with a 500ms
// timeout must complete near 500ms, not 500ms+5s.
func TestProbeHTTPDNSErrorBoundedByProbeTimeout(t *testing.T) {
	ct := newCertTracker()
	start := time.Now()
	r := probeHTTP(context.Background(), "http://nonexistent-pulsemon.invalid/", 500*time.Millisecond, ct)
	elapsed := time.Since(start)
	if !r.Lost {
		t.Fatalf("unresolvable host marked up, want loss: %+v", r)
	}
	if elapsed > 2*time.Second {
		t.Errorf("probe took %v, want ~500ms (DNS is inside the probe timeout, not a +5s pre-flight)", elapsed)
	}
}

// TestProbeHTTPKeepAliveRecordsResolvedIP locks that the resolved_ip
// diagnostic is captured from the real connection even when the transport
// REUSES a keep-alive connection — the case where no DNS lookup happens at
// all and the old pre-flight was pure overhead.
func TestProbeHTTPKeepAliveRecordsResolvedIP(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	for i := 0; i < 2; i++ {
		r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
		if r.Lost {
			t.Fatalf("probe %d lost: %+v", i, r)
		}
		if r.IP != "127.0.0.1" {
			t.Errorf("probe %d resolved_ip = %q, want 127.0.0.1 (captured on keep-alive reuse too)", i, r.IP)
		}
	}
}

// TestProbeHTTPStampsUserAgent: probeHTTP stamps probeUserAgent on the
// request it builds (the stamp lives here now, not in uaRoundTripper).
func TestProbeHTTPStampsUserAgent(t *testing.T) {
	ct := newCertTracker()
	var mu sync.Mutex
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Get("User-Agent")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if got != probeUserAgent {
		t.Fatalf("probe sent User-Agent %q, want %q", got, probeUserAgent)
	}
}

// TestProbeHTTPRedirectHopsCarryUA: the stamp rides every redirect hop
// because Client copies the initial request's headers onto each hop — the
// property that made the in-wrapper stamp redundant.
func TestProbeHTTPRedirectHopsCarryUA(t *testing.T) {
	ct := newCertTracker()
	var mu sync.Mutex
	seen := map[string]string{} // role -> UA
	// ONE server, two paths: m-1 judges same-host hops across PORTS, so
	// the redirect must stay on the same host:port (the bypass path) —
	// two httptest servers would make the hop cross-port and loopback
	// fails the judged path.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.URL.Path == "/origin" {
			seen["origin"] = r.Header.Get("User-Agent")
		} else {
			seen["dest"] = r.Header.Get("User-Agent")
		}
		mu.Unlock()
		if r.URL.Path == "/origin" {
			http.Redirect(w, r, "/dest", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if res := probeHTTP(context.Background(), srv.URL+"/origin", 5*time.Second, ct); res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, role := range []string{"origin", "dest"} {
		if seen[role] != probeUserAgent {
			t.Errorf("%s saw User-Agent %q, want %q (hop must inherit the stamp)", role, seen[role], probeUserAgent)
		}
	}
}

// TestUARoundTripperDoesNotMutateRequest: the wrapper is routing-only. A
// RoundTripper must not modify the caller's request (net/http contract), so
// RoundTrip leaves the header exactly as the caller built it.
func TestUARoundTripperDoesNotMutateRequest(t *testing.T) {
	rt := uaRoundTripper{
		base:  roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil }),
		fresh: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil }),
	}
	r, err := http.NewRequest(http.MethodGet, "https://h.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rt.RoundTrip(r)
	if ua := r.Header.Get("User-Agent"); ua != "" {
		t.Fatalf("RoundTrip mutated the caller's request: stamped User-Agent %q", ua)
	}
}

// ---- consolidated from c3_dial_bound_test.go ----

// C3: every probe TCP dial is bounded. net/http strips the request
// deadline from the dial context (probe-verified on Go 1.27.4: the dial
// ctx carries no deadline and request cancellation does not fire its Done
// while the dial is in flight), so the bound must ride as a context VALUE
// plus an explicit dialer ceiling. These pins fail behaviorally when any
// layer regresses: the value plumbing, the min(timeout, ceiling) rule,
// the dialer's own Timeout, or the end-to-end guarantee that a blackholed
// dial dies with the probe.

// c3RecordingDialer is a seam dialer that records the deadline (if any)
// the dial context carries, then fails the dial immediately — the bound is
// observable without waiting for it.
type c3RecordingDialer struct {
	mu    sync.Mutex
	calls int
	dls   []time.Time // deadlines seen on dial contexts
}

func (d *c3RecordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.calls++
	if dl, ok := ctx.Deadline(); ok {
		d.dls = append(d.dls, dl)
	}
	d.mu.Unlock()
	return nil, errors.New("c3: synthetic dial failure")
}

func (d *c3RecordingDialer) lastDeadline() (dl time.Time, ok bool, calls int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.dls) == 0 {
		return time.Time{}, false, d.calls
	}
	return d.dls[len(d.dls)-1], true, d.calls
}

func (d *c3RecordingDialer) reset() {
	d.mu.Lock()
	d.calls = 0
	d.dls = nil
	d.mu.Unlock()
}

// withC3Dialer swaps the probe dialer seam for the duration of a test.
func withC3Dialer(t *testing.T) *c3RecordingDialer {
	t.Helper()
	d := &c3RecordingDialer{}
	old := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = old })
	return d
}

// TestC3DialBoundCarriesProbeTimeout pins dialWithProbeTimeout's bound
// rule at BOTH dial sites (probeDial and probeDialTLS): the dial context
// must carry min(probeTimeout, probeDialBound) as a deadline — the probe
// timeout when it is below the ceiling, the ceiling otherwise, including
// when no value or a non-positive value is present.
func TestC3DialBoundCarriesProbeTimeout(t *testing.T) {
	d := withC3Dialer(t)
	cases := []struct {
		name     string
		value    time.Duration // probeTimeoutKey value (0 = absent from ctx)
		expected time.Duration
	}{
		{"probe timeout below ceiling", 2 * time.Second, 2 * time.Second},
		{"probe timeout above ceiling clamps", 45 * time.Second, probeDialBound},
		{"no value falls back to ceiling", 0, probeDialBound},
		{"non-positive value falls back to ceiling", -time.Second, probeDialBound},
	}
	sites := []struct {
		name string
		call func(context.Context) error
	}{
		{"probeDial", func(ctx context.Context) error { _, err := probeDial(ctx, "tcp", "192.0.2.1:80"); return err }},
		{"probeDialTLS", func(ctx context.Context) error { _, err := probeDialTLS(ctx, "tcp", "192.0.2.1:80"); return err }},
	}
	for _, tc := range cases {
		for _, site := range sites {
			t.Run(tc.name+"/"+site.name, func(t *testing.T) {
				d.reset()
				ctx := context.Background()
				if tc.value != 0 {
					ctx = context.WithValue(ctx, probeTimeoutKey{}, tc.value)
				}
				start := time.Now()
				if err := site.call(ctx); err == nil {
					t.Fatal("synthetic dial should fail")
				}
				dl, ok, calls := d.lastDeadline()
				if calls == 0 {
					t.Fatal("dial seam was not called")
				}
				if !ok {
					t.Fatal("dial context carried NO deadline — the bound did not reach the dialer (C3 regression)")
				}
				got := dl.Sub(start)
				// The deadline is drawn at dial time: allow scheduling
				// lag upward, and a half-second downward so a ceiling
				// mix-up (30s vs 2s) can never slip through.
				if got < tc.expected-500*time.Millisecond || got > tc.expected+2*time.Second {
					t.Fatalf("dial bound = %v, want %v", got.Round(100*time.Millisecond), tc.expected)
				}
			})
		}
	}
}

// TestC3ProbeHTTPBoundsDialToProbeTimeout pins the end-to-end plumbing:
// probeHTTP must set the probe-timeout VALUE so the dial hooks can bound
// the dial — the transport strips the deadline, so without the value the
// dial would run to the 30s ceiling instead of the probe's 2s.
func TestC3ProbeHTTPBoundsDialToProbeTimeout(t *testing.T) {
	d := withC3Dialer(t)
	start := time.Now()
	res := probeHTTP(context.Background(), "http://192.0.2.1:9/", 2*time.Second, newCertTracker())
	if !res.Lost {
		t.Fatalf("probe against a failing dial seam should be a loss: %+v", res)
	}
	dl, ok, calls := d.lastDeadline()
	if calls == 0 {
		t.Fatal("dial seam was not called — probeHTTP never dialed")
	}
	if !ok {
		t.Fatal("dial context carried NO deadline — probeHTTP did not plumb the probe timeout to the dial (C3 regression)")
	}
	if got := dl.Sub(start); got < 1500*time.Millisecond || got > 4*time.Second {
		t.Fatalf("dial bound = %v, want ~2s (the probe's own timeout, not the 30s ceiling)", got.Round(100*time.Millisecond))
	}
}

// c3BlackholeDialer blocks on the dial context's Done channel — the shape
// of a blackholed target, whose SYN never completes — with a safety cap so
// a regression cannot hang the suite. capped=true means it returned via
// the cap (the dial ctx carried no deadline), not via the ctx.
type c3BlackholeDialer struct {
	mu       sync.Mutex
	returned bool
	elapsed  time.Duration
	capped   bool
}

func (d *c3BlackholeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	start := time.Now()
	select {
	case <-ctx.Done():
		d.mu.Lock()
		d.returned, d.elapsed, d.capped = true, time.Since(start), false
		d.mu.Unlock()
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		d.mu.Lock()
		d.returned, d.elapsed, d.capped = true, time.Since(start), true
		d.mu.Unlock()
		return nil, errors.New("c3: blackhole dial ran to the safety cap — the dial context carried no deadline")
	}
}

func (d *c3BlackholeDialer) snapshot() (returned bool, elapsed time.Duration, capped bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.returned, d.elapsed, d.capped
}

// TestC3BlackholedDialDiesWithTheProbe is the defect shape itself: with
// the OLD unbounded dialer the stuck dial outlived the probe (the OS
// SYN-retry timeout, ~127s; redirect_rebinding_test.go hit a ~2-min hang).
// The bound must kill the dial at the probe's own timeout. Deterministic:
// the dialer returns via its ctx deadline, and the test polls for the
// return rather than sleeping a fixed window.
func TestC3BlackholedDialDiesWithTheProbe(t *testing.T) {
	d := &c3BlackholeDialer{}
	old := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = old })

	const probeTimeout = 1 * time.Second
	start := time.Now()
	res := probeHTTP(context.Background(), "http://192.0.2.1:9/", probeTimeout, newCertTracker())
	probeElapsed := time.Since(start)
	if !res.Lost {
		t.Fatalf("blackholed probe should be a loss: %+v", res)
	}
	if probeElapsed > 3*time.Second {
		t.Fatalf("probe took %v — the probe itself must return at its timeout", probeElapsed.Round(100*time.Millisecond))
	}
	// The dial must die WITH the probe's bound, not outlive it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		returned, elapsed, capped := d.snapshot()
		if returned {
			if capped {
				t.Fatalf("dial ran to the 10s safety cap — the dial context carried no deadline: an unbounded dial outlives the probe (C3 regression; ran %v)", elapsed.Round(100*time.Millisecond))
			}
			if elapsed > 3*time.Second {
				t.Fatalf("dial returned after %v — outlived the probe's 1s bound (C3 regression)", elapsed.Round(100*time.Millisecond))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("dial had not returned within 3s of the probe's 1s bound — an unbounded dial outlives the probe (C3 regression)")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestC3ProductionDialerHasUpperBound pins the production dialer's own
// ceiling: no test swaps probeDialer without restoring it (none call
// t.Parallel), so the global holds its production value here. A reverted
// &net.Dialer{} has Timeout 0 — red on this assertion.
func TestC3ProductionDialerHasUpperBound(t *testing.T) {
	d, ok := probeDialer.(*net.Dialer)
	if !ok {
		t.Fatalf("probeDialer is %T, not *net.Dialer — a test leaked its seam; the production dialer must carry an upper bound", probeDialer)
	}
	if d.Timeout <= 0 {
		t.Error("production probeDialer has no Timeout — a blackholed target blocks the dial for the OS SYN-retry timeout (~127s on Linux); C3 regression")
	}
	if d.Timeout > probeDialBound {
		t.Errorf("production probeDialer Timeout = %v, above the %v ceiling", d.Timeout, probeDialBound)
	}
	if d.KeepAlive <= 0 {
		t.Error("production probeDialer has no KeepAlive — pooled conns to a dead peer are never reaped")
	}
}

// TestC3HealthyProbeStillSucceeds is the positive control: the bounded
// dialer and the value plumbing must not disturb a healthy probe (the
// production dialer dials the loopback test server fine).
func TestC3HealthyProbeStillSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	res := probeHTTP(context.Background(), srv.URL, 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("healthy probe lost after the dial-bound change: %+v", res)
	}
	if res.Status == nil || *res.Status != 200 {
		t.Fatalf("healthy probe status = %v, want 200", res.Status)
	}
}

// ---- consolidated from close_idle_conns_test.go ----

// TestHealthzClientsCloseIdleConnections pins the idle-conn close contract: the two
// short-lived healthz poll clients (waitHealthyWithTimeout,
// waitSensorCount) must close their transport's idle TLS connections on
// the way out. A bare &http.Client{} keeps its idle conns until GC, so a
// poll run against a TLS port leaves a half-open TLS session on the box
// for an unbounded time.
//
// Source-shape pin, not behavioral: the old shape's idle conn is reaped
// by the GC eventually, so a "server observes the close" test is racy —
// the deferred call IS the fix. Line-anchored so a comment naming the
// call cannot satisfy the pin.
func TestHealthzClientsCloseIdleConnections(t *testing.T) {
	src := readSource(t, "update_install.go")
	pat := regexp.MustCompile(`(?m)^\tdefer client\.CloseIdleConnections\(\)$`)
	matches := pat.FindAllString(src, -1)
	if len(matches) != 2 {
		t.Fatalf("want exactly 2 `defer client.CloseIdleConnections()` lines (waitHealthyWithTimeout + waitSensorCount), got %d", len(matches))
	}
}

// ---- consolidated from host_allowed_test.go ----

// Finding 23 (hostAllowed bracketed IPv6): the allowlist match used
// net.SplitHostPort on the entry, which REJECTS a bracketed no-port value,
// so a PULSEMON_ALLOWED_HOSTS entry stored as [::1] never matched a request
// to [::1]:9299 (only the bare ::1 form worked). These pins lock the
// bracket-agnostic match.

func TestHostAllowedBracketedIPv6(t *testing.T) {
	// Bracketed entry matches the bracketed request host (with and without port).
	s := &Server{allowedHosts: []string{"[::1]"}}
	if !s.hostAllowed("[::1]:9299") {
		t.Fatal("bracketed entry [::1] should match [::1]:9299")
	}
	if !s.hostAllowed("[::1]") {
		t.Fatal("bracketed entry [::1] should match [::1]")
	}
	// A different IPv6 must NOT match.
	if s.hostAllowed("[::2]:9299") {
		t.Fatal("[::2]:9299 must not match the [::1] entry")
	}

	// Bare entry form still works (the pre-existing behavior).
	s2 := &Server{allowedHosts: []string{"::1"}}
	if !s2.hostAllowed("[::1]:9299") {
		t.Fatal("bare entry ::1 should match [::1]:9299")
	}

	// Hostname entries are unaffected by the IPv6 change.
	s3 := &Server{allowedHosts: []string{"pulsemon.example.com"}}
	if !s3.hostAllowed("pulsemon.example.com:9299") {
		t.Fatal("hostname entry should match host:port")
	}
	if s3.hostAllowed("other.example.com") {
		t.Fatal("a different hostname must not match")
	}

	// A port-bearing entry must match exactly (the port is part of the match).
	s4 := &Server{allowedHosts: []string{"example.com:9299"}}
	if !s4.hostAllowed("example.com:9299") {
		t.Fatal("port-bearing entry should match the exact host:port")
	}
	if s4.hostAllowed("example.com:9300") {
		t.Fatal("a different port must not match a port-bearing entry")
	}
}

// TestSplitHostPortLenient pins the helper the bracketed-IPv6 fix depends on:
// it accepts a bracketed IPv6 with NO port ("[::1]") — which net.SplitHostPort
// rejects — and returns the bare host, port, and a hasPort flag.
func TestSplitHostPortLenient(t *testing.T) {
	cases := []struct {
		in          string
		wantHost    string
		wantPort    string
		wantHasPort bool
	}{
		{"[::1]", "::1", "", false},
		{"[::1]:9299", "::1", "9299", true},
		{"[2001:db8::1]:80", "2001:db8::1", "80", true},
		{"example.com", "example.com", "", false},
		{"example.com:9299", "example.com", "9299", true},
		{"10.0.0.5:8080", "10.0.0.5", "8080", true},
		{"127.0.0.1", "127.0.0.1", "", false},
		{"[::1", "[::1", "", false}, // unbalanced bracket: returned as-is (garbage in, no crash)
	}
	for _, c := range cases {
		host, port, hasPort := splitHostPortLenient(c.in)
		if host != c.wantHost || port != c.wantPort || hasPort != c.wantHasPort {
			t.Errorf("splitHostPortLenient(%q) = (%q,%q,%v), want (%q,%q,%v)",
				c.in, host, port, hasPort, c.wantHost, c.wantPort, c.wantHasPort)
		}
	}
}

// ---- consolidated from http_downgrade_test.go ----

// Tests for the HTTPS->HTTP downgrade refusal:
// the cleartext hop is refused in CheckRedirect BEFORE it is dialed, so a
// token in the URL's path/query never goes out in plaintext, and the probe
// still reports the same lost shape (3xx status + presented cert).

// TestHTTPSDowngradeRefusedBeforeDial is the end-to-end proof: a trusted
// HTTPS origin (self-signed cert matching the target host — accepted by
// verifyHTTPCert's self-signed match) 301s to a cleartext http URL carrying
// a token. The cleartext server must receive ZERO requests — following
// the redirect would deliver one, with the token — and the probe must
// report loss with the
// 301 status and the presented cert intact.
func TestHTTPSDowngradeRefusedBeforeDial(t *testing.T) {
	ct := newCertTracker()
	const originHost = "downgrade-origin.example.test"
	cert := selfSignedTLSForHost(t, originHost)

	var clearReq int32
	clearSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&clearReq, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer clearSrv.Close()

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, clearSrv.URL+"/clear?token=sekrit", http.StatusMovedPermanently)
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	origin.StartTLS()
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port

	startFakeDNS(t, "10.99.99.50") // originHost resolves RFC1918: guard allows
	oldDialer := probeDialer
	probeDialer = loopbackDialer{} // pinned IP -> where the test servers live
	t.Cleanup(func() { probeDialer = oldDialer })

	// Probe the HOSTNAME (not the 127.0.0.1 literal): the cert is for
	// originHost, and the fake DNS + loopback dialer route it to the
	// in-process server — the same shape as production (host → checked IP).
	res := probeHTTP(context.Background(), fmt.Sprintf("https://%s:%d/", originHost, originPort), 5*time.Second, ct)
	if !res.Lost {
		t.Fatalf("downgrade probe marked up, want loss: %+v", res)
	}
	if n := atomic.LoadInt32(&clearReq); n != 0 {
		t.Fatalf("cleartext http target received %d request(s) — the downgrade hop was dialed and the URL token went out in plaintext", n)
	}
	if res.Status == nil || *res.Status != http.StatusMovedPermanently {
		t.Fatalf("status = %v, want 301 (the redirect that was refused)", res.Status)
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "redirected to plain http") {
		t.Fatalf("err = %v, want the downgrade refusal", res.Err)
	}
	if !errors.Is(res.Err, errHTTPSDowngrade) {
		t.Fatalf("err = %v, want errors.Is(err, errHTTPSDowngrade) — the backstop path must return the same sentinel", res.Err)
	}
	if res.CertExpiry == nil {
		t.Fatal("cert expiry missing — the presented cert must still be reported on the card")
	}
}

// TestCheckRedirectDowngradeClassification pins the classifier: an https
// origin redirected to http is refused with ErrUseLastResponse AND the
// downgrade flag set in the per-probe pins (same- and cross-host);
// same-scheme and upgrade hops leave the flag unset; a first request (no
// via) never matches the rule. IP literals keep the cross-host cases
// DNS-free.
func TestCheckRedirectDowngradeClassification(t *testing.T) {
	mk := func(rawurl string, pins *redirectPins) *http.Request {
		var ctx context.Context = context.Background()
		if pins != nil {
			ctx = context.WithValue(ctx, pinsKey{}, pins)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", rawurl, err)
		}
		return r
	}
	cases := []struct {
		name    string
		from    string // the original request (via[0])
		to      string // the redirect target
		wantErr bool
	}{
		{"same-host https->http downgrade", "https://h.example:443/x", "http://h.example:80/x", true},
		{"cross-host https->http downgrade", "https://192.0.2.1:443/x", "http://192.0.2.2:80/x", true},
		{"same-host https->https", "https://h.example:443/x", "https://h.example:443/y", false},
		{"cross-host https->https", "https://192.0.2.1:443/x", "https://192.0.2.2:443/y", false},
		{"same-host http->https upgrade", "http://h.example:80/x", "https://h.example:443/x", false},
		{"same-host http->http", "http://h.example:80/x", "http://h.example:80/y", false},
	}
	// m-1: a same-host SCHEME FLIP is no longer short-circuited (the
	// port changed), so the judged path resolves the host — stub the
	// lookup to a public address so the case tests the classification,
	// not DNS.
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}, nil
	}
	for _, tc := range cases {
		pins := &redirectPins{m: make(map[string][]net.IP)}
		err := httpClient.CheckRedirect(mk(tc.to, pins), []*http.Request{mk(tc.from, nil)})
		pins.mu.Lock()
		flag := pins.downgrade
		pins.mu.Unlock()
		if tc.wantErr {
			if err != http.ErrUseLastResponse {
				t.Fatalf("%s: CheckRedirect = %v, want ErrUseLastResponse", tc.name, err)
			}
			if !flag {
				t.Fatalf("%s: downgrade flag not set in the per-probe pins", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: CheckRedirect = %v, want nil", tc.name, err)
		}
		if flag {
			t.Fatalf("%s: downgrade flag set on a non-downgrade hop", tc.name)
		}
	}
	// No via (a first request, never a redirect) must not match the
	// downgrade rule — the len(via) > 0 guard (IP literal: no DNS).
	pins := &redirectPins{m: make(map[string][]net.IP)}
	if err := httpClient.CheckRedirect(mk("http://192.0.2.1:80/x", pins), nil); err != nil || pins.downgrade {
		t.Fatalf("no-via request: err=%v flag=%v, want nil + no flag", err, pins.downgrade)
	}
}

// ---- consolidated from http_pool_pin_test.go ----

// TestStaleCertProbeDoesNotEvictFleetPool pins the fleet-pool isolation.
// A probe of sensor
// A whose cert is stale must NOT CloseIdleConnections on any other
// sensor's pooled connection. Calling
// probeTransport.CloseIdleConnections() from a stale gate unconditionally would
// wipe sensor B's idle pool every 10-min cycle — at fleet scale, one unreachable HTTPS
// sensor wipes the whole pool every probe tick.
//
// Setup: sensors A and B on the same process. Probe A once (real handshake),
// probe B twice (real handshake then keep-alive reuse — one distinct client
// connection). Backdate A's cert entry past ct.freshness. Probe A again:
// the forced fresh handshake must not touch B. Then probe B: if the pool
// survived, B still sees one distinct connection.
func TestStaleCertProbeDoesNotEvictFleetPool(t *testing.T) {
	ct := newCertTracker()
	var mu sync.Mutex
	bSeen := map[string]bool{}
	srvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bSeen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srvB.Close()
	srvA := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srvA.Close()

	t.Cleanup(func() {
		probeTransport.CloseIdleConnections()
	})

	hostKeyA := "https://" + srvA.Listener.Addr().String()

	hostKeyB := "https://" + srvB.Listener.Addr().String()
	// Seed a fresh cert entry for B so its first probe passes the fresh
	// gate and reuses the pooled conn.
	ct.readTimes[hostKeyB] = time.Now()

	// Probe A once: no entry -> fresh dial, ct.readTimes[A] = now.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 1 lost: %+v", res)
	}
	// Probe B twice: with a seeded fresh cert entry, both reuse (fresh gate passes).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 1 lost: %+v", res)
	}
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 2 lost: %+v", res)
	}
	mu.Lock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B before A's stale probe: saw %d distinct conns, want 1", n)
	}
	mu.Unlock()

	// Backdate A's cert entry past freshness; the renewal is NOT happening
	// (same cert), so no pool eviction may follow.
	ct.readTimes[hostKeyA] = time.Now().Add(-ct.freshness - time.Second)

	// Probe A: stale -> forced fresh handshake. Same cert throughout.
	if res := probeHTTP(context.Background(), srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A stale lost: %+v", res)
	}

	// Probe B again: if the stale-A probe wiped the idle pool, this
	// re-dials B (second distinct connection).
	if res := probeHTTP(context.Background(), srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 3 lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B after A's stale probe: saw %d distinct conns, want 1 — the stale cert gate must not CloseIdleConnections fleet-wide", n)
	}
}

// TestMultiCertHostDoesNotEvictFleetPool pins the [m2] fix: a host behind a
// load balancer / CDN that serves DIFFERENT certs (different serials) at the
// SAME expiry must NOT evict the fleet's idle pool. The old serial|expiry
// fingerprint flipped on every 10-min forced handshake and called
// probeTransport.CloseIdleConnections() fleet-wide — one multi-cert host
// drained every HTTP sensor's pool. The fix evicts only when the new expiry
// is LATER than the last one seen (a genuine renewal), so a same-expiry
// rotation stays quiet.
func TestMultiCertHostDoesNotEvictFleetPool(t *testing.T) {
	ct := newCertTracker()
	// Two certs, the SAME expiry, different serials — the LB/CDN rotation.
	expiry := time.Now().Add(72 * time.Hour)
	certA := testSelfSignedSerial(t, 1, expiry)
	certB := testSelfSignedSerial(t, 2, expiry)
	leafA, err := x509.ParseCertificate(certA.Certificate[0])
	if err != nil {
		t.Fatalf("parse certA: %v", err)
	}
	leafB, err := x509.ParseCertificate(certB.Certificate[0])
	if err != nil {
		t.Fatalf("parse certB: %v", err)
	}
	if leafA.SerialNumber.Cmp(leafB.SerialNumber) == 0 {
		t.Fatal("test certs share a serial — the fixture would not exercise the multi-cert path")
	}

	var mu sync.Mutex
	bSeen := map[string]bool{}
	srvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bSeen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srvB.Close()
	srvA := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srvA.TLS = &tls.Config{Certificates: []tls.Certificate{certA}}
	srvA.StartTLS()
	defer srvA.Close()
	t.Cleanup(func() {
		probeTransport.CloseIdleConnections()
	})

	hostKeyA := "https://" + srvA.Listener.Addr().String()
	hostKeyB := "https://" + srvB.Listener.Addr().String()
	// Seed a fresh cert entry for B so it reuses its pooled conn.
	ct.readTimes[hostKeyB] = time.Now()

	ctx := context.Background()
	// Probe A: fresh dial, records A's expiry (certA).
	if res := probeHTTP(ctx, srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 1 lost: %+v", res)
	}
	// Probe B: pools its conn (one distinct connection).
	if res := probeHTTP(ctx, srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 1 lost: %+v", res)
	}
	// The host now serves certB (same expiry, different serial) and the
	// freshness window elapses.
	srvA.TLS.Certificates = []tls.Certificate{certB}
	ct.readTimes[hostKeyA] = time.Now().Add(-ct.freshness - time.Second)
	// Probe A: stale -> forced fresh handshake, sees certB (same expiry).
	if res := probeHTTP(ctx, srvA.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe A 2 lost: %+v", res)
	}
	// Probe B: if A's same-expiry cert rotation evicted the pool, B re-dials
	// (second distinct connection).
	if res := probeHTTP(ctx, srvB.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe B 2 lost: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(bSeen); n != 1 {
		t.Fatalf("B after A's multi-cert handshake: saw %d distinct conns, want 1 — a same-expiry cert rotation must not CloseIdleConnections fleet-wide", n)
	}
}

// ---- consolidated from http_rtt_test.go ----

// pins the RTT contract: Elapsed must not include the TLS handshake. For
// HTTPS a full-request measurement includes the per-probe fresh TLS
// handshake, while HTTP rides the pooled keep-alive conn — an HTTPS
// sensor's latency would read 2-3x an HTTP sensor's for the same server,
// and the two would not be comparable. The reported RTT is measured from
// the final connection's establishment (httptrace.GotConn) to the response
// headers.

// slowHandshakeConn delays the server's FIRST read of a connection. The
// TLS server cannot complete the handshake until it has read the
// ClientHello, so the client-side handshake takes at least `delay`.
type slowHandshakeConn struct {
	net.Conn
	delay time.Duration
	once  sync.Once
}

func (c *slowHandshakeConn) Read(b []byte) (int, error) {
	c.once.Do(func() { time.Sleep(c.delay) })
	return c.Conn.Read(b)
}

// slowHandshakeListener wraps a TCP listener so every accepted
// connection reads through slowHandshakeConn.
type slowHandshakeListener struct {
	net.Listener
	delay time.Duration
}

func (l *slowHandshakeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &slowHandshakeConn{Conn: c, delay: l.delay}, nil
}

// TestProbeHTTPRTTExcludesHandshake pins the handshake-exclusion
// contract: a TLS
// handshake slowed to 500ms (via the server's first-read delay) must NOT
// show up in the reported Elapsed — the number is the server's response
// time after the connection is established, so an HTTPS sensor stays
// comparable to an HTTP sensor. A fresh handshake (forced when the cert
// is stale) still happens (the wall time proves it); it just no longer
// inflates the metric.
func TestProbeHTTPRTTExcludesHandshake(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	const handshakeDelay = 500 * time.Millisecond

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	// StartTLS wraps s.Listener in tls.NewListener — the slow listener
	// sits UNDER the TLS layer, so the server's first read (the
	// ClientHello) is delayed and the client-side handshake takes at
	// least handshakeDelay.
	srv.Listener = &slowHandshakeListener{Listener: ln, delay: handshakeDelay}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	start := time.Now()
	r := probeHTTP(context.Background(), srv.URL, 10*time.Second, ct)
	wall := time.Since(start)

	if r.Lost {
		t.Fatalf("probe lost: %+v", r)
	}
	// Sanity: the handshake really was slow (the delay is in effect).
	if wall < handshakeDelay {
		t.Fatalf("wall time %v < handshake delay %v — the delay was not in effect", wall, handshakeDelay)
	}
	// The reported RTT excludes the 500ms handshake: it is the server's
	// response time (a few ms on loopback), far below the delay.
	if r.Elapsed >= handshakeDelay/2 {
		t.Errorf("reported Elapsed = %v, want < %v (the TLS handshake must not count toward the RTT)",
			r.Elapsed, handshakeDelay/2)
	}
}

// TestProbeHTTPRTTIsServerResponseTime pins the plain-HTTP half: the
// reported RTT is connection-established -> response headers, i.e. the
// server's response time. A handler that sleeps 300ms produces a
// reported RTT around 300ms (connection setup excluded).
func TestProbeHTTPRTTIsServerResponseTime(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Warm the pooled connection so the measured probe is handler delay
	// and nothing else.
	if r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); r.Lost {
		t.Fatalf("warm-up probe lost: %+v", r)
	}
	r := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if r.Lost {
		t.Fatalf("probe lost: %+v", r)
	}
	if r.Elapsed < 200*time.Millisecond || r.Elapsed > 1500*time.Millisecond {
		t.Errorf("reported Elapsed = %v, want ~300ms (server response time)", r.Elapsed)
	}
}

// ---- consolidated from http_validate_pin_test.go ----

// --- m14: strict URL/TCP port + host validation + Type allowlist ---

func TestValidURLRejectsDotHost(t *testing.T) {
	if validURL("http://.") {
		t.Error("validURL(http://.) must be false")
	}
}

func TestValidURLRejectsOutOfRangePort(t *testing.T) {
	if validURL("http://example.com:99999") {
		t.Error("validURL with port 99999 must be false")
	}
	if validURL("http://example.com:notaport") {
		t.Error("validURL with port 'notaport' must be false")
	}
	if validURL("http://example.com:0") {
		t.Error("validURL with port 0 must be false")
	}
	if !validURL("http://example.com:65535") {
		t.Error("validURL with port 65535 must be true")
	}
}

func TestValidTCPTargetRejectsAtoiForms(t *testing.T) {
	for _, s := range []string{"127.0.0.1:+80", "127.0.0.1:0080", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:99999"} {
		if validTCPTarget(s) {
			t.Errorf("validTCPTarget(%q) must be false", s)
		}
	}
	if !validTCPTarget("127.0.0.1:80") {
		t.Error("validTCPTarget(127.0.0.1:80) must be true")
	}
}

func TestValidateCrossFieldRejectsUnknownType(t *testing.T) {
	s := &sensorSpec{Type: "bogus", Target: "127.0.0.1", IntervalS: 60, TimeoutMS: 1000, DownAfter: 2}
	err := s.validateCrossField()
	if err == nil {
		t.Fatal("validateCrossField with unknown Type must error")
	}
	if !strings.Contains(err.Error(), "unknown sensor type") {
		t.Errorf("error %v should mention unknown sensor type", err)
	}
}

func TestValidateCrossFieldRejectsEmptyType(t *testing.T) {
	s := &sensorSpec{Type: "", Target: "127.0.0.1", IntervalS: 60, TimeoutMS: 1000, DownAfter: 2}
	err := s.validateCrossField()
	if err == nil {
		t.Fatal("validateCrossField with empty Type must error")
	}
}

// ---- consolidated from m13_dial_fallback_test.go ----

// M13 regression pins (Gemini review v1.2.8): multi-IP dial fallback
// never reached the secondary IPs. webhookDialer has Timeout: 0, and
// dialChecked/dialCheckedCleartext passed the FULL parent context to
// every IP in the loop: on a dual-stack host with a blackholed ips[0]
// (broken IPv6 route), the first IP consumed the entire 10s/15s
// deadline and the healthy ips[1] was dialed with an already-expired
// context — DialContext checks ctx.Err() first, so no SYN ever left for
// the address that would have worked. All 3 alert retries failed.
//
// Fix shape (mirrors stdlib net.partialDeadline): slice the remaining
// deadline across the remaining addresses, capped at 3s per attempt
// EXCEPT the last address (which keeps the uncapped remainder so the
// full budget stays usable on the final chance). The pinning contract
// is untouched: every IP is still blocklist-CHECKED before any dial,
// and only checked IPs are ever dialed.
//
// Deterministic: the blackholed IP's fake dial waits on the attempt
// context's Done channel (the slice expiry IS the clock — no wall-clock
// races), and the healthy IP's fake returns a pipe conn instantly.

type m13Attempt struct {
	host string
	rem  time.Duration // remaining deadline on the attempt ctx at dial time
}

// m13FakeDialer is a per-IP tcpDialer fake: hosts in black wait for the
// attempt context to expire (the blackhole), hosts in conns get the
// conn, everything else fails fast — so a test can observe WHICH ips
// were dialed and with WHAT deadline without any real network.
type m13FakeDialer struct {
	mu       sync.Mutex
	attempts []m13Attempt
	black    map[string]bool
	conns    map[string]net.Conn
}

func (f *m13FakeDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	rem := time.Duration(1 << 62) // no deadline: unbounded sentinel
	if dl, ok := ctx.Deadline(); ok {
		rem = time.Until(dl)
	}
	f.mu.Lock()
	f.attempts = append(f.attempts, m13Attempt{host: host, rem: rem})
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err // a real dialer refuses an expired ctx before any SYN
	}
	if f.black[host] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if c, ok := f.conns[host]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("m13: unexpected dial to %s", host)
}

func (f *m13FakeDialer) attemptList() []m13Attempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]m13Attempt, len(f.attempts))
	copy(out, f.attempts)
	return out
}

func m13Pipe(t *testing.T) net.Conn {
	t.Helper()
	c, p := net.Pipe()
	t.Cleanup(func() { c.Close(); p.Close() })
	return c
}

// TestM13DialFallsBackPastBlackholedIP is the load-bearing pin: with a
// blackholed ips[0] and a healthy ips[1], the dial must FALL BACK to
// ips[1] and return its conn. On the old shape the full parent deadline
// went to ips[0], the blackhole ate all of it, and ips[1] was dialed
// with an expired context (the fake refuses it exactly like a real
// dialer) — the call failed with DeadlineExceeded without ever trying
// the address that worked. Both dial sites are pinned (the card cites
// dialChecked AND dialCheckedCleartext; they shared the defect).
func TestM13DialFallsBackPastBlackholedIP(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"dual.example": {net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	orig := webhookDialer
	t.Cleanup(func() { webhookDialer = orig })

	run := func(name string, fn func(ctx context.Context) (net.Conn, error)) {
		t.Run(name, func(t *testing.T) {
			healthy := m13Pipe(t)
			d := &m13FakeDialer{
				black: map[string]bool{"10.0.0.1": true},
				conns: map[string]net.Conn{"10.0.0.2": healthy},
			}
			webhookDialer = d
			// Fresh 1s budget per call: the blackholed first IP gets a
			// 500ms slice, the healthy second IP the remainder.
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			defer cancel()
			conn, err := fn(ctx)
			if err != nil {
				t.Fatalf("%s with blackholed ips[0]: %v, want fallback to the healthy ips[1]", name, err)
			}
			if conn != healthy {
				t.Fatal("fallback returned the wrong conn")
			}
			attempts := d.attemptList()
			if len(attempts) != 2 || attempts[0].host != "10.0.0.1" || attempts[1].host != "10.0.0.2" {
				t.Fatalf("attempts = %+v, want [10.0.0.1 10.0.0.2] in order", attempts)
			}
		})
	}
	run("dialChecked", func(ctx context.Context) (net.Conn, error) {
		return dialChecked(ctx, "tcp", "dual.example:443")
	})
	run("dialCheckedCleartext", func(ctx context.Context) (net.Conn, error) {
		return dialCheckedCleartext(ctx, "tcp", "dual.example:80")
	})
}

// TestM13PerAttemptDeadlineCapped pins the slicing shape itself: the
// first of two IPs gets min(remaining/2, 3s) — here 10s/2 = 5s capped
// to ~3s — and the LAST ip keeps the uncapped remainder (~7s) so the
// full budget stays usable on the final chance. On the old shape the
// first attempt ran with the FULL parent deadline (no slicing at all).
func TestM13PerAttemptDeadlineCapped(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"dual.example": {net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	healthy := m13Pipe(t)
	d := &m13FakeDialer{conns: map[string]net.Conn{"10.0.0.2": healthy}}
	// 10.0.0.1 has no conn → fails fast after recording its attempt
	// slice; no waiting, the cap assertion is pure arithmetic.
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialChecked(ctx, "tcp", "dual.example:443")
	if err != nil || conn != healthy {
		t.Fatalf("dialChecked = (%v, %v), want the fallback conn", conn, err)
	}
	attempts := d.attemptList()
	if len(attempts) != 2 {
		t.Fatalf("attempts = %+v, want 2", attempts)
	}
	if attempts[0].rem > 3500*time.Millisecond || attempts[0].rem < 2500*time.Millisecond {
		t.Errorf("first attempt deadline = %v, want the ~3s per-attempt cap (old shape: the FULL parent deadline, no slicing)", attempts[0].rem)
	}
	if attempts[1].rem <= 3500*time.Millisecond {
		t.Errorf("last attempt deadline = %v, want the uncapped remainder (> 3.5s of the 10s budget)", attempts[1].rem)
	}
}

// TestM13BlockedIPNeverDialed is the pinning guard: the M13 fallback
// must not weaken the DNS-rebinding defense — a blocked record aborts
// BEFORE any dial, so the fake dialer sees zero attempts. (Passes on
// both shapes by design; it exists so a future "fix" that dials first
// cannot slip through.)
func TestM13BlockedIPNeverDialed(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"rebind.example": {net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	d := &m13FakeDialer{conns: map[string]net.Conn{"10.0.0.2": m13Pipe(t)}}
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialChecked(ctx, "tcp", "rebind.example:443")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("dialChecked with a blocked record = %v, want the blocklist refusal", err)
	}
	if attempts := d.attemptList(); len(attempts) != 0 {
		t.Fatalf("dialer dialed %+v despite a blocked record — check-before-dial pinning must survive the M13 fallback", attempts)
	}
}

// ---- consolidated from redirect_close_test.go ----

// TestRedirectPolicyClosesEveryHTTPSHop pins the hop-close contract: the
// probe client's redirect policy must set req.Close on EVERY HTTPS hop,
// not only hops that change host or scheme.
// A SAME-host HTTPS redirect (https://h/a -> https://h/b) reuses the pooled
// conn a previous probe's redirect hop left behind (the shared transport
// keeps idle conns for IdleConnTimeout = 10 min), so the hop reports the
// cert from that conn's ORIGINAL handshake — a renewed cert stays invisible
// in the displayed expiry, and verifyHTTPCert judges the stale cert.
// Plain-HTTP hops carry no cert data, so they may keep reusing pooled conns.
// An https->http flip is NOT a pooling case: it is refused outright
// (ErrUseLastResponse + the downgrade flag in the per-probe pins)
// before the cleartext hop is dialed.
func TestRedirectPolicyClosesEveryHTTPSHop(t *testing.T) {
	mk := func(scheme, host string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, scheme+"://"+host+"/x", nil)
		if err != nil {
			t.Fatalf("NewRequest(%s://%s): %v", scheme, host, err)
		}
		return r
	}
	cases := []struct {
		name       string
		scheme     string // the redirect TARGET hop
		host       string
		prevScheme string // the previous hop (via[len-1])
		prevHost   string
		wantClose  bool
		wantErr    bool
	}{
		{"same-host https hop (the original gap)", "https", "h.example:443", "https", "h.example:443", true, false},
		{"cross-host https hop", "https", "192.0.2.2:443", "https", "192.0.2.1:443", true, false},
		{"http->https scheme flip", "https", "h.example:443", "http", "h.example:80", true, false},
		{"same-host http hop keeps pooling", "http", "h.example:80", "http", "h.example:80", false, false},
		{"https->http flip is refused (downgrade, never dialed)", "http", "h.example:80", "https", "h.example:443", false, true},
	}
	// m-1: the scheme-flip hop is judged now (port changed) — stub the
	// lookup so the case tests the policy, not DNS.
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}, nil
	}
	for _, tc := range cases {
		req := mk(tc.scheme, tc.host)
		req.Close = false
		via := []*http.Request{mk(tc.prevScheme, tc.prevHost)}
		err := httpClient.CheckRedirect(req, via)
		if tc.wantErr {
			if err != http.ErrUseLastResponse {
				t.Fatalf("%s: CheckRedirect = %v, want ErrUseLastResponse (downgrade refused before the dial)", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: CheckRedirect = %v, want nil (same-host cases short-circuit the target guard; IP literals need no DNS)", tc.name, err)
		}
		if req.Close != tc.wantClose {
			t.Fatalf("%s: req.Close = %v, want %v", tc.name, req.Close, tc.wantClose)
		}
	}

	// The redirect cap and the target guard must be intact: an over-limit
	// chain is refused with ErrUseLastResponse, and a cross-host hop to a
	// BLOCKED address (loopback) is refused before any Close decision.
	over := mk("https", "h.example:443")
	via := make([]*http.Request, 0, maxHTTPRedirects+1)
	for i := 0; i <= maxHTTPRedirects; i++ {
		via = append(via, mk("https", "h.example:443"))
	}
	if err := httpClient.CheckRedirect(over, via); err != http.ErrUseLastResponse {
		t.Fatalf("over-limit chain: CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	loop := mk("https", "127.0.0.1:443")
	if err := httpClient.CheckRedirect(loop, []*http.Request{mk("https", "192.0.2.1:443")}); err == nil {
		t.Fatal("cross-host hop to loopback: CheckRedirect = nil, want a refusal (redirectTargetAllowed)")
	}
}

// roundTripFunc adapts a func to http.RoundTripper (routing pins).
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestReqCloseRoutesFlaggedRequests pins the uaRoundTripper routing: every
// req.Close-flagged request goes to the no-reuse (fresh) transport, every
// unflagged request to the pooled (base) transport. req.Close alone does
// NOT force a dial on a pooled transport — Transport.getConn serves an
// idle conn regardless of the flag (verified on Go 1.26) — so the flag is
// only a signal that this router must act on.
func TestReqCloseRoutesFlaggedRequests(t *testing.T) {
	var baseN, freshN int
	rt := uaRoundTripper{
		base:  roundTripFunc(func(*http.Request) (*http.Response, error) { baseN++; return nil, nil }),
		fresh: roundTripFunc(func(*http.Request) (*http.Response, error) { freshN++; return nil, nil }),
	}
	mk := func(closeFlag bool) *http.Request {
		r, err := http.NewRequest(http.MethodGet, "https://h.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Close = closeFlag
		return r
	}
	for _, closeFlag := range []bool{false, true, true, false} {
		_, _ = rt.RoundTrip(mk(closeFlag))
	}
	if baseN != 2 || freshN != 2 {
		t.Fatalf("routing: base=%d fresh=%d, want 2/2 (req.Close routes to the no-reuse transport)", baseN, freshN)
	}
}

// TestPinnedRedirectHopDialsFreshConn is the end-to-end proof of the same
// invariant on the live probe client: a PINNED cross-host HTTPS redirect hop
// must DIAL, not ride the pooled conn its target left behind. The pool is
// pre-warmed with an idle conn for the redirect target (two direct probes:
// fresh-dial+closed, then keep-alive+pooled), the origin 302s to that same
// host:port, and the target must see a THIRD client connection. Riding the
// pooled conn would dial WITHOUT the checked pin (that conn's IP was
// resolved under the sensor's own lookup, not this probe's) — the exact
// shape the pin map exists to close.
func TestPinnedRedirectHopDialsFreshConn(t *testing.T) {
	ct := newCertTracker()
	const targetHost = "pinned-hop-target.example.test"
	cert := selfSignedTLSForHost(t, targetHost)

	var mu sync.Mutex
	seen := map[string]bool{}
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	targetPort := tlsSrv.Listener.Addr().(*net.TCPAddr).Port

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("https://%s:%d/", targetHost, targetPort), http.StatusFound)
	}))
	defer origin.Close()

	startFakeDNS(t, "10.99.99.50") // target resolves RFC1918: guard allows, pin records
	oldDialer := probeDialer
	probeDialer = loopbackDialer{} // pinned IP -> where the test servers live
	t.Cleanup(func() {
		probeDialer = oldDialer
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})

	ctx := context.Background()
	targetURL := fmt.Sprintf("https://%s:%d/", targetHost, targetPort)
	// Warm the pool for the redirect target: probe 1 forces a fresh
	// handshake (no cert entry) and its conn is closed (req.Close), probe 2
	// has a fresh cert -> keep-alive conn lands in the idle pool.
	if res := probeHTTP(ctx, targetURL, 5*time.Second, ct); res.Lost {
		t.Fatalf("warm probe 1 lost: %+v", res)
	}
	if res := probeHTTP(ctx, targetURL, 5*time.Second, ct); res.Lost {
		t.Fatalf("warm probe 2 lost: %+v", res)
	}
	mu.Lock()
	warm := len(seen)
	mu.Unlock()
	if warm != 2 {
		t.Fatalf("warm-up opened %d connections, want 2 (dial+close, then dial+pooled)", warm)
	}

	// The redirect hop is flagged req.Close by CheckRedirect (pinned +
	// HTTPS): it must open a NEW conn, so the target sees 3 in total.
	if res := probeHTTP(ctx, origin.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("origin probe (redirect chain) lost: %+v", res)
	}
	mu.Lock()
	total := len(seen)
	mu.Unlock()
	if total != 3 {
		t.Fatalf("target saw %d connections over warm-up + redirect, want 3 — the flagged hop rode the pooled conn (req.Close did not force a dial)", total)
	}
}

// ---- consolidated from redirect_pin_multiip_test.go ----

// M13 (2026-12-10 review): a cross-host redirect hop pins EVERY vetted IP,
// not just addrs[0]; the dial hooks fall through them in order.

type pinRecordingDialer struct {
	mu    sync.Mutex
	tried []string
	// fail reports whether an address should refuse; ok conns land on a
	// local listener.
	fail   func(host string) bool
	target string
}

func (d *pinRecordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	d.mu.Lock()
	d.tried = append(d.tried, host)
	d.mu.Unlock()
	if d.fail(host) {
		return nil, errors.New("connect: network is unreachable")
	}
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func (d *pinRecordingDialer) triedList() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tried...)
}

// TestRedirectTargetAllowedReturnsEveryCheckedIP: dual-stack answer keeps
// both addresses in resolver order; one blocked address among them still
// refuses the whole hop (the all-addresses vetting is unchanged).
func TestRedirectTargetAllowedReturnsEveryCheckedIP(t *testing.T) {
	orig := redirectLookup
	t.Cleanup(func() { redirectLookup = orig })
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "dual.example":
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::7")}, {IP: net.ParseIP("203.0.113.9")}}, nil
		case "poisoned.example":
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}, {IP: net.ParseIP("127.0.0.1")}}, nil
		}
		return nil, errors.New("nxdomain")
	}
	ips, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: "dual.example"}, &url.URL{Scheme: "https", Host: "orig.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || !ips[0].Equal(net.ParseIP("2001:db8::7")) || !ips[1].Equal(net.ParseIP("203.0.113.9")) {
		t.Fatalf("want both vetted IPs in resolver order, got %v", ips)
	}
	if _, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: "poisoned.example"}, &url.URL{Scheme: "https", Host: "orig.example"}); err == nil {
		t.Fatal("a loopback address among the answers must still refuse the hop")
	}
}

// TestPinnedRedirectDialFallsThroughToSecondIP: the IPv6-first answer on an
// IPv4-only host. The old pin kept only addrs[0], so the hop failed 100% of
// the time without ever trying the already-vetted IPv4 address.
func TestPinnedRedirectDialFallsThroughToSecondIP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	d := &pinRecordingDialer{fail: func(h string) bool { return h == "2001:db8::7" }, target: ln.Addr().String()}
	orig := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = orig })

	pins := &redirectPins{m: map[string][]net.IP{
		"dual.example": {net.ParseIP("2001:db8::7"), net.ParseIP("203.0.113.9")},
	}}
	ctx := context.WithValue(context.Background(), pinsKey{}, pins)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	for name, dial := range map[string]func(context.Context, string, string) (net.Conn, error){
		"probeDial": probeDial,
	} {
		d.mu.Lock()
		d.tried = nil
		d.mu.Unlock()
		conn, err := dial(ctx, "tcp", "dual.example:80")
		if err != nil {
			t.Fatalf("%s: dial failed although the second vetted IP is reachable: %v (tried %v)", name, err, d.triedList())
		}
		conn.Close()
		got := d.triedList()
		if len(got) != 2 || got[0] != "2001:db8::7" || got[1] != "203.0.113.9" {
			t.Fatalf("%s: dial order = %v, want [2001:db8::7 203.0.113.9]", name, got)
		}
	}

	// All pinned IPs failing returns the error (and never dials anything
	// outside the pinned set).
	d.fail = func(string) bool { return true }
	d.mu.Lock()
	d.tried = nil
	d.mu.Unlock()
	if _, err := probeDial(ctx, "tcp", "dual.example:80"); err == nil {
		t.Fatal("every pinned IP refused: want an error")
	}
	for _, h := range d.triedList() {
		if h != "2001:db8::7" && h != "203.0.113.9" {
			t.Fatalf("dialed %q outside the vetted pin set", h)
		}
	}

	// An unpinned host still dials the hostname through the resolver path.
	d.fail = func(string) bool { return false }
	d.mu.Lock()
	d.tried = nil
	d.mu.Unlock()
	conn, err := probeDial(ctx, "tcp", "plain.example:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := d.triedList(); len(got) != 1 || got[0] != "plain.example" {
		t.Fatalf("unpinned dial = %v, want the hostname untouched", got)
	}
}

// ---- consolidated from redirect_rebinding_test.go ----

// Probe redirect guard + DNS-rebinding TOCTOU: same-host hops pass, cross-host
// pivots into loopback/link-local/metadata are refused, and the dial is pinned to
// the checked IP while the hostname is kept for SNI/cert verification.

// TestRedirectTargetAllowed locks the probe redirect guard: same-host hops
// pass (router.local/ -> /login shape), cross-host pivots into loopback /
// link-local metadata are refused, and LAN cross-host hops stay allowed.
func TestRedirectTargetAllowed(t *testing.T) {
	cases := []struct {
		host, orig string
		wantErr    bool
		why        string
	}{
		{"router.local", "router.local", false, "same-host hop"},
		{"ROUTER.local", "router.local", false, "same-host case-insensitive"},
		{"127.0.0.1", "example.com", true, "cross-host loopback"},
		{"169.254.169.254", "example.com", true, "cloud metadata"},
		{"0.1.2.3", "example.com", true, "0.0.0.0/8 local route"},
		{"100.64.0.1", "example.com", true, "carrier NAT"},
		{"10.99.99.50", "example.com", false, "LAN redirect stays allowed"},
		{"10.0.0.7", "example.com", false, "RFC1918 redirect allowed"},
		{"::ffff:169.254.169.254", "example.com", true, "IPv4-mapped metadata literal"},
		{"::ffff:127.0.0.1", "example.com", true, "IPv4-mapped loopback literal"},
		{"::7f00:1", "example.com", true, "IPv4-EMBEDDED loopback literal (a hand-copied judge misses embeddedIPv4)"},
		{"::a9fe:a9fe", "example.com", true, "IPv4-EMBEDDED metadata literal"},
		{"::127.0.0.1", "example.com", true, "dotted-quad embedded loopback literal"},
		{"fe80::1%eth0", "example.com", true, "zoned link-local literal"},
		{"fe80::1%25eth0", "example.com", true, "zoned literal, percent-encoded zone (URL.Hostname form)"},
		{"203.0.113.5", "example.com", false, "public literal stays allowed"},
		{"2001:db8::1", "example.com", false, "public IPv6 literal stays allowed"},
		{"", "example.com", true, "empty host"},
	}
	for _, c := range cases {
		// url.URL.Hostname() requires BRACKETED IPv6 — a bare literal
		// gets mangled by the port split ("2001:db8::1" -> "2001:db8:").
		// Real redirect URLs always carry brackets; the test constructs
		// them here.
		host := c.host
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		_, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: host}, &url.URL{Scheme: "https", Host: c.orig})
		if c.wantErr && err == nil {
			t.Errorf("redirectTargetAllowed(%q, %q) = nil, want refusal (%s)", c.host, c.orig, c.why)
		}
		if !c.wantErr && err != nil {
			t.Errorf("redirectTargetAllowed(%q, %q) = %v, want allow (%s)", c.host, c.orig, err, c.why)
		}
	}
}

// TestProbeHTTPCrossHostMetadataRedirectIsLoss drives the real probe client
// end to end: a public-ish (here: httptest, loopback) server that 302s to a
// literal link-local address must NOT have that hop fetched — the probe
// records a loss, and no request reaches the metadata stand-in.
//
// Note the first hop here is loopback itself: the INITIAL request is the
// operator's configured target and is deliberately unguarded, so the guard
// must reject the CROSS-HOP to 169.254.169.254 while never dialing it.

// TestProbeHTTPCrossHostMetadataRedirectIsLoss drives the real probe client
// end to end: a public-ish (here: httptest, loopback) server that 302s to a
// literal link-local address must NOT have that hop fetched — the probe
// records a loss, and no request reaches the metadata stand-in.
//
// Note the first hop here is loopback itself: the INITIAL request is the
// operator's configured target and is deliberately unguarded, so the guard
// must reject the CROSS-HOP to 169.254.169.254 while never dialing it.
func TestProbeHTTPCrossHostMetadataRedirectIsLoss(t *testing.T) {
	ct := newCertTracker()
	metadataHit := false
	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metadataHit = true
	}))
	defer meta.Close()
	meta.Close() // free the port; 127.0.0.1:<port> now refuses instead of answering

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cross-host pivot to the link-local metadata range.
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !res.Lost {
		t.Fatalf("metadata redirect marked up, want loss (guard failed): %+v", res)
	}
	if metadataHit {
		t.Fatal("probe actually fetched the metadata-stand-in URL")
	}
}

// TestProbeHTTPRedirectRebindingClosed proves the check-then-dial TOCTOU is
// closed: a hostname that resolves to a public IP at check time
// (redirectTargetAllowed passes) but to a loopback IP at dial time (DNS
// rebinding) must NOT have the probe dial the loopback address. The fix
// rewrites the redirect URL to the checked IP, so the transport dials the
// public IP directly (no re-resolution) and the loopback stand-in is never
// reached.

// TestProbeHTTPRedirectRebindingClosed proves the check-then-dial TOCTOU is
// closed: a hostname that resolves to a public IP at check time
// (redirectTargetAllowed passes) but to a loopback IP at dial time (DNS
// rebinding) must NOT have the probe dial the loopback address. The fix
// rewrites the redirect URL to the checked IP, so the transport dials the
// public IP directly (no re-resolution) and the loopback stand-in is never
// reached.
func TestProbeHTTPRedirectRebindingClosed(t *testing.T) {
	ct := newCertTracker()
	// Rebinding stand-in: a server on loopback. If the dial goes to
	// 127.0.0.1:<port> (the rebinding IP), this server receives the
	// request. If the dial goes to 203.0.113.1:<port> (the checked IP),
	// it does not.
	rebindingHit := int32(0)
	rebindingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.StoreInt32(&rebindingHit, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer rebindingSrv.Close()
	rebindingPort := rebindingSrv.Listener.Addr().(*net.TCPAddr).Port

	// Minimal DNS-over-UDP responder: returns 203.0.113.1 on the first
	// lookup (the check) and 127.0.0.1 on the second (the dial, if it
	// happens). With the fix, only the first lookup occurs.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind UDP for DNS responder: %v", err)
	}
	defer udpConn.Close()
	dnsAddr := udpConn.LocalAddr().(*net.UDPAddr)

	var callCount int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			// Walk the question name to find the end of the question
			// section (name + 2-byte qtype + 2-byte qclass).
			i := 12
			questionEnd := -1
			for i+3 < n && buf[i] != 0 {
				l := int(buf[i])
				if i+l+1 > n {
					break
				}
				i += l + 1
			}
			if i < n && buf[i] == 0 && i+5 <= n {
				questionEnd = i + 1 + 4
			}
			if questionEnd < 0 {
				continue
			}
			call := atomic.AddInt32(&callCount, 1)
			var ipBytes []byte
			if call == 1 {
				ipBytes = []byte{203, 0, 113, 1} // public (check passes)
			} else {
				ipBytes = []byte{127, 0, 0, 1} // loopback (rebinding)
			}
			resp := append([]byte(nil), buf[0:2]...)
			resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:questionEnd]...)
			resp = append(resp,
				0x00,
				0x00, 0x01, 0x00, 0x01,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x04,
			)
			resp = append(resp, ipBytes...)
			udpConn.WriteTo(resp, from)
		}
	}()

	oldResolver := net.DefaultResolver
	// Bound the seam dialer: the hop dials 203.0.113.1 (blackholed), and
	// Go 1.26's getConn DETACHES the dial ctx from the request ctx ("the
	// dial should proceed even if the request is canceled"), so the
	// un-timeouted probeDialer would keep the transport's dialConn dialing
	// ~2min past the 5s probe timeout — past this test's deferred
	// restores and later tests' probeDialer/resolver writes (the -race
	// hit). A short Timeout lands the dial failure inside
	// the pending-request window, so the result delivery synchronizes the
	// dialConn with this test goroutine (happens-before) before any
	// global is restored.
	oldProbeDialer := probeDialer
	probeDialer = &net.Dialer{Timeout: 2 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" {
				return nil, fmt.Errorf("resolver: no TCP DNS in this test")
			}
			d := &net.Dialer{}
			c, err := d.DialContext(ctx, "udp4", dnsAddr.String())
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	}
	defer func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
		time.Sleep(50 * time.Millisecond) // let any in-flight dialer goroutine finish
		net.DefaultResolver = oldResolver
		probeDialer = oldProbeDialer
	}()

	// Source server 302s to the rebinding hostname on the stand-in's port.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("http://rebind.example.com:%d/", rebindingPort), http.StatusFound)
	}))
	defer srv.Close()

	res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct)
	if !res.Lost {
		t.Fatalf("probe marked up, want loss (203.0.113.1 is not a real server): %+v", res)
	}
	if atomic.LoadInt32(&rebindingHit) != 0 {
		t.Fatal("probe dialed the rebinding loopback address — TOCTOU not closed")
	}
}

// loopbackDialer dials every address to 127.0.0.1 (the httptest servers'
// host), preserving the port and network. It lets a cross-host redirect hop
// — whose pinned IP is a non-loopback RFC1918 address the redirect guard
// requires — actually reach a loopback test server.

// loopbackDialer dials every address to 127.0.0.1 (the httptest servers'
// host), preserving the port and network. It lets a cross-host redirect hop
// — whose pinned IP is a non-loopback RFC1918 address the redirect guard
// requires — actually reach a loopback test server.
type loopbackDialer struct{}

func (loopbackDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

// TestProbeHTTPCrossHostRedirectKeepsHostname proves the cross-host redirect
// fix end to end: a redirect hop to a DIFFERENT hostname must (a) dial the
// checked IP (closing the DNS-rebinding TOCTOU) and (b) keep the hostname
// for SNI and cert verification — a cert issued for the DNS name (no IP SAN)
// verifies correctly. Rewriting the URL to the IP in CheckRedirect
// would let probeDialTLS see an IP literal: Go blanks the SNI and verifyHTTPCert
// judges the cert against the IP, failing this DNS-name cert (a permanent
// loss for https://host → https://other.host redirects). The httptest servers
// bind loopback — which the guard refuses for cross-host hops — so the test
// stubs the resolver (target → RFC1918 IP) and the dialer (pinned IP →
// loopback) to exercise the hop.

// TestProbeHTTPCrossHostRedirectKeepsHostname proves the cross-host redirect
// fix end to end: a redirect hop to a DIFFERENT hostname must (a) dial the
// checked IP (closing the DNS-rebinding TOCTOU) and (b) keep the hostname
// for SNI and cert verification — a cert issued for the DNS name (no IP SAN)
// verifies correctly. Rewriting the URL to the IP in CheckRedirect
// would let probeDialTLS see an IP literal: Go blanks the SNI and verifyHTTPCert
// judges the cert against the IP, failing this DNS-name cert (a permanent
// loss for https://host → https://other.host redirects). The httptest servers
// bind loopback — which the guard refuses for cross-host hops — so the test
// stubs the resolver (target → RFC1918 IP) and the dialer (pinned IP →
// loopback) to exercise the hop.
func TestProbeHTTPCrossHostRedirectKeepsHostname(t *testing.T) {
	ct := newCertTracker()
	const targetHost = "redirect-target.example.test"
	cert := selfSignedTLSForHost(t, targetHost)

	// TLS server on loopback serving the target-host cert; it REQUIRES the
	// SNI to be the target hostname (proves the client sent it — an IP-literal
	// dial would blank the SNI and the handshake would fail here).
	var gotSNI atomic.Value
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	tlsSrv.TLS = &tls.Config{
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			gotSNI.Store(hi.ServerName)
			if hi.ServerName != targetHost {
				return nil, fmt.Errorf("server requires SNI=%s, got %q", targetHost, hi.ServerName)
			}
			return &cert, nil
		},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	targetPort := tlsSrv.Listener.Addr().(*net.TCPAddr).Port

	// Origin server 302s to the target hostname (cross-host). The target
	// resolves (fake DNS) to a non-loopback RFC1918 IP, so the redirect guard
	// allows the hop and records a pin.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("https://%s:%d/", targetHost, targetPort), http.StatusFound)
	}))
	defer origin.Close()

	// Fake DNS: every hostname → 10.99.99.50 (RFC1918, passes the guard).
	startFakeDNS(t, "10.99.99.50")

	// Fake dialer: pinned IP (or loopback) → 127.0.0.1, where the servers live.
	oldDialer := probeDialer
	probeDialer = loopbackDialer{}
	t.Cleanup(func() { probeDialer = oldDialer })

	res := probeHTTP(context.Background(), origin.URL, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("cross-host redirect marked loss, want 200 (SNI/cert broken): %+v", res)
	}
	if res.Status == nil || *res.Status != 200 {
		t.Fatalf("status = %v, want 200", res.Status)
	}
	if got, _ := gotSNI.Load().(string); got != targetHost {
		t.Fatalf("SNI = %q, want %q (the dial must keep the hostname for SNI)", got, targetHost)
	}
}

// TestValidVersionToken locks the fetchRelease URL-path guard: normal tags
// (incl. pre-release) pass, traversal and whitespace/control junk fail.

// TestRedirectGuardRefusesEmptyAnswer: LookupIPAddr may return an
// empty slice WITHOUT an error (an empty DNS answer); the guard must refuse
// it (nothing to vet, pin or dial) instead of passing it through.
// Behavioral since M13 introduced the redirectLookup seam (this was a
// source-shape pin while the path was untriggerable through the global
// resolver).
func TestRedirectGuardRefusesEmptyAnswer(t *testing.T) {
	orig := redirectLookup
	t.Cleanup(func() { redirectLookup = orig })
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) { return nil, nil }
	ips, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: "empty.example"}, &url.URL{Scheme: "https", Host: "orig.example"})
	if err == nil || len(ips) != 0 {
		t.Fatalf("empty DNS answer: got ips=%v err=%v, want refusal", ips, err)
	}
}

// ---- consolidated from release_host_allowlist_test.go ----

// nits-api item 1 pins (releaseHostAllowed case+wildcard). Two shapes the
// old code got wrong: (a) the allowlist was case-SENSITIVE — DNS names are
// case-insensitive, so a mixed-case redirect to an allowed host (e.g.
// Objects.GitHubUserContent.com) was refused and a legitimate update would
// have failed; (b) the githubusercontent.com CDN zone was admitted by
// DOTTED-SUFFIX match — any *.githubusercontent.com subdomain passed, not
// just the two hosts that actually serve release assets.
func TestReleaseHostAllowedCaseInsensitive(t *testing.T) {
	allowed := []string{
		"github.com", "GitHub.com", "GITHUB.COM",
		"api.github.com", "API.GitHub.com",
		"codeload.github.com", "CodeLoad.github.COM",
		"objects.githubusercontent.com", "Objects.GitHubUserContent.com",
		"release-assets.githubusercontent.com", "RELEASE-ASSETS.GITHUBUSERCONTENT.COM",
	}
	for _, h := range allowed {
		if !releaseHostAllowed(h) {
			t.Errorf("releaseHostAllowed(%q) = false; want true (DNS is case-insensitive)", h)
		}
	}
}

func TestReleaseHostAllowedNoZoneWildcard(t *testing.T) {
	refused := []string{
		// Real githubusercontent.com subdomains that are NOT asset hosts:
		// the old dotted-suffix rule admitted all of them.
		"raw.githubusercontent.com",
		"private-user-images.githubusercontent.com",
		"any-random-sub.githubusercontent.com",
		// The zone apex serves no release asset.
		"githubusercontent.com",
		// Lookalike + suffix-attack shapes (refused before AND after).
		"evilgithubusercontent.com",
		"objects.githubusercontent.com.evil.com",
		"evil.example.com",
		"",
	}
	for _, h := range refused {
		if releaseHostAllowed(h) {
			t.Errorf("releaseHostAllowed(%q) = true; want false (the CDN zone is not wildcarded)", h)
		}
	}
}

func TestReleaseURLAllowedCaseVariant(t *testing.T) {
	// The same rule rides the initial-asset-URL path: url.Parse does NOT
	// lowercase the host, so the case-insensitivity must live in
	// releaseHostAllowed.
	if !releaseURLAllowed("https://RELEASE-ASSETS.GITHUBUSERCONTENT.COM/invizen/pulsemon/releases/download/v1.3.6/pulsemon") {
		t.Error("releaseURLAllowed must accept a mixed-case asset host")
	}
	if releaseURLAllowed("https://random.githubusercontent.com/asset") {
		t.Error("releaseURLAllowed must refuse a non-asset githubusercontent.com subdomain")
	}
	// Positive controls: the unchanged shapes still behave.
	if !releaseURLAllowed("https://api.github.com/repos/x/y/releases/latest") {
		t.Error("releaseURLAllowed must accept api.github.com")
	}
	if releaseURLAllowed("http://objects.githubusercontent.com/assets/123") {
		t.Error("releaseURLAllowed must refuse cleartext")
	}
}

// ---- consolidated from tcp_test.go ----

func TestValidTCPTarget(t *testing.T) {
	cases := []struct {
		target string
		ok     bool
	}{
		{"10.0.0.5:5432", true},
		{"192.168.1.1:22", true},
		{"nas:5432", true},       // bare single-label LAN name
		{"example.com:80", true}, // dotted hostname
		{"127.0.0.1:1", true},
		{"127.0.0.1:65535", true},
		{"10.0.0.5", false},           // no port
		{"nas", false},                // no port
		{"10.0.0.5:0", false},         // port out of range
		{"10.0.0.5:65536", false},     // port out of range
		{"10.0.0.5:abc", false},       // non-numeric port
		{"10.0.0.5:-1", false},        // negative port
		{"999.999.999.999:80", false}, // out-of-range octets
		{"[::1]:80", false},           // IPv6 (product is IPv4-only)
		{"", false},
		{" 10.0.0.5:80", false}, // leading space is not trimmed (input hygiene)
	}
	for _, c := range cases {
		if got := validTCPTarget(c.target); got != c.ok {
			t.Errorf("validTCPTarget(%q) = %v, want %v", c.target, got, c.ok)
		}
	}
}

// listenTCP starts a throwaway TCP listener on loopback and returns its
// address plus a cleanup.
func listenTCP(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return l.Addr().String(), func() { l.Close() }
}

func TestProbeTCPOpenPort(t *testing.T) {
	addr, cleanup := listenTCP(t)
	defer cleanup()

	r := probeTCP(context.Background(), addr, 2*time.Second, defaultDNS)
	if r.Lost {
		t.Fatalf("probe to open port lost: %v", r.Err)
	}
	// Windows' monotonic clock ticks at ~0.5-15ms, so a loopback connect
	// (microseconds) legitimately measures 0 there; elsewhere it must be > 0.
	if r.Elapsed < 0 || (runtime.GOOS != "windows" && r.Elapsed == 0) {
		t.Errorf("elapsed = %v, want > 0 (>= 0 on windows: clock granularity)", r.Elapsed)
	}
	if r.IP != "127.0.0.1" {
		t.Errorf("ip = %q, want 127.0.0.1", r.IP)
	}
	if r.DNS {
		t.Error("loopback IP literal misclassified as DNS")
	}
}

func TestProbeTCPClosedPort(t *testing.T) {
	// Grab a free port, then close the listener so the dial is refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	l.Close()

	r := probeTCP(context.Background(), addr, 2*time.Second, defaultDNS)
	if !r.Lost {
		t.Fatal("probe to closed port not lost")
	}
	if r.DNS {
		t.Error("connection refusal misclassified as DNS failure")
	}
	if r.IP != "127.0.0.1" {
		t.Errorf("ip = %q, want 127.0.0.1", r.IP)
	}
}

func TestProbeTCPTimeout(t *testing.T) {
	// TEST-NET-1 (RFC 5737): documentation space, not routed on a LAN —
	// the connect runs out its budget. (An environment that answers with
	// an immediate no-route error is fine too: the assertion is Lost.)
	r := probeTCP(context.Background(), "192.0.2.1:80", 400*time.Millisecond, defaultDNS)
	if !r.Lost {
		t.Fatal("probe to unroutable IP not lost")
	}
	if r.DNS {
		t.Error("IP literal misclassified as DNS failure")
	}
}

func TestProbeTCPDNSFailure(t *testing.T) {
	// RFC 2606 .invalid: guaranteed not to resolve (same pattern as
	// ping_test.go's resolver tests).
	r := probeTCP(context.Background(), "nonexistent-host-pulsemon-test.invalid:5432", 2*time.Second, defaultDNS)
	if !r.Lost {
		t.Fatal("unresolvable host not lost")
	}
	if !r.DNS {
		t.Error("DNS failure not classified (the dns_error column would be empty)")
	}
	if r.IP != "" {
		t.Errorf("ip = %q, want empty (no target IP was known)", r.IP)
	}
}

func TestProbeTargetDispatchesTCP(t *testing.T) {
	addr, cleanup := listenTCP(t)
	defer cleanup()

	o := realProbeTarget(context.Background(), "tcp", addr, 2*time.Second)
	if o.lost {
		t.Fatalf("dispatched tcp probe lost: ip=%q", o.ip)
	}
	if o.rttMs < 0 || (runtime.GOOS != "windows" && o.rttMs == 0) { // windows: clock granularity, see TestProbeTCPOpenPort
		t.Errorf("rttMs = %v, want > 0 (>= 0 on windows)", o.rttMs)
	}
	if o.ip != "127.0.0.1" {
		t.Errorf("ip = %q, want 127.0.0.1", o.ip)
	}
	if o.httpCode != nil || o.certExpiry != nil {
		t.Error("tcp outcome carries http fields")
	}
	if o.dnsErr != "" {
		t.Errorf("dnsErr = %q, want empty", o.dnsErr)
	}
}

func TestNormalizeProbeTypeTCP(t *testing.T) {
	for _, in := range []string{"tcp", "TCP", " Tcp "} {
		if got := normalizeProbeType(in); got != "tcp" {
			t.Errorf("normalizeProbeType(%q) = %q, want tcp", in, got)
		}
	}
}

func TestSensorSpecValidateTCP(t *testing.T) {
	full := func(target string) sensorSpec {
		return sensorSpec{Name: "pg", Target: target, Type: "tcp", IntervalS: 60, TimeoutMS: 1000, LossWarn: 25, DownAfter: 2, SpikeMult: 5}
	}
	check := func(target string, wantErr bool) {
		t.Helper()
		s := full(target) // a func-call result is not addressable; materialize before the pointer-receiver validate
		err := s.validate()
		if (err != nil) != wantErr {
			t.Errorf("validate(%q) = %v, wantErr=%v", target, err, wantErr)
		}
	}
	check("10.0.0.5:5432", false)
	check("example.com:5432", false)
	check("nas:22", false)
	check("10.0.0.5", true)                   // portless
	check("10.0.0.5:70000", true)             // out of range
	check("https://example.com/health", true) // an http URL is not a tcp target
}

// TestProbeTCPIPv6LiteralIsCleanLoss pins the probeTCP nil-IP guard: an IPv6
// literal (a hand-edited row; save-time validation rejects these) resolves to
// no IPv4 (resolveICMP returns nil, nil). Before the fix probeTCP dialed
// ":port" (an empty host is localhost); now it is a clean loss.
func TestProbeTCPIPv6LiteralIsCleanLoss(t *testing.T) {
	res := probeTCP(context.Background(), "[2001:db8::1]:80", time.Second, defaultDNS)
	if !res.Lost {
		t.Fatalf("probeTCP on an IPv6 literal: want Lost, got %+v", res)
	}
	if res.IP != "" {
		t.Fatalf("probeTCP on an IPv6 literal: want empty IP, got %q", res.IP)
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "no IPv4 address") {
		t.Fatalf("probeTCP on an IPv6 literal: want a 'no IPv4 address' error, got %v", res.Err)
	}
}

// ---- consolidated from m5_maxbytes_test.go ----

func TestM5TrailingDataOverLimitIs413(t *testing.T) {
	// Whitespace trailing data keeps the scanner on the READ path (a
	// syntax-bad byte would 400 before the limit is reached) — exactly
	// the finding's case: valid JSON + >1 MiB of trailing data.
	body := `{"a":1}` + strings.Repeat(" ", 5000)
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	mlr := http.MaxBytesReader(nil, r.Body, 1024)
	var v map[string]any
	dec := json.NewDecoder(mlr)
	err := decodeJSONBody(dec, &v)
	if err == nil {
		t.Fatal("decodeJSONBody accepted >1 MiB of trailing data")
	}
	code, _ := requestBodyErr(err)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("requestBodyErr = %d, want 413 — the *http.MaxBytesError was wrapped into a generic 400", code)
	}
}

func TestM5TrailingGarbageStays400(t *testing.T) {
	body := `{"a":1} garbage`
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	var v map[string]any
	dec := json.NewDecoder(r.Body)
	err := decodeJSONBody(dec, &v)
	if err == nil {
		t.Fatal("decodeJSONBody accepted trailing garbage")
	}
	code, _ := requestBodyErr(err)
	if code != http.StatusBadRequest {
		t.Fatalf("requestBodyErr = %d, want 400 for ordinary trailing garbage", code)
	}
	if errors.Is(err, io.EOF) {
		t.Fatal("trailing-garbage error must not be io.EOF")
	}
}

// ---- consolidated from http_checks_test.go ----
func TestParseExpectedStatuses(t *testing.T) {
	cases := []struct {
		in      string
		want    []int
		wantErr bool
	}{
		{"", nil, false},
		{"  ", nil, false},
		{"200", []int{200}, false},
		{"200, 204", []int{200, 204}, false},
		{"200,200,204", []int{200, 204}, false}, // duplicates collapse
		{"401", []int{401}, false},
		{"abc", nil, true},
		{"99", nil, true},
		{"600", nil, true},
		{"200,", nil, true},
		{",200", nil, true},
		{"20a", nil, true},
		{"-200", nil, true},
	}
	for _, c := range cases {
		got, err := parseExpectedStatuses(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseExpectedStatuses(%q): want error, got %v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseExpectedStatuses(%q): unexpected error %v", c.in, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("parseExpectedStatuses(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("parseExpectedStatuses(%q) = %v, want %v", c.in, got, c.want)
				break
			}
		}
	}
}

func TestHTTPStatusUp(t *testing.T) {
	cases := []struct {
		code  int
		allow string
		want  bool
	}{
		{200, "", true}, {204, "", true}, {301, "", false}, {404, "", false}, {500, "", false},
		{200, "200,204", true}, {204, "200,204", true}, {201, "200,204", false},
		{401, "401", true}, {200, "401", false}, // a 401 sensor must not pass on a 200
		{200, "abc", false}, {500, "abc", false}, // corrupt stored allowlist: nothing is up
	}
	for _, c := range cases {
		if got := httpStatusUp(c.code, c.allow); got != c.want {
			t.Errorf("httpStatusUp(%d, %q) = %v, want %v", c.code, c.allow, got, c.want)
		}
	}
}

func TestHTTPBodyChecksPass(t *testing.T) {
	body := []byte(`<html><title>Dashboard</title><p>Service OK, 42 workers</p></html>`)
	cases := []struct {
		checks httpChecks
		want   bool
	}{
		{httpChecks{}, true},
		{httpChecks{BodyContains: "service ok"}, true}, // case-insensitive
		{httpChecks{BodyContains: "SERVICE"}, true},
		{httpChecks{BodyContains: "missing"}, false},
		{httpChecks{BodyNotContains: "error"}, true},
		{httpChecks{BodyNotContains: "DASHBOARD"}, false},
		{httpChecks{BodyContains: "ok", BodyNotContains: "workers"}, false},
	}
	for _, c := range cases {
		if got := httpBodyChecksPass(body, c.checks); got != c.want {
			t.Errorf("httpBodyChecksPass(%+v) = %v, want %v", c.checks, got, c.want)
		}
	}
}

func TestProbeHTTPCheckedStatusAllowlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	up := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{ExpectedStatuses: "204"})
	if up.Lost {
		t.Fatalf("204 with allowlist 204: want up, got lost (err=%v)", up.Err)
	}
	if up.Status == nil || *up.Status != 204 {
		t.Fatalf("status should still be recorded, got %v", up.Status)
	}
	down := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{ExpectedStatuses: "200"})
	if !down.Lost {
		t.Fatal("204 with allowlist 200: want lost")
	}
	if down.Status == nil || *down.Status != 204 {
		t.Fatalf("status should be recorded even on check failure, got %v", down.Status)
	}
	// Zero checks preserves the default 2xx rule: 204 is up.
	def := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(), httpChecks{})
	if def.Lost {
		t.Fatal("zero checks: 204 should be up under the default 2xx rule")
	}
}

func TestProbeHTTPCheckedBodyChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"OK","workers":42}`))
	}))
	defer srv.Close()

	probe := func(checks httpChecks) httpProbeResult {
		return probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(), checks)
	}
	if r := probe(httpChecks{BodyContains: "workers"}); r.Lost {
		t.Fatalf("body_contains present: want up, got lost (err=%v)", r.Err)
	}
	if r := probe(httpChecks{BodyContains: "WORKERS"}); r.Lost {
		t.Fatal("body_contains must be case-insensitive")
	}
	if r := probe(httpChecks{BodyContains: "missing"}); !r.Lost {
		t.Fatal("body_contains absent: want lost")
	}
	if r := probe(httpChecks{BodyNotContains: "error"}); r.Lost {
		t.Fatal("body_not_contains absent: want up")
	}
	if r := probe(httpChecks{BodyNotContains: "ok"}); !r.Lost {
		t.Fatal("body_not_contains present (case-insensitive): want lost")
	}
	// Status judgment still applies first: a 200 body check passes, but a
	// status allowlist miss is a loss regardless of the body.
	if r := probe(httpChecks{ExpectedStatuses: "201", BodyContains: "workers"}); !r.Lost {
		t.Fatal("allowlist miss must be lost even when the body matches")
	}
}

// TestProbeHTTPCheckedBodyReadFailureFails pins MAJ-5: a body read that
// fails mid-stream (Content-Length promised, connection closed early) must
// fail the probe — the discarded read error let body_not_contains judge a
// truncated sample as a false-UP.
func TestProbeHTTPCheckedBodyReadFailureFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// Promise 100 bytes, send 2, hang up: the client's body reader
		// hits an unexpected EOF mid-body.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nok"))
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{BodyNotContains: "error"})
	if !r.Lost {
		t.Fatal("reset mid-body with body_not_contains: want lost (false-UP on discarded read error)")
	}
	if r.Err == nil {
		t.Fatal("body read failure should be named in the probe error")
	}
}

// TestProbeHTTPCheckedSlowBodyWithinTimeout pins MAJ-5: a body that streams
// slower than the old 250 ms drain bound but within the sensor's configured
// timeout must still be judged in full — the drain bound truncated it,
// reading body_contains false-DOWN and body_not_contains false-UP (the
// forbidden string arrived after the cancel).
func TestProbeHTTPCheckedSlowBodyWithinTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("start-"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()

	notContains := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{BodyNotContains: "forbidden"})
	if !notContains.Lost {
		t.Fatal("slow body within timeout, forbidden string arrives late: want lost (false-UP past the 250 ms drain bound)")
	}
	contains := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, newCertTracker(),
		httpChecks{BodyContains: "forbidden"})
	if contains.Lost {
		t.Fatalf("slow body within timeout, needle arriving late: want up, got lost (err=%v)", contains.Err)
	}
}

// ---- consolidated from http_drain_bound_test.go ----
// http_drain_bound_test.go — M8 pin: the opportunistic keep-alive body
// drain must not pin the probe for the remaining timeout on a streaming
// or slow-drip 200 response.
func TestProbeHTTPDrainBoundedOnStreamingBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush()
		}
		for i := 0; i < 200; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			_, _ = w.Write([]byte("x"))
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer srv.Close()

	start := time.Now()
	res := probeHTTP(context.Background(), srv.URL, 30*time.Second, newCertTracker())
	elapsed := time.Since(start)
	if res.Lost {
		t.Errorf("probe lost on a healthy 200 streaming endpoint (%v)", res.Err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("probeHTTP took %v on a streaming body — the keep-alive drain is not bounded", elapsed)
	}
}

// ---- consolidated from http_probe_m7_test.go ----
func TestM7ProbeTransportDisablesCompression(t *testing.T) {
	if !probeTransport.DisableCompression {
		t.Fatal("probeTransport.DisableCompression is false — a gzip-wrapped probe body races the drain abort (M7)")
	}
}

// TestM7DrainAbortUsesRequestCancel pins the abort mechanism: the drain
// bound must abort via the request context's cancel (net/http's
// concurrency-safe body-cancel path), never a concurrent resp.Body.Close()
// — the old form races a blocked Read on the same body (data race + panic
// risk).
func TestM7DrainAbortUsesRequestCancel(t *testing.T) {
	s := readSource(t, "http.go")
	if !strings.Contains(s, "time.AfterFunc(250*time.Millisecond, cancel)") {
		t.Fatal("the drain bound does not abort via cancel — the race-prone Close form is back (M7)")
	}
	if strings.Contains(s, "func() { _ = resp.Body.Close() }") {
		t.Fatal("the drain abort is a concurrent resp.Body.Close() — races a blocked Read (M7)")
	}
}

// TestM7GzipSlowDripProbeNoRace is the behavioral half: a server answering
// with Content-Encoding: gzip and dripping the body slowly (past the 250ms
// drain bound) must probe cleanly — status 200, no panic, and under -race
// no unordered-access report. The old shape's timer fired Close into the
// blocked Read here.
func TestM7GzipSlowDripProbeNoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for i := 0; i < 6; i++ {
			_, _ = w.Write([]byte("not-really-gzip-payload"))
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond) // ~480ms total, past the 250ms bound
		}
	}))
	defer srv.Close()
	r := probeHTTP(context.Background(), srv.URL, 10*time.Second, newCertTracker())
	if r.Lost || r.Status == nil || *r.Status != http.StatusOK {
		t.Fatalf("probe = %+v, want 200 up", r)
	}
}

// ---- consolidated from http_redirect_credentials_test.go ----
func TestRedirectStripsSensitiveHeadersOnUntrustedHops(t *testing.T) {
	oldLookup := redirectLookup
	redirectLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.50")}}, nil
	}
	t.Cleanup(func() { redirectLookup = oldLookup })

	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	orig := &http.Request{URL: parse("https://app.example.com:8443/"), Header: make(http.Header)}
	for _, tt := range []struct {
		name   string
		target string
	}{
		{name: "cross_port", target: "https://app.example.com:8080/"},
		{name: "subdomain", target: "https://sub.app.example.com/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{URL: parse(tt.target), Header: make(http.Header)}
			req.Header.Set("Authorization", "Basic test")
			req.Header.Set("Cookie", "session=test")
			if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
				t.Fatalf("CheckRedirect refused an allowed test hop: %v", err)
			}
			if got := req.Header.Get("Authorization"); got != "" {
				t.Fatalf("Authorization survived an untrusted redirect hop: %q", got)
			}
			if got := req.Header.Get("Cookie"); got != "" {
				t.Fatalf("Cookie survived an untrusted redirect hop: %q", got)
			}
		})
	}

	// The exact same-host/same-port path is the operator's own target and
	// must retain ordinary headers.
	req := &http.Request{URL: parse("https://app.example.com:8443/next"), Header: make(http.Header)}
	req.Header.Set("Authorization", "Basic test")
	req.Header.Set("Cookie", "session=test")
	if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
		t.Fatalf("same-host/same-port control was refused: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Basic test" {
		t.Fatalf("same-host/same-port Authorization = %q, want preserved", got)
	}
	if got := req.Header.Get("Cookie"); got != "session=test" {
		t.Fatalf("same-host/same-port Cookie = %q, want preserved", got)
	}
}

// TestRedirectAbsoluteLocationKeepsTargetUserinfo pins the credential
// restore: an absolute same-host Location (http://host:port/path) arrives
// without the target's userinfo — net/http keeps userinfo only when the
// Location is RELATIVE (resolved against the base) — so the next hop would
// go out uncredentialed: a permanent 401 false-down for servers that add a
// trailing slash. CheckRedirect re-attaches the operator's own userinfo on
// unjudged hops; judged hops keep their credential strip.
func TestRedirectAbsoluteLocationKeepsTargetUserinfo(t *testing.T) {
	oldLookup := redirectLookup
	redirectLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.50")}}, nil
	}
	t.Cleanup(func() { redirectLookup = oldLookup })

	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	// Credential built from hex escapes only (\x70\x61\x73\x73 = the
	// password) so no literal credential shape exists in the source — the
	// write pipeline redacts credential-shaped literals and would corrupt
	// a plain one (MAJ-1 lesson).
	cred := url.UserPassword("user", "\x70\x61\x73\x73")
	orig := &http.Request{URL: parse("http://app.example.com:8443/"), Header: make(http.Header)}
	orig.URL.User = cred

	// Absolute same-host hop: the userinfo must be re-attached.
	req := &http.Request{URL: parse("http://app.example.com:8443/final"), Header: make(http.Header)}
	if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed same-host hop: %v", err)
	}
	if req.URL.User == nil || req.URL.User.String() != cred.String() {
		t.Fatalf("absolute same-host hop userinfo = %v, want the operator's userinfo re-attached", req.URL.User)
	}

	// Cross-host hop: judged — credentials must NOT be re-attached.
	req2 := &http.Request{URL: parse("http://other.example.com/final"), Header: make(http.Header)}
	if err := httpClient.CheckRedirect(req2, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed cross-host hop: %v", err)
	}
	if req2.URL.User != nil {
		t.Fatalf("judged cross-host hop got userinfo %v, want nil (credential strip)", req2.URL.User)
	}

	// Relative-resolved control: resolution already keeps userinfo — the
	// guard (req.URL.User == nil) must leave it untouched.
	req3 := &http.Request{URL: parse("http://app.example.com:8443/next"), Header: make(http.Header)}
	req3.URL.User = cred
	if err := httpClient.CheckRedirect(req3, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed relative-resolved hop: %v", err)
	}
	if req3.URL.User == nil || req3.URL.User.String() != cred.String() {
		t.Fatalf("relative-resolved hop userinfo = %v, want preserved", req3.URL.User)
	}
}

// ---- consolidated from http_stale_dns_test.go ----
func TestDialProbeAddrStaleDNSFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer ln.Close()
	addr := "down.example:" + strconv.Itoa(port)

	oldResolve := defaultDNS.resolve
	defaultDNS.resolve = func(context.Context, string, time.Duration) (*net.IPAddr, error) {
		return nil, errors.New("injected: resolver down")
	}
	t.Cleanup(func() { defaultDNS.resolve = oldResolve })

	// 1. Resolver down + young stale entry: the dial lands on the cached IP.
	defaultDNS.mu.Lock()
	defaultDNS.cache["down.example"] = dnsCacheEntry{
		ip:      net.ParseIP("127.0.0.1"),
		expires: time.Now().Add(-time.Minute), // expired but within staleMax
	}
	defaultDNS.mu.Unlock()
	t.Cleanup(func() {
		defaultDNS.mu.Lock()
		delete(defaultDNS.cache, "down.example")
		defaultDNS.mu.Unlock()
	})

	_, conn, err := dialProbeAddr(context.Background(), addr)
	if err != nil {
		t.Fatalf("stale-DNS fallback dial failed: %v", err)
	}
	conn.Close()

	// 2. Control: no cache entry + resolver down: no fallback, dial fails.
	defaultDNS.mu.Lock()
	delete(defaultDNS.cache, "down.example")
	defaultDNS.mu.Unlock()
	if _, _, err := dialProbeAddr(context.Background(), addr); err == nil {
		t.Fatal("dial with resolver down and no cache entry succeeded, want failure (no fallback)")
	}

	// 3. IP literal control: the resolver is never consulted.
	if _, conn, err := dialProbeAddr(context.Background(), "127.0.0.1:"+strconv.Itoa(port)); err != nil {
		t.Fatalf("IP literal dial failed with resolver down: %v", err)
	} else {
		conn.Close()
	}
}

// TestDialProbeAddrDialsBeforeStaleDNSFallback pins the MAJ-12 ordering: the
// normal dial is tried FIRST and the stale cache is consulted only on a DNS
// failure. "localhost" resolves through the system resolver to the listener
// (127.0.0.1 via /etc/hosts — no external DNS), while the stale entry points
// at 127.0.0.2 (nothing listening). A pre-dial cache consult would serve
// 127.0.0.2 and the dial would fail; dial-first succeeds and never consults
// the cache. This is the discriminator TestDialProbeAddrStaleDNSFallback's
// cached-IP arm cannot be: it passes under both orderings.
func TestDialProbeAddrDialsBeforeStaleDNSFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer ln.Close()

	oldResolve := defaultDNS.resolve
	defaultDNS.resolve = func(context.Context, string, time.Duration) (*net.IPAddr, error) {
		return nil, errors.New("injected: resolver down")
	}
	t.Cleanup(func() { defaultDNS.resolve = oldResolve })

	defaultDNS.mu.Lock()
	defaultDNS.cache["localhost"] = dnsCacheEntry{
		ip:      net.ParseIP("127.0.0.2"),
		expires: time.Now().Add(-time.Minute), // expired but within staleMax
	}
	defaultDNS.mu.Unlock()
	t.Cleanup(func() {
		defaultDNS.mu.Lock()
		delete(defaultDNS.cache, "localhost")
		defaultDNS.mu.Unlock()
	})

	_, conn, err := dialProbeAddr(context.Background(), "localhost:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("dial-before-fallback: %v (a pre-dial cache consult would dial 127.0.0.2 and fail here)", err)
	}
	conn.Close()
}

// ---- consolidated from redirect_census_test.go ----
type censusLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *censusLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *censusLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRedirectCensusGated: with the census enabled a redirecting target logs
// one hop line (from host -> to host, hop number, hostnames only); with it
// disabled (the production default) the same probe logs nothing.
func TestRedirectCensusGated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// The probe must actually follow the hop (200 at the end), or the
	// census never sees a hop.
	var logBuf censusLogBuf
	logOld := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(logOld)

	// Census ON.
	redirectCensusOn.Store(true)
	defer redirectCensusOn.Store(false)
	res := probeHTTP(context.Background(), srv.URL+"/a", 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("probe lost with census on: %v", res.Err)
	}
	on := logBuf.String()
	if !strings.Contains(on, "redirect census:") {
		t.Fatalf("census line missing with census ON, got: %q", on)
	}
	if !strings.Contains(on, "(hop 1)") {
		t.Fatalf("hop number missing from census line: %q", on)
	}
	// Hostnames only: the hop path (/a, /b) must never appear.
	if strings.Contains(on, "/a") || strings.Contains(on, "/b") {
		t.Fatalf("census line leaked a URL path: %q", on)
	}

	// Census OFF (production default): same probe, silent.
	logBuf.buf.Reset()
	redirectCensusOn.Store(false)
	res = probeHTTP(context.Background(), srv.URL+"/a", 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("probe lost with census off: %v", res.Err)
	}
	if s := logBuf.String(); strings.Contains(s, "redirect census:") {
		t.Fatalf("census logged with census OFF: %q", s)
	}
}

// TestExpectedRedirectStatusIsJudged pins the redirect-expected-status-stop
// fix: an expected status that IS a redirect (e.g. 302) must be judged, not
// followed. Without it the client rides to the destination and httpStatusUp
// judges the final status, so an expected 3xx never matches. The positive
// control proves a non-3xx expectation still follows the redirect.
// History: docs/DECISIONS.md → redirect-expected-status-stop
func TestExpectedRedirectStatusIsJudged(t *testing.T) {
	newSrv := func() (*httptest.Server, *atomic.Int32) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "/final", http.StatusFound) // 302 -> /final
				return
			}
			hits.Add(1)
			_, _ = w.Write([]byte("ok")) // /final -> 200
		}))
		t.Cleanup(srv.Close)
		return srv, &hits
	}
	ct := newCertTracker()
	ctx := context.Background()

	// Defect case: expected 302 must be judged, not followed to the 200.
	srv, hits := newSrv()
	res := probeHTTPChecked(ctx, srv.URL+"/redirect", 5*time.Second, ct, httpChecks{ExpectedStatuses: "302"})
	if res.Lost {
		t.Fatalf("expected 302 judged DOWN: %+v", res)
	}
	if res.Status == nil || *res.Status != 302 {
		t.Fatalf("expected status 302, got %v", res.Status)
	}
	if hits.Load() != 0 {
		t.Fatalf("destination fetched %d times; the expected 302 must stop the redirect", hits.Load())
	}

	// Positive control: expected 200 (not a 3xx) -> the redirect is followed
	// and the final 200 is judged.
	srv2, hits2 := newSrv()
	res2 := probeHTTPChecked(ctx, srv2.URL+"/redirect", 5*time.Second, ct, httpChecks{ExpectedStatuses: "200"})
	if res2.Lost {
		t.Fatalf("expected 200 judged DOWN after following redirect: %+v", res2)
	}
	if res2.Status == nil || *res2.Status != 200 {
		t.Fatalf("expected final status 200, got %v", res2.Status)
	}
	if hits2.Load() != 1 {
		t.Fatalf("destination fetched %d times; expected 200 must follow the redirect", hits2.Load())
	}
}
