package main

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

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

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
