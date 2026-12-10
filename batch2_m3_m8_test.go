// Batch-2 pins: m3 (verifyHTTPCert judges a hostname target's public/private
// status by the RESOLVED peer IP, not the name) and m8 (probeHTTP evicts the
// idle pool on ANY expiry change and closes it OUTSIDE cert.mu).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"regexp"
	"testing"
	"time"
)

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
