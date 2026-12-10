package main

import (
	"crypto/x509"
	"errors"
	"net"
	"testing"
)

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
