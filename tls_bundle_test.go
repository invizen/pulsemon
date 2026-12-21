package main

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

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
