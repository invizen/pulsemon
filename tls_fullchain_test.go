package main

import (
	"strings"
	"testing"
)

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
