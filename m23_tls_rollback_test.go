package main

// Batch-7 m23: handleTLSSettingsPut read oldKey/hadKey for rollback but
// never used them — a cert.pem rename failure after the key.pem rename
// succeeded left a mismatched pair (guaranteed certFatal on next boot).
// The failure branch now rolls the key back via tlsRollbackPair, and the
// (path, mtime, size)-keyed cert memo is invalidated on install,
// rollback, and delete so a same-size/same-tick replacement cannot
// serve stale Subject/Expiry.
// History: docs/DECISIONS.md -> m-batch-20261214-m23-tlsrollback.

import (
	"crypto/x509"
	"strings"
	"testing"
)

func TestM23CertRenameFailureRollsBackKey(t *testing.T) {
	src := readSource(t, "tls_settings.go")
	iBranch := strings.Index(src, "if err := os.Rename(certName, certPath); err != nil {")
	if iBranch < 0 {
		t.Fatal("cert-rename failure branch not found — update this pin")
	}
	branch := src[iBranch : iBranch+900]
	if !strings.Contains(branch, "tlsRollbackPair(") {
		t.Error("the cert-rename failure branch no longer rolls the key back — a failed cert rename after a successful key rename leaves a mismatched pair (m23)")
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
