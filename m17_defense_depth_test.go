// Pins for the m17 defense-in-depth edges: zoned IPv6 throttle bucketing,
// 1xx body survival in the gzip wrapper, the IsAdmin cache-generation
// guard, pre-dial SMTP local-config validation, the System32 icacls
// resolution, and the install.sh hardening (proto-redir, byte-truth
// checksum, trailing-newline pubkey loop, 0700 data dir, atomic install).

package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestThrottleKeyZonedIPv6BucketsBy64(t *testing.T) {
	a := throttleKey("fe80::1%eth0")
	b := throttleKey("fe80::2%eth0")
	if a != b {
		t.Fatalf("zoned link-local peers bucketed apart: %q vs %q — the zone must be stripped before /64 bucketing (m17)", a, b)
	}
	if a != "fe80::" {
		t.Fatalf("bucket = %q, want fe80:: (the /64 mask of link-local space)", a)
	}
	// Controls: unzoned IPv6 and IPv4 keep their existing shapes.
	if got := throttleKey("2001:db8::1"); got != "2001:db8::" {
		t.Fatalf("unzoned IPv6 bucket = %q, want 2001:db8::", got)
	}
	if got := throttleKey("192.168.1.55"); got != "192.168.1.55" {
		t.Fatalf("private IPv4 bucket = %q, want the exact address", got)
	}
	if got := throttleKey("not-an-ip"); got != "not-an-ip" {
		t.Fatalf("unparseable input = %q, want as-is", got)
	}
}

func TestGzip1xxDoesNotSwallowImplicitBody(t *testing.T) {
	// serverishWriter (gzip_test.go) models the real server: a 1xx is
	// sent immediately and a later body upgrades to 200 — the recorder
	// cannot represent that transition (it rejects the body outright).
	inner := &serverishWriter{}
	gzw := &gzipResponseWriter{ResponseWriter: inner}
	gzw.WriteHeader(http.StatusContinue) // 100: informational, response continues
	n, err := gzw.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write after 1xx: %v", err)
	}
	if n == 0 {
		t.Fatal("Write after 1xx returned 0 bytes — the implicit-200 body was dropped (m17)")
	}
	if inner.status != http.StatusOK {
		t.Fatalf("final status = %d, want 200 (implicit upgrade after the 1xx)", inner.status)
	}
	if ce := inner.snapshot.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("Content-Encoding in the header snapshot = %q, want gzip", ce)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	gr, err := gzip.NewReader(&inner.body)
	if err != nil {
		t.Fatalf("body is not a gzip stream (%v)", err)
	}
	var out bytes.Buffer
	if _, err := io.Copy(&out, gr); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello" {
		t.Fatalf("decompressed = %q, want hello", out.String())
	}
}

func TestIsAdminCacheGenGuardsWriteBack(t *testing.T) {
	src := readSource(t, "auth.go")
	for _, needle := range []string{
		"gen := a.adminCacheGen",
		"if a.adminCacheGen == gen {",
		"a.adminCacheGen++",
	} {
		if !strings.Contains(src, needle) {
			t.Fatalf("auth.go missing the cache-generation guard %q (m17)", needle)
		}
	}
}

func TestSMTPLocalConfigValidatedBeforeSem(t *testing.T) {
	src := readSource(t, "smtp.go")
	iVal := strings.Index(src, `unknown tls_mode %q`)
	iSem := strings.Index(src, "case smtpSem <- struct{}{}:")
	if iVal < 0 || iSem < 0 || iVal > iSem {
		t.Fatal("sendSMTPWith must validate local config verdicts BEFORE the smtpSem queue (m17)")
	}
	if !strings.Contains(src, `case "starttls", "auto", "none", "tls":`) {
		t.Fatal("the pre-dial tls_mode validation is missing")
	}
	if !strings.Contains(src, `cfg.TLS == "none" && cfg.User != ""`) {
		t.Fatal("the pre-dial none+credentials check is missing")
	}
	at := readSource(t, "alerts_transport.go")
	if !strings.Contains(at, "errors.Is(err, errSMTPPermanentConfig)") {
		t.Fatal("sendSMTPWithRetry does not classify errSMTPPermanentConfig as non-retryable (m17)")
	}
}

func TestICACLSResolvedViaSystemRoot(t *testing.T) {
	src := readSource(t, "main_windows.go")
	if !strings.Contains(src, `filepath.Join(root, "System32", "icacls.exe")`) {
		t.Fatal("runICACLS does not resolve icacls via SystemRoot (m17)")
	}
	if strings.Contains(src, `exec.Command("icacls"`) {
		t.Fatal("runICACLS still resolves icacls through PATH (m17)")
	}
}

func TestInstallShHardening(t *testing.T) {
	src := readSource(t, "install.sh")
	if n := strings.Count(src, "--proto-redir '=https'"); n < 4 {
		t.Fatalf("--proto-redir appears %d times, want >= 4 (API, asset, sidecar, sig curls; m17)", n)
	}
	if strings.Contains(src, `sha256sum -c "$ASSET.sha256"`) {
		t.Fatal("install.sh still trusts the sidecar filename via sha256sum -c (m17)")
	}
	if !strings.Contains(src, "EXPECTED_SHA") || !strings.Contains(src, "ACTUAL_SHA") {
		t.Fatal("install.sh does not compare the sidecar token against the computed digest (m17)")
	}
	if !strings.Contains(src, `while read -r key _ || [ -n "$key" ]; do`) {
		t.Fatal("the pubkey loop drops the last line without a trailing newline (m17)")
	}
	if !strings.Contains(src, `chmod 700 "$PREFIX/data"`) {
		t.Fatal("the data dir is not forced to 0700 (m17)")
	}
	if !strings.Contains(src, `mv -f "$BIN.tmp.$$" "$BIN"`) {
		t.Fatal("the binary install is not atomic (m17)")
	}
}
