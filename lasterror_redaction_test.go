package main

// Regression pin for M-1 (viewer-lasterror-redaction): classifyProbeErr must
// strip the request URL out of a *url.Error before classifying, so a
// token-in-path health URL never leaks its path through last_error to
// viewers, and a bare DNS failure is named instead of passed through raw.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
)

func TestClassifyProbeErrRedactsURLFromLastError(t *testing.T) {
	// The defect shape: an HTTP probe loss is a *url.Error whose Error()
	// embeds the FULL target URL. Before the fix the raw text (path + secret
	// token) rode the fall-through into last_error.
	secret := "SECRETTOKEN123"
	ue := &url.Error{
		Op:  "Get",
		URL: "http://127.0.0.1:36349/api/" + secret + "/health",
		Err: io.EOF,
	}
	got := classifyProbeErr(ue)
	if strings.Contains(got, secret) {
		t.Errorf("last_error leaks the secret path token: %q", got)
	}
	if strings.Contains(got, "/api/") {
		t.Errorf("last_error leaks the URL path: %q", got)
	}
	if got != "EOF" {
		t.Errorf("redacted loss classified as %q, want %q (the inner error's cause)", got, "EOF")
	}
}

func TestClassifyProbeErrNamesDNSLookupFailure(t *testing.T) {
	// A bare resolver failure must be named, not passed through raw (a raw
	// DNSError text carries the resolver server and queried name).
	dnsErr := &net.DNSError{Err: "no such host", Name: "nas.invalid", IsNotFound: true}
	if got := classifyProbeErr(dnsErr); got != "DNS lookup failed" {
		t.Errorf("DNSError classified as %q, want %q", got, "DNS lookup failed")
	}
}

func TestClassifyProbeErrDNSTimeoutNotMisnamed(t *testing.T) {
	// Positive control for the !IsTimeout guard: a resolver TIMEOUT is a
	// timeout, not a lookup failure. Without the guard this arm returns
	// "DNS lookup failed" and the pin reds.
	dnsTimeout := &net.DNSError{Err: "i/o timeout", Name: "nas.invalid", IsTimeout: true}
	if got := classifyProbeErr(dnsTimeout); got == "DNS lookup failed" {
		t.Errorf("DNSError timeout misnamed as %q; the !IsTimeout guard is missing", got)
	}
}

func TestClassifyProbeErrKeepsExistingClassifications(t *testing.T) {
	// Positive control: redactErr unwrapping must not break the existing
	// classifications. A connection-refused wrapped in a *url.Error still
	// reports "connection refused".
	inner := fmt.Errorf("dial tcp 10.0.0.5:22: %w", syscall.ECONNREFUSED)
	ue := &url.Error{Op: "Get", URL: "http://10.0.0.5:22/", Err: inner}
	if got := classifyProbeErr(ue); got != "connection refused" {
		t.Errorf("wrapped ECONNREFUSED classified as %q, want %q", got, "connection refused")
	}
	// A plain (non-url.Error) error passes through redactErr unchanged.
	plain := errors.New("no route to host")
	if got := classifyProbeErr(plain); got != "no route to host" {
		t.Errorf("plain error classified as %q, want %q", got, "no route to host")
	}
}
