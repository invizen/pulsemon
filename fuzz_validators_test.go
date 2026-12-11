package main

// The input validators are pure functions that
// feed security decisions (string-escape gate, SSRF blocklist, PEM/key
// parsing, SMTP address handling, version pins). Fuzz them for panics and
// invariant violations: `go test -fuzz=Fuzz... -run=XXX` for a real
// session; the baselines below run in every `go test` (fuzz targets run
// their seed corpus as normal tests).

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func FuzzValidSensorName(f *testing.F) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"router", true},
		{"nas-01", true},
		{"x');alert(1);//", false},
		{"a\"b", false},
		{"line1\nline2", false},
		{"", false},
	} {
		if got := validSensorName(tc.name); got != tc.want {
			f.Errorf("validSensorName(%q) = %v, want %v", tc.name, got, tc.want)
		}
		f.Add(tc.name)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = validSensorName(s) // must not panic
	})
}

func FuzzCleanTags(f *testing.F) {
	out := cleanTags([]string{" a ", "a", "b", ""})
	if len(out) != 2 || out[0] != "a" || out[1] != "b" {
		f.Fatalf("cleanTags dedupe/trim: %v", out)
	}
	f.Add(" a \na\nb\n")
	f.Add("x');alert(1);//\nline\nbreak\ntab	sep")
	f.Fuzz(func(t *testing.T, s string) {
		// Fuzz args can't be []string, so encode the tag list as
		// newline-separated text.
		var tags []string
		for _, part := range strings.Split(s, "\n") {
			tags = append(tags, part)
		}
		out := cleanTags(tags)
		if len(out) > 8 {
			t.Fatalf("cleanTags returned %d tags, want <= 8: %v", len(out), out)
		}
		for _, tag := range out {
			if !validSensorName(tag) {
				t.Fatalf("cleanTags emitted an invalid tag %q", tag)
			}
		}
	})
}

func FuzzValidateWebhookURLNoDNS(f *testing.F) {
	if _, _, err := validateWebhookURLNoDNS("https://169.254.169.254/latest"); err == nil {
		f.Error("metadata IP literal accepted, want blocked")
	}
	if _, _, err := validateWebhookURLNoDNS("http://192.168.1.10/hook"); err != nil {
		f.Errorf("private http relay rejected: %v", err)
	}
	if _, _, err := validateWebhookURLNoDNS("ftp://example.com"); err == nil {
		f.Error("non-http(s) scheme accepted")
	}
	for _, seed := range []string{
		"https://169.254.169.254/latest",
		"http://192.168.1.10/hook",
		"ftp://example.com",
		"https://[::1]/hook",
		"169.254.169.254",
		"not a url at all",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _ = validateWebhookURLNoDNS(s) // must not panic
	})
}

func FuzzPemBlockFromUpload(f *testing.F) {
	if _, err := pemBlockFromUpload("", "CERTIFICATE"); err == nil {
		f.Error("empty input accepted, want error")
	}
	for _, seed := range []string{
		"",
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
		"junk before\n-----BEGIN PRIVATE KEY-----\nAAA=\n-----END PRIVATE KEY-----",
		"-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = pemBlockFromUpload(s, "CERTIFICATE") // must not panic
		_, _ = pemBlockFromUpload(s, "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
	})
}

func FuzzSmtpAddr(f *testing.F) {
	if _, err := smtpAddr("a@b.c"); err != nil {
		f.Errorf("bare address rejected: %v", err)
	}
	if _, err := smtpAddr("a@b.c\r\nBcc: x@y.z"); err == nil {
		f.Error("CRLF address accepted, want header-injection refused")
	}
	if _, err := smtpAddr(""); err == nil {
		f.Error("empty address accepted")
	}
	for _, seed := range []string{
		"a@b.c",
		"\"quoted\"@b.c",
		"a@b.c\r\nBcc: x@y.z",
		"@@@",
		"a@b.c\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = smtpAddr(s) // must not panic
	})
}

func FuzzValidVersionToken(f *testing.F) {
	// The token is interpolated into a GitHub releases URL, so the
	// invariant is that an accepted token matches the shape the fetcher
	// expects — no slashes, whitespace, or dot-traversal.
	pattern := regexp.MustCompile(`^v[0-9a-zA-Z.+-]{1,39}$`)
	if !validVersionToken("v0.3.27") {
		f.Error("v0.3.27 rejected")
	}
	if validVersionToken("../evil") {
		f.Error("../evil accepted")
	}
	for _, seed := range []string{"v0.3.27", "../evil", "v0.3.27\n", "v a b", "latest"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := validVersionToken(s); got {
			if !pattern.MatchString(s) {
				t.Fatalf("validVersionToken accepted %q, which does not match the releases-URL shape", s)
			}
		}
	})
}

func FuzzWebhookMasked(f *testing.F) {
	if got := webhookMasked("https://api.telegram.org/bot123:TOKEN/sendMessage"); got != "https://api.telegram.org/***" {
		f.Errorf("webhookMasked: %q", got)
	}
	for _, seed := range []string{
		"https://api.telegram.org/bot123:TOKEN/sendMessage",
		"http://192.168.1.10/hook?token=xyz",
		"nohost",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := webhookMasked(s)
		// A mask must never return the input verbatim when it has a
		// host (the path/query carries the credential).
		if got == s {
			if u, err := url.Parse(s); err == nil && u.Host != "" {
				t.Fatalf("webhookMasked returned the URL verbatim: %q", s)
			}
		}
	})
}

func FuzzAlertTarget(f *testing.F) {
	if got := alertTarget("https://admin:secret@nas.lan/health"); got != "https://nas.lan/health" {
		f.Errorf("alertTarget: %q", got)
	}
	// net/url ends userinfo at the LAST '@' of the authority, so a raw '@'
	// in the password must not survive the strip (a first-'@' cut would
	// leave "ss@nas.lan" — a password fragment — in the card).
	if got := alertTarget("https://admin:p@ss@nas.lan/health"); got != "https://nas.lan/health" {
		f.Errorf("alertTarget with '@' in the password: %q, want the WHOLE userinfo stripped", got)
	}
	if got := alertTarget("//admin:secret@nas.lan/health"); got != "//nas.lan/health" {
		f.Errorf("alertTarget on a scheme-relative URL: %q, want the userinfo stripped", got)
	}
	if got := alertTarget("192.168.1.10"); got != "192.168.1.10" {
		f.Errorf("alertTarget on a bare IP: %q", got)
	}
	// Parse-failure fallback: a malformed target (backslash/control char
	// in the host, bad percent-escape) fails neturl.Parse and must NOT
	// fall back to verbatim — the userinfo is stripped from the raw
	// string using the same authority boundary as the parseable path.
	if got := alertTarget("https://admin:p%40ss@nas.lan\\health"); got != "https://nas.lan\\health" {
		f.Errorf("alertTarget on a backslash-host (parse failure): %q, want the userinfo stripped", got)
	}
	if got := alertTarget("https://admin:pa\x00ss@nas.lan/\x00"); got != "https://nas.lan/\x00" {
		f.Errorf("alertTarget on a control-char target (parse failure): %q, want the userinfo stripped", got)
	}
	if got := alertTarget("https://admin:p%zzss@nas.lan/%zz"); got != "https://nas.lan/%zz" {
		f.Errorf("alertTarget on a bad-escape target (parse failure): %q, want the userinfo stripped", got)
	}
	if got := alertTarget("//admin:p%40ss@nas.lan\\health"); got != "//nas.lan\\health" {
		f.Errorf("alertTarget on a scheme-relative parse failure: %q, want the userinfo stripped", got)
	}
	// '@' only in the PATH (no userinfo) must survive the strip.
	if got := alertTarget("https://nas.lan/path@with@at"); got != "https://nas.lan/path@with@at" {
		f.Errorf("alertTarget on a path-only '@': %q, want it unchanged", got)
	}
	for _, seed := range []string{
		"https://admin:secret@nas.lan/health",
		"https://admin:p@ss@nas.lan/health",
		"//admin:secret@nas.lan/health",
		"https://u@h@h2:8443/p",
		"https://a:b@A:80/x?q=1#f",
		"192.168.1.10",
		"https://user@host:8443/path?q=1#frag",
		"https://host/health?token=abc123",
		"https://host?token=abc",
		"https://user?x:pass@host/",
		"not a url",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := alertTarget(s) // must not panic
		u, err := url.Parse(s)
		if err != nil {
			return
		}
		// A target whose host net/url reads as clean (no '?'/'#' inside
		// — a host containing them is validator-refused garbage, where
		// the lenient boundary diverges by design) must come back with NO
		// userinfo AND no query/fragment: all three are credential
		// carriers, and the card is a third-party channel. (Raw
		// containment is not sound: "https://ab:ab@ab:ab/x"
		// legitimately strips to host "ab:ab", which EQUALS the userinfo
		// string — a containment hit on the host is not a leak. Parsing
		// the output asks the same parser the probe uses, so any
		// userinfo-shaped leak — "ss@nas.lan" included — trips it.)
		if u.Host == "" || strings.ContainsAny(u.Host, "?#") {
			return
		}
		g, gerr := url.Parse(got)
		if gerr != nil {
			t.Fatalf("alertTarget(%q) = %q, which does not parse: %v", s, got, gerr)
		}
		if g.User != nil {
			t.Errorf("alertTarget(%q) = %q leaks userinfo %q", s, got, g.User.String())
		}
		if g.Host != u.Host {
			t.Errorf("alertTarget(%q) = %q: host %q, want %q", s, got, g.Host, u.Host)
		}
		if g.RawQuery != "" || g.Fragment != "" {
			t.Errorf("alertTarget(%q) = %q leaks query/fragment", s, got)
		}
	})
}

func FuzzSmtpEnvelopeAddr(f *testing.F) {
	if _, err := smtpEnvelopeAddr("a@b.c\r\nX: y"); err == nil {
		f.Error("CRLF envelope address accepted, want refusal")
	}
	for _, seed := range []string{"a@b.c", "a@b.c\r\nX: y", "plainaddr", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = smtpEnvelopeAddr(s) // must not panic
	})
}

func FuzzParseRetryAfter(f *testing.F) {
	now := time.Now()
	if d := parseRetryAfter("5", now); d != 5*time.Second {
		f.Errorf("parseRetryAfter(5) = %v, want 5s (below the cap: pass-through)", d)
	}
	// 45 s sits ABOVE the in-band cap (maxAlertRetryAfter is 10s so one
	// 429-with-Retry-After job cannot hold a sensor's alert FIFO for
	// 150s), so it
	// clamps like any longer request.
	if d := parseRetryAfter("45", now); d != maxAlertRetryAfter {
		f.Errorf("parseRetryAfter(45) = %v, want cap %v", d, maxAlertRetryAfter)
	}
	if d := parseRetryAfter("999999", now); d != maxAlertRetryAfter {
		f.Errorf("parseRetryAfter(999999) not capped: %v", d)
	}
	if d := parseRetryAfter("garbage", now); d != 0 {
		f.Errorf("parseRetryAfter(garbage) = %v, want 0", d)
	}
	for _, seed := range []string{"45", "999999", "garbage", "-3", "12.5", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if d := parseRetryAfter(s, now); d < 0 || d > maxAlertRetryAfter {
			t.Fatalf("parseRetryAfter(%q) = %v outside [0, cap]", s, d)
		}
	})
}

func FuzzEtagMatches(f *testing.F) {
	const tag = `"abc123"`
	if !etagMatches(tag, tag) {
		f.Error("exact match failed")
	}
	if !etagMatches(`W/`+tag, tag) {
		f.Error("weak-prefix match failed")
	}
	if etagMatches(`"other"`, tag) {
		f.Error("non-matching etag matched")
	}
	for _, seed := range []string{tag, `W/` + tag, `"other"`, "", `W/"abc123" "x"`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		_ = etagMatches(header, tag) // must not panic
	})
}

// ---- review batch 3: security-parser fuzz targets ----

// FuzzViewerRedactNoLeak pins the viewer-redaction leak property (batch
// 3.1): for any target passing validURL, viewerRedact's output after
// "://" must contain none of @ / ? # — no userinfo, path, query or
// fragment may reach a non-admin viewer. The redaction cuts the authority
// at the first /?# and the userinfo at the LAST @, so the property holds
// by construction; the fuzz guards future refactors of that construction
// (MINOR-4's first implementation leaked the userinfo).
func FuzzViewerRedactNoLeak(f *testing.F) {
	leak := func(out string) (string, bool) {
		i := strings.Index(out, "://")
		if i < 0 {
			return "", false
		}
		tail := out[i+3:]
		return tail, strings.ContainsAny(tail, "@/?#")
	}
	seeds := []string{
		"https://user:***@host:8443/api/abc/health?token=x#f",
		"http://a@b@c/",
		"https://u:***@[::1]:9299/api/tok123/health?x=1#frag",
		"http://admin:***@192.168.1.10:9299/a/b?c#d",
		"https://host:8443/plain",
	}
	for _, s := range seeds {
		f.Add(s)
		if !validURL(s) {
			continue // property scoped to validURL inputs
		}
		if tail, bad := leak(viewerRedact(s)); bad {
			f.Errorf("viewerRedact(%q) = %q leaks %q after ://", s, viewerRedact(s), tail)
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !validURL(s) {
			return
		}
		out := viewerRedact(s)
		if strings.Index(out, "://") < 0 {
			t.Fatalf("viewerRedact(%q) = %q lost the scheme prefix (validURL input)", s, out)
		}
		if tail, bad := leak(out); bad {
			t.Fatalf("viewerRedact(%q) = %q leaks %q after ://", s, out, tail)
		}
	})
}

// FuzzHostGateAgreesWithNetURL pins the Host-gate differential (batch
// 3.2): for any Host value net/url accepts verbatim (url.Parse with
// "http://"+h succeeds and u.Host == h), either the gate EXTRACTS a host
// that equals u.Hostname() (case-insensitively — the gate lowercases by
// design, hostAllowed matches case-insensitively), or the gate DECLINED
// to extract — the whole value back (splitHostPortLenient's m2
// fall-through: trailing text after ']' and SplitHostPort-rejected shapes
// come back unclipped) or an EMPTY host (":"-style shapes) — both match
// no sane allowlist entry, fail closed.
// The m2-host-ip-parser-hygiene bug ("[::1].evil.com" clipped down to
// "::1") is exactly the divergence class this catches: a clipped
// extraction must agree with net/url or the differential fails.
func FuzzHostGateAgreesWithNetURL(f *testing.F) {
	agree := func(s string) bool {
		u, err := url.Parse("http://" + s)
		if err != nil || u.Host != s {
			return true // precondition not met — vacuously agreeing
		}
		if strings.TrimSpace(s) != s {
			// The gate deliberately trims surrounding whitespace first
			// (legacy leniency in splitHostPortLenient); net/url does not.
			// The differential covers verbatim shapes only.
			return true
		}
		gateHost, _, _ := splitHostPortLenient(s)
		if strings.EqualFold(gateHost, u.Hostname()) {
			return true
		}
		// Declined to extract, or extracted empty: the whole value (m2
		// fall-through) or "" (":"-style shapes SplitHostPort accepts with
		// an empty host, e.g. "\u0085:" after the gate's trim). Both match
		// no sane allowlist entry — fail closed, not divergences.
		return gateHost == strings.ToLower(strings.TrimSpace(s)) || gateHost == ""
	}
	seeds := []string{
		"[::1].evil.com",
		"[localhost]evil.com",
		"nas.local.:9299",
		"LOCALHOST.",
		"[fe80::1%25eth0]:80",
		"[::1]:9299",
		"[::1]",
		"192.168.1.5",
		"example.com",
		"nas.local",
		"]:",       // fuzz counterexample: url accepts, gate declines (fail closed)
		"]::",      // url quirk variant
		"]:80",     // SplitHostPort succeeds: gate host "]" == u.Hostname()
		"[::1]x",   // trailing text after ']': whole-value fall-through
		":",        // empty host+port: SplitHostPort accepts
		"\u0085:",  // fuzz counterexample: NEL trims to ":", gate extracts "" (fail closed)
		"\u00850:", // fuzz counterexample: gate trims NEL, extracts "0" — trim-leniency zone
	}
	for _, s := range seeds {
		f.Add(s)
		if !agree(s) {
			f.Errorf("host gate diverges from net/url for %q", s)
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !agree(s) {
			t.Fatalf("host gate diverges from net/url for %q", s)
		}
	})
}

// FuzzClientIPXFFWalk pins the ClientIP XFF walk (batch 3.3) against a
// fixed trusted-proxy set (10.0.0.0/8). Encoding: "<peer>|<xff>" —
// everything after the first "|" is the X-Forwarded-For value.
//
//	P1: the result is the peer address or a parseable IP.
//	P2: a trusted result (≠ peer) is exactly the walk's prediction: the
//	    leftmost hop of the trusted run adjacent to the XFF's RIGHT end
//	    (the walk stops at the first garbage or untrusted hop). Both
//	    literal readings of the finding miss the walk-stop semantics: a
//	    trusted peer whose XFF dies on garbage returns the PEER, and a
//	    trusted run's left edge can have untrusted hops left of it
//	    ("0.0.0.0,,10.0.0.1" → 10.0.0.1) the walk never reaches. This
//	    is the property that keeps the throttle bucket independent of
//	    attacker-chosen hops: nothing left of the first garbage can
//	    ever become the bucket.
//	P3: appending a client-controlled hop to the LEFT never changes the
//	    result — asserted when the base walk stops at an untrusted
//	    parseable hop (the only shape where a left-append could otherwise
//	    matter; with a garbage or all-trusted base the walk legitimately
//	    continues into the prefix).
func FuzzClientIPXFFWalk(f *testing.F) {
	a := &AuthState{trustedProxies: parseTrustedProxies("10.0.0.0/8")}
	reqFor := func(peer, xff string) *http.Request {
		r := &http.Request{RemoteAddr: peer + ":5555", Header: http.Header{}}
		if xff != "" {
			r.Header["X-Forwarded-For"] = []string{xff}
		}
		return r
	}
	hopIP := func(hop string) net.IP {
		if h, _, err := net.SplitHostPort(hop); err == nil {
			hop = h
		}
		return parseIPLoose(hop)
	}
	walkStopsAtUntrusted := func(xff string) bool {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ip := hopIP(strings.TrimSpace(parts[i]))
			if ip == nil {
				return false // garbage stops the walk — a left-append matters
			}
			if !a.trustedIP(ip) {
				return true
			}
		}
		return false // all trusted or empty — a left-append matters
	}
	seeds := []string{
		"203.0.113.5|198.51.100.7",
		"10.0.0.1|203.0.113.9, 10.0.0.2",
		"10.0.0.1|10.0.0.2,10.0.0.3",
		"10.0.0.1|",
		"10.0.0.1|garbage,203.0.113.9",
		"10.0.0.1|10.0.0.2, garbage",
		"10.0.0.1|203.0.113.9:54321",
		"10.0.0.1|10.0.0.2,10.0.0.3,203.0.113.9",
		"10.0.0.0|0.0.0.0,,10.0.0.1", // fuzz counterexample: garbage stops the walk; untrusted hop left of it never counts
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		peer, xff, ok := strings.Cut(s, "|")
		if !ok {
			return
		}
		r := reqFor(peer, xff)
		peerGot := peerIP(r)
		out := a.ClientIP(r)
		// P1: peer or parseable IP.
		if out != peerGot && parseIPLoose(out) == nil {
			t.Fatalf("ClientIP(%q) = %q: neither the peer %q nor a parseable IP", s, out, peerGot)
		}
		// P2: trusted result ⇒ the walk's prediction: leftmost hop of
		// the trusted run adjacent to the right end. Rebuild the run.
		if ip := parseIPLoose(out); ip != nil && a.trustedIP(ip) && out != peerGot {
			parts := strings.Split(xff, ",")
			runLeft := len(parts)
			for i := len(parts) - 1; i >= 0; i-- {
				h := hopIP(strings.TrimSpace(parts[i]))
				if h == nil || !a.trustedIP(h) {
					runLeft = i + 1
					break
				}
				runLeft = i
			}
			if runLeft >= len(parts) {
				t.Fatalf("ClientIP(%q) = trusted %q but the rightmost XFF hop is not trusted (walk returns peer)", s, out)
			}
			if h := hopIP(strings.TrimSpace(parts[runLeft])); h == nil || h.String() != out {
				t.Fatalf("ClientIP(%q) = trusted %q, walk predicts %q", s, out, strings.TrimSpace(parts[runLeft]))
			}
		}
		// P3: left-append never changes a stopped-at-untrusted walk.
		if walkStopsAtUntrusted(xff) {
			if out2 := a.ClientIP(reqFor(peer, "203.0.113.250,"+xff)); out2 != out {
				t.Fatalf("left-appended hop changed ClientIP(%q): %q -> %q", s, out, out2)
			}
		}
	})
}
