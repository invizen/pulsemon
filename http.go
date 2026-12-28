package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTP probe type. Unlike ICMP (a shared socket + reader goroutine that
// dispatches out-of-band replies), an HTTP probe is a plain request ->
// response: no socket lifecycle, no background reader, no sequence numbers.
// So it is a thin wrapper over net/http with a per-sensor deadline.
//
// The resolved_ip diagnostic is captured from the REAL connection via
// httptrace.GotConn — not from a separate pre-flight DNS lookup. The old
// pre-flight (resolveIPAddr before the request) was redundant
// (httpClient resolves again, or not at all on a keep-alive reuse), ran
// OUTSIDE the probe timeout (a slow DNS added up to 5s on top of
// timeout_ms, uncounted in Elapsed), and was IPv4-only (validURL accepts
// IPv6 targets like https://[::1]:9443/, which recorded an empty
// resolved_ip). With the lookup inside the request context, a hung DNS is
// bounded by the probe timeout itself and becomes a loss row — the same
// protection the pre-flight was added for, without the distortion.

// probeHTTPTimeout is the client-level ceiling for a single HTTP probe. The
// per-sensor timeout bounds each request via context; this is a second,
// coarser backstop so a misbehaving handler (very large body, slow trickle)
// can never hold the probe goroutine past the sensor's own timeout.
const probeHTTPTimeout = 60 * time.Second

// maxHTTPRedirects caps how many redirects a probe will follow. A redirect
// chain is normal for real web apps (http→https, /→/app/login/), so the
// probe follows them and judges the FINAL status. The cap stops a
// misbehaving host from looping the probe; hitting it leaves the last 3xx as
// the terminal status (a loss), which is the honest outcome for a loop.
const maxHTTPRedirects = 5

// effectivePort normalizes a URL's port: the explicit port when present,
// else the scheme default (443 https / 80 http). The redirect same-host
// bypass compares this, not the raw Host: "h" and "h:443" are the same
// endpoint, and "h:8443" -> "h:443" is a cross-port move that must be
// judged, not trusted.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// certHostKey normalizes the cert-cache identity: default ports are explicit,
// so https://h and https://h:443 share freshness and expiry state.
// History: docs/DECISIONS.md → n3-protocol-parsing-edges
func certHostKey(u *url.URL) string {
	if u.Hostname() == "" {
		return strings.ToLower(u.Scheme + "://" + u.Host)
	}
	return strings.ToLower(u.Scheme + "://" + net.JoinHostPort(u.Hostname(), effectivePort(u)))
}

// redirectTargetAllowed judges a redirect hop for the probe client. A
// monitored public host can 302 the probe anywhere — cloud metadata
// (169.254.169.254), loopback services — the same pivot the webhook
// client refuses outright, so hops are judged against the same
// never-reachable ranges. Same-host-AND-same-port hops pass untouched:
// router.local/ → router.local/login is the shape of most real web UIs, and
// the operator configured that host anyway (a cross-port move on the same
// hostname is judged — see the bypass's comment below, except for IP-literal
// and localhost origins, where a cross-port hop is pinned to the origin
// address itself). A cross-host hop is resolved and refused
// if ANY resolved address is loopback, link-local (incl. cloud metadata),
// unspecified, multicast, or a webhook blockedSubnets range — the CGNAT
// 100.64/10 entry skipped under the PULSEMON_ALLOW_CGNAT opt-out (a
// tailnet host is a legitimate redirect target there).
//
// The check-then-dial TOCTOU is closed: EVERY checked IP is returned (all
// of them were vetted, so all of them may be dialed; keeping only
// addrs[0] broke dual-stack redirects on hosts without IPv6 routing and
// multi-A failover), CheckRedirect records them in a per-probe pin map
// (redirectPins), and the dial hooks dial those IPs directly, in order
// via dialIPsSlicedWith — no re-resolution. The pin
// applies at dial time (not the URL), so the request keeps its hostname:
// SNI, cert verification and later relative hops' Host header all use it.
// The INITIAL target is never guarded or pinned — it is the operator's
// own configured sensor.
//
// Deliberate, do NOT "fix": RFC1918/ULA cross-host hops stay ALLOWED.
// LAN-to-LAN redirects are the common legitimate case, and the redirect
// path grants no reach the operator's own target does not already have;
// blocking private ranges would regress split-horizon DNS and
// external→internal 302s while shrinking the real attack surface by zero.
// redirect-ssrf-dns-rebinding.
func redirectTargetAllowed(ctx context.Context, reqURL, origURL *url.URL) ([]net.IP, error) {
	host := reqURL.Hostname()
	if host == "" {
		return nil, errors.New("redirect with empty host")
	}
	// The same-host bypass applies ONLY when the effective port also
	// matches the original target: a hostname-only bypass let a
	// compromised monitored target redirect across ports (`:8443` ->
	// `:80`/`:8080`) while DNS-rebinding the name to loopback or
	// cloud-metadata, because every IP check below was skipped with it.
	// Cross-port hops fall through to the literal/resolution judgement
	// like any other hop (LAN RFC1918 cross-port redirects still pass
	// checkWebhookIP — see the entry above). A nil origURL (no via —
	// the first request) never bypasses.
	if origURL != nil &&
		strings.EqualFold(host, origURL.Hostname()) &&
		effectivePort(reqURL) == effectivePort(origURL) {
		return nil, nil // same-host same-port hop: the operator's own target, no rewrite
	}
	// Same-host CROSS-port hops from an IP-literal origin are pinned to
	// that literal: there is no DNS to rebind, and the redirecting
	// server is that address, so judging it against the loopback /
	// link-local blocklist would false-down the operator's own
	// 127.0.0.1 / 169.254.x device on its usual http→https upgrade.
	// A "localhost" origin gets the same trust only when every resolved
	// address is loopback; any other answer is refused outright (a
	// rebinding answer must not fall through to the public-allow
	// branch below). Hostname origins keep the judged path: a
	// cross-port move on a name can rebind to loopback or metadata.
	// History: docs/DECISIONS.md → redirect-same-host-ip-literal-port
	if origURL != nil && strings.EqualFold(host, origURL.Hostname()) {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
			return []net.IP{addr.Unmap().AsSlice()}, nil // pinned; CheckRedirect strips credentials
		}
		if strings.EqualFold(host, "localhost") {
			addrs, err := redirectLookup(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("redirect target %q cannot be resolved: %v", host, err)
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("redirect target %q resolved to no addresses", host)
			}
			ips := make([]net.IP, len(addrs))
			for i, a := range addrs {
				if !a.IP.IsLoopback() {
					return nil, fmt.Errorf("redirect target %q resolved to a non-loopback address %s", host, a.IP)
				}
				ips[i] = a.IP
			}
			return ips, nil
		}
	}
	// Address judging delegates to checkWebhookIP — the single canonical
	// implementation: a hand-copied judge would drift from it, and the
	// IPv4-embedded IPv6 literals it must catch (like ::7f00:1 =127.0.0.1
	// and ::a9fe:a9fe =169.254.169.254, which pass To4() and every IPv6
	// range check) are exactly the kind of case a copy misses. One shared
	// implementation means the two paths can't drift.
	// netip — not net.ParseIP — for the literal path: ParseIP returns nil for ZONED IPv6 literals (fe80::1%eth0,
	// incl. the %25-encoded form URL.Hostname() yields), which pushed them
	// onto the resolution path below. That path is fail-closed (the
	// resolver fast-paths zoned literals back and judge() blocks them), but
	// judging a literal as a literal is the total, deterministic form:
	// Unmap normalizes IPv4-mapped forms, and a zone identifier has no
	// dialable meaning in a redirect, so zoned addresses are refused
	// explicitly.
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return nil, fmt.Errorf("redirect target %q contains a zone identifier", host)
		}
		ip := addr.Unmap().AsSlice()
		if err := checkWebhookIP(ip, host); err != nil {
			return nil, err
		}
		return []net.IP{ip}, nil
	}
	// Resolve under the probe's context: a slow DNS lookup must not
	// be able to outlive the probe timeout.
	addrs, err := redirectLookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("redirect target %q cannot be resolved: %v", host, err)
	}
	// An empty answer (no records, no error) is a resolved-to-nothing
	// result — nothing to pin or dial; refuse it like a lookup
	// failure (fail-closed, same class as the error branch above).
	if len(addrs) == 0 {
		return nil, fmt.Errorf("redirect target %q resolved to no addresses", host)
	}
	for _, addr := range addrs {
		if err := checkWebhookIP(addr.IP, host); err != nil {
			return nil, err
		}
	}
	// Return every checked IP so CheckRedirect can pin the dial to them
	// (closing the DNS-rebinding TOCTOU — the transport dials these IPs
	// directly, not the hostname, so it cannot re-resolve to a different
	// address).
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.IP
	}
	return ips, nil
}

// redirectLookup resolves a cross-host redirect target. A var so tests can
// feed multi-record answers (the fake DNS responder returns one A record).
var redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// redirectPins is the per-probe map of cross-host redirect hops to the
// checked IPs that redirectTargetAllowed vetted them against. CheckRedirect
// records a pin (lowercased host → IPs, resolver order) for every
// cross-host hop; the dial hooks (probeDial / probeDialTLS) look it up and
// dial the checked IPs directly (first success wins), closing the DNS-rebinding TOCTOU WITHOUT rewriting the request
// URL. Keeping the URL hostname intact is the whole point over the old
// URL-rewrite design: SNI and cert verification then use the hostname (a
// cert issued for the DNS name — the normal case for a cross-host redirect
// — verifies correctly; an IP literal fed to both would fail every
// DNS-name cert), and a later relative hop's Host header stays the
// hostname, not the IP. The map is bounded by the redirect chain length
// (≤ maxHTTPRedirects). Each probe gets its OWN map (created in probeHTTP),
// so it is never shared across probes; the mutex guards the single
// in-probe race where CheckRedirect (request goroutine) writes a pin and
// the dial hook reads it.
type redirectPins struct {
	mu sync.Mutex
	m  map[string][]net.IP
	// downgrade is set by CheckRedirect when an HTTPS target's redirect
	// chain drops to plain HTTP: the hop is refused (ErrUseLastResponse,
	// so the last 3xx response is returned) and probeHTTP reports the
	// loss with errHTTPSDowngrade — the cleartext hop is never dialed.
	downgrade bool
}

// pinsKey is the context key for *redirectPins.
type pinsKey struct{}

// expectedStatusesKey carries the parsed expected-statuses allowlist as a
// context VALUE so CheckRedirect can stop following a redirect whose status
// the operator explicitly expects (e.g. 302). Without it the client rides to
// the destination and judges the final status, so an expected 3xx never
// matches. History: docs/DECISIONS.md → redirect-expected-status-stop
type expectedStatusesKey struct{}

// tlsUserinfoKey is the context key for the bool "this probe's target URL
// carries userinfo (https://user:pass@host)". probeHTTP sets it from the
// parsed target; probeDialTLS reads it and passes it to verifyHTTPCert,
// which REFUSES self-signed certs for such targets. Rationale: a
// credential-bearing target sends an Authorization: Basic *** header, and
// an on-path attacker minting a matching self-signed cert takes milliseconds
// — it passes the exact-SAN check and harvests the credentials. That is the
// exact threat probeDialTLS's pre-request verification exists to stop, and
// the self-signed allowance (a homelab convenience) negates it for
// credential-bearing targets.
type tlsUserinfoKey struct{}

// probeTLSHandshakeTimeout caps the TLS handshake inside probeDialTLS. The
// transport's TLSHandshakeTimeout does not apply to a custom
// DialTLSContext (it only governs the transport's own addTLS path), so the
// handshake gets its own 10s cap on top of the probe's context deadline.
const probeTLSHandshakeTimeout = 10 * time.Second

// tcpDialer dials a TCP connection. *net.Dialer satisfies it; tests inject
// a fake to exercise pinned cross-host dials deterministically (the httptest
// servers all bind loopback, which the redirect guard refuses for cross-host
// hops — a fake dialer can map a pinned RFC1918 IP back onto the loopback
// test server).
type tcpDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// probeDialBound is the hard ceiling on a single probe TCP dial, with or
// without a probe-timeout value: a dial that has not completed its TCP
// handshake in this long is meeting a blackhole, not a slow server.
const probeDialBound = 30 * time.Second

// probeDialer is the probe client's TCP dialer (a seam — see tcpDialer).
// The production value bounds every dial: net/http strips the request
// deadline from the dial context (probe-verified on Go 1.27.4: the dial ctx
// carries NO deadline, and request cancellation does not fire its Done
// channel while the dial is in flight), so an unbounded dialer blocks for
// the OS SYN-retry timeout (~127s on Linux) against a blackholed target —
// one interval_s=5 sensor then accumulates ~25 stuck dialConn goroutines
// and SYN_SENT sockets, and a fleet-wide outage cascades into EMFILE.
// Timeout is the backstop for dial paths that carry no probe-timeout
// value; dialWithProbeTimeout tightens each probe's dial further.
// History: docs/DECISIONS.md → c3-probe-dial-bound
var probeDialer tcpDialer = &net.Dialer{Timeout: probeDialBound, KeepAlive: 30 * time.Second}

// probeTimeoutKey carries the per-probe timeout as a context VALUE. The
// transport strips the request ctx's deadline from the dial context, but
// values survive the strip (probe-verified on Go 1.27.4), so the value is
// the only way a dial hook can see the probe's own budget.
type probeTimeoutKey struct{}

// dialWithProbeTimeout dials addr bounded to min(probeTimeout, probeDialBound).
// The bound rides on a CHILD context because the transport hands the dial
// hooks a context with no deadline that request cancellation does not fire
// while the dial is in flight (both verified empirically on Go 1.27.4 —
// see the probeDialer comment). probeHTTP sets the value; a dial path
// without it still gets the probeDialBound ceiling from the child ctx and
// the dialer's own Timeout.
func dialWithProbeTimeout(ctx context.Context, addr string) (net.Conn, error) {
	budget, err := probeDialBudget(ctx)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return probeDialer.DialContext(dctx, "tcp", addr)
}

// splitPinnedAddr splits addr into its host and port and, if this host is a
// pinned cross-host redirect hop (see redirectPins), returns the checked IPs
// to dial. host is ALWAYS the URL hostname (used for SNI and cert
// verification — never a pinned IP); ips is non-empty only when a pin
// exists (the caller then dials them via dialPinnedIPs), else nil and the
// caller dials addr as usual.
func splitPinnedAddr(ctx context.Context, addr string) (host, port string, ips []net.IP, err error) {
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", nil, err
	}
	if p, _ := ctx.Value(pinsKey{}).(*redirectPins); p != nil {
		p.mu.Lock()
		ips = p.m[strings.ToLower(host)]
		p.mu.Unlock()
	}
	return host, port, ips, nil
}

// probeDeadlineKey carries the probe's ABSOLUTE deadline (start + timeout)
// as a context VALUE, for the same reason probeTimeoutKey is a value: the
// transport strips the request ctx's deadline from the dial context. A
// duration (probeTimeoutKey) hands every dial — and every redirect hop's
// dial — a FRESH budget; the absolute deadline makes the TCP dial and the
// TLS handshake draw from ONE shared remaining budget.
type probeDeadlineKey struct{}

// remainingProbeBudget returns min(capDur, time remaining until the probe's
// absolute deadline). With no deadline on ctx it returns capDur. A budget
// already spent returns context.DeadlineExceeded.
func remainingProbeBudget(ctx context.Context, capDur time.Duration) (time.Duration, error) {
	if dl, ok := ctx.Value(probeDeadlineKey{}).(time.Time); ok && !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, context.DeadlineExceeded
		}
		if rem < capDur {
			return rem, nil
		}
	}
	return capDur, nil
}

// probeDialBudget is dialWithProbeTimeout's bound: min(probeTimeout,
// probeDialBound, remaining absolute budget).
func probeDialBudget(ctx context.Context) (time.Duration, error) {
	d := probeDialBound
	if pt, ok := ctx.Value(probeTimeoutKey{}).(time.Duration); ok && pt > 0 && pt < d {
		d = pt
	}
	return remainingProbeBudget(ctx, d)
}

// dialPinnedIPs dials a pinned redirect hop's checked IPs in order under
// the same bound as dialWithProbeTimeout, slicing the budget across the
// addresses (dialIPsSlicedWith) so a blackholed first address cannot starve
// the one that works. Every address was blocklist-vetted by
// redirectTargetAllowed; only vetted addresses are ever dialed.
func dialPinnedIPs(ctx context.Context, port string, ips []net.IP) (net.Conn, error) {
	budget, err := probeDialBudget(ctx)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return dialIPsSlicedWith(dctx, probeDialer, "tcp", port, ips)
}

// dialHostname dials addr for a non-pinned hostname sensor: the normal
// dial-first path (http-stale-dns-dial-first is kept), but when the stale-DNS
// cache already holds a usable address for host the first dial is capped at
// half the probe budget, so a hanging resolver cannot spend the whole budget
// and leave nothing for dialProbeAddr's stale fallback. On success the
// resolved address is seeded into the cache, so a host monitored ONLY by HTTP
// still has a fallback address (ICMP/TCP populate it through their own
// lookups; HTTP previously never did, so its fallback had nothing to serve).
// Literal IPs skip both the cap and the seed. The b/2 cap rides dctx's
// deadline, which dialWithProbeTimeout's child context inherits. History:
// docs/DECISIONS.md → http-stale-dns-cache-seed
func dialHostname(ctx context.Context, host, addr string) (net.Conn, error) {
	dctx := ctx
	if net.ParseIP(host) == nil && defaultDNS.hasEntry(host) {
		if b, berr := probeDialBudget(ctx); berr == nil {
			var cancel context.CancelFunc
			dctx, cancel = context.WithTimeout(ctx, b/2)
			defer cancel()
		}
	}
	conn, err := dialWithProbeTimeout(dctx, addr)
	if err == nil && net.ParseIP(host) == nil {
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			defaultDNS.storeCache(strings.ToLower(host), &net.IPAddr{IP: ta.IP})
		}
	}
	return conn, err
}

// dialProbeAddr is the shared dial step of probeDial / probeDialTLS: pinned
// hop → its checked IPs, anything else → addr via the resolver. Returns the
// URL hostname alongside the conn.
func dialProbeAddr(ctx context.Context, addr string) (host string, conn net.Conn, err error) {
	host, port, ips, err := splitPinnedAddr(ctx, addr)
	if err != nil {
		return "", nil, err
	}
	if len(ips) > 0 {
		conn, err = dialPinnedIPs(ctx, port, ips)
		return host, conn, err
	}
	// Stale-DNS fallback for HTTP: ICMP/TCP probes resolve through
	// defaultDNS, which serves the last good address (within staleMax)
	// when lookups fail; HTTP sensors dialed the system resolver on every
	// new connection — a dead LAN resolver would false-down every
	// hostname sensor on the next idle-connection recycle. Serve the same
	// fallback here, but ONLY on a failed lookup: dial the hostname
	// normally first (the system resolver keeps multi-A / dual-stack /
	// IPv6 Happy Eyeballs failover on the normal path), and consult the
	// resolver's last good address (single IPv4 — the same shape TCP
	// sensors dial) only when the dial fails with a DNS error. A pre-dial
	// cache consult pinned every non-literal host to one IPv4 and starved
	// AAAA-only hosts of their budget. resolveICMP refuses a cancelled ctx
	// (shutdown/remove must abort).
	// History: docs/DECISIONS.md → http-stale-dns-dial-first
	conn, err = dialHostname(ctx, host, addr)
	var dnsErr *net.DNSError
	if err != nil && ctx.Err() == nil && net.ParseIP(host) == nil && errors.As(err, &dnsErr) {
		budget, berr := probeDialBudget(ctx)
		if berr == nil {
			rctx, cancel := context.WithTimeout(ctx, budget)
			if ip, rerr := defaultDNS.resolveICMP(rctx, host); rerr == nil && ip != nil {
				conn, err = dialPinnedIPs(ctx, port, []net.IP{ip})
			}
			cancel()
		}
	}
	return host, conn, err
}

// probeDial is the probe client's DialContext for plain-HTTP requests. It
// mirrors probeDialTLS's pin lookup: a pinned cross-host redirect hop dials
// the checked IP (closing the DNS-rebinding TOCTOU) while same-host and
// initial targets dial the hostname as usual. No TLS here — the transport
// runs the cleartext exchange on the returned conn.
func probeDial(ctx context.Context, network, addr string) (net.Conn, error) {
	_, conn, err := dialProbeAddr(ctx, addr)
	return conn, err
}

// probeDialTLS is the probe client's DialTLSContext: it dials, completes
// the TLS handshake, and verifies the presented certificate BEFORE the
// connection is handed to the transport — so a cert that is neither
// system-trusted nor a valid self-signed match for the target aborts the
// handshake with ZERO request bytes written. That is the whole point of
// verifying in the dial path, not post-Do: the full request (incl. an
// Authorization: Basic *** derived from a
// user:pass@ target's userinfo) must not go out before the cert is judged.
//
// Invariant: never return a conn that has not passed verifyHTTPCert.
//
// Why a dial-time hook and not tls.Config.VerifyConnection (the natural
// spot): on Go 1.26 the client's ConnectionState.ServerName is the SNI
// name, and hostnameInSNI (crypto/tls, RFC 6066 §3) blanks IP literals —
// cs.ServerName is "" for EVERY https://IP target, so
// verifyHTTPCert(presented, cs.ServerName) would reject all of them
// (pinned by TestVerifyConnectionServerNameBlanksIPLiterals). The dial
// address carries the host the URL asked for, IP literals included, so
// verifying here judges each hop against exactly the host the URL asked
// for.
//
// InsecureSkipVerify stays on so the stdlib chain check never rejects
// first; verifyHTTPCert is the sole cert policy, unchanged. The returned
// *tls.Conn (required — the transport type-asserts to extract tlsState,
// which becomes resp.TLS and the card's cert-expiry source) is already
// handshaken; the transport's follow-up HandshakeContext is a no-op.
//
// A custom DialTLSContext bypasses the transport's proxy handling for
// HTTPS — probes are LAN targets dialed directly, the same posture as the
// webhook path's dialChecked.
func probeDialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	// host is the URL hostname (for SNI + cert verification — never the
	// pinned IP); dialAddr is the pinned IP:port when this is a cross-host
	// redirect hop, else addr (the usual resolution path).
	host, conn, err := dialProbeAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	// the handshake draws from what is LEFT of the probe's absolute
	// budget (capped at probeTLSHandshakeTimeout), not a fresh 10s per hop.
	// Against a TCP-open / TLS-stalling endpoint the request returns on its
	// own deadline, but net/http's dialConn goroutine stays inside this
	// call: with a fixed 10s it held a socket and a MaxConnsPerHost slot
	// ~10s per probe, piling up at short intervals and starving healthy
	// sensors on the same host. HandshakeContext closes the conn when hsCtx
	// expires, so bounding hsCtx by the remaining budget releases it.
	// History: docs/DECISIONS.md → m2-probe-deadline-budget
	hsBudget, err := remainingProbeBudget(ctx, probeTLSHandshakeTimeout)
	if err != nil {
		conn.Close()
		return nil, err
	}
	hsCtx, cancel := context.WithTimeout(ctx, hsBudget)
	defer cancel()
	// ServerName sets the SNI. Without it the handshake sends NO SNI and
	// SNI-dependent servers (Cloudflare-fronted hosts — most public sites)
	// reject it with "remote error: tls: handshake failure". That is the
	// exact v0.4.0 regression that took HTTPS sensors down: the old
	// transport path set ServerName from the request URL automatically, but
	// this manual dial must do it explicitly. For IP-literal hosts Go blanks
	// the SNI (RFC 6066 §3), so this is a no-op there and verifyHTTPCert
	// still judges the IP SAN.
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		conn.Close()
		return nil, err
	}
	// Verify BEFORE the transport writes any request bytes. The failing
	// leaf rides back on the typed certVerifyError so certNotAfterFromErr
	// can surface its expiry on the card. hasUserinfo (tlsUserinfoKey)
	// tells verifyHTTPCert the target carries credentials — self-signed
	// certs are refused for such targets.
	// the peer IP (conn.RemoteAddr()) is what isPublicProbeIP needs for
	// a hostname target — the name alone is not enough to judge
	// public/private (isPublicProbeIP returns false for any hostname, so a
	// self-signed cert served from a globally routable IP on a public
	// hostname would otherwise be accepted).
	peerIP := net.IP(nil)
	if sa, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		peerIP = sa.IP
	}
	hasUserinfo, _ := ctx.Value(tlsUserinfoKey{}).(bool)
	if err := verifyHTTPCert(tlsConn.ConnectionState().PeerCertificates, host, peerIP, hasUserinfo); err != nil {
		tlsConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// probeUserAgent identifies pulsemon probes in target access logs. Without
// it, every probe shows up as the default "Go-http-client/1.1", indistinguish-
// able from any other Go program polling the host.
var probeUserAgent = "pulsemon/" + Version

// uaRoundTripper routes requests between the probe client's two transports.
// The name predates its UA duty: stamping the header in a RoundTripper
// mutates the caller's request, which the RoundTripper contract forbids
// ("should not modify the request"), so it is now routing-only. probeHTTP —
// the request's creator — stamps probeUserAgent on the request it builds,
// and Client's header-copy carries it onto every redirect hop (RoundTrip is
// called per hop).
//
// Invariant: a request flagged req.Close is routed to the no-reuse transport.
// req.Close is the probe's "must dial" signal (stale-cert probes, flagged
// redirect hops), and the POOLED transport cannot serve it: Transport.getConn
// takes an idle conn regardless of Request.Close — the flag only keeps that
// conn out of the pool afterwards (verified empirically on Go 1.26). A
// pinned redirect hop riding an idle conn would dial WITHOUT the checked
// pin, bypassing the DNS-rebinding protection, and a stale-cert probe would
// re-report the pooled conn's original-handshake cert one probe late
// (TestReqCloseRoutesFlaggedRequests, TestPinnedRedirectHopDialsFreshConn).
type uaRoundTripper struct{ base, fresh http.RoundTripper }

func (u uaRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Close {
		return u.fresh.RoundTrip(req)
	}
	return u.base.RoundTrip(req)
}

const (
	defaultProbeMaxIdleConns = 512
	maxProbeMaxIdleConns     = 65536
)

// parseProbeMaxIdleConns reads PULSEMON_PROBE_MAX_IDLE_CONNS. Empty,
// non-numeric and non-positive values fall back to the default (0 would mean
// UNLIMITED to net/http — an fd leak vector, not a tuning choice); values
// above maxProbeMaxIdleConns are clamped.
func parseProbeMaxIdleConns(v string) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultProbeMaxIdleConns
	}
	if n > maxProbeMaxIdleConns {
		return maxProbeMaxIdleConns
	}
	return n
}

// intermediatePool builds the intermediates pool for chain verification, or
// nil when the server presented only a leaf (nothing to add: x509 treats a
// nil pool as empty, and the per-probe allocation is saved).
func intermediatePool(presented []*x509.Certificate) *x509.CertPool {
	if len(presented) <= 1 {
		return nil
	}
	inter := x509.NewCertPool()
	for _, c := range presented[1:] {
		inter.AddCert(c)
	}
	return inter
}

// probeTransport is the probe client's pooled (keep-alive) transport: N HTTP
// sensors hitting one host pay one TCP handshake.
var probeTransport = &http.Transport{
	// the idle pool is shared across ALL hosts. A cap of 100 meant that
	// beyond 100 distinct HTTP(S) hosts every cycle evicted the pool (0%
	// keep-alive reuse, a full TCP+TLS handshake + verifyHTTPCert per tick).
	// Default 512, PULSEMON_PROBE_MAX_IDLE_CONNS overrides it.
	// History: docs/DECISIONS.md → m5-probe-transport-idle-pool
	MaxIdleConns:        parseProbeMaxIdleConns(os.Getenv("PULSEMON_PROBE_MAX_IDLE_CONNS")),
	MaxIdleConnsPerHost: 32,
	// backstop: bound concurrent conns per host:port so a slow-or-
	// blackholed host cannot grow the socket count without limit. Queue
	// waits honor the request ctx (probe-verified on Go 1.27.4), so an
	// over-cap probe fails at its OWN timeout — an honest loss, never an
	// unbounded wait. 32 matches MaxIdleConnsPerHost: a normal fleet (a
	// handful of sensors per host) never reaches it.
	MaxConnsPerHost:       32,
	IdleConnTimeout:       10 * time.Minute,
	ExpectContinueTimeout: 1 * time.Second,
	// Cap response-header accumulation at 64 KiB (the dashboard server's
	// own cap): Go's 10 MiB default let a hostile or broken target force
	// that much header allocation per probe tick.
	MaxResponseHeaderBytes: 64 << 10,
	// TLS is owned by probeDialTLS (dial + handshake + verify
	// before any request bytes): TLSClientConfig is deliberately
	// nil — the transport's own TLS path, and its InsecureSkipVerify,
	// are not used. TLSHandshakeTimeout is likewise moot (it only
	// governs the transport's addTLS); probeDialTLS caps the
	// handshake itself. DialContext (probeDial) serves the plain-HTTP
	// path with the same pin lookup; HTTPS uses DialTLSContext, so the
	// two never interfere.
	// Probes discard the body — only the status code and TLS handshake
	// matter. Letting net/http negotiate gzip would wrap the body in a
	// *gzip.Reader (no internal mutex): the bounded-drain abort and the
	// post-copy Close would race a blocked Read (data race + panic
	// risk), and a gzip-bomb response would burn decompression CPU for
	// bytes that are only discarded. Raw body: no wrapper, no waste.
	// History: docs/DECISIONS.md -> m7-probe-no-gzip.
	DisableCompression: true,
	DialContext:        probeDial,
	DialTLSContext:     probeDialTLS,
}

// probeFreshTransport serves every req.Close-flagged request.
// DisableKeepAlives makes the pool empty by construction (putIdleConn
// closes, so getConn can never hand out an idle conn): every flagged
// request DIALS, and the dial hooks consult the per-probe pin map — the
// only way "force a fresh connection" is real. Redirect conns land here
// and die after their response; nothing is pooled.
var probeFreshTransport = func() *http.Transport {
	t := probeTransport.Clone()
	t.DisableKeepAlives = true
	return t
}()

// errHTTPSDowngrade is the loss reason for an HTTPS target whose redirect
// chain drops to plain HTTP. CheckRedirect refuses the http hop BEFORE it
// is dialed (a token in the URL's path/query must not go out in cleartext)
// and records the refusal in the per-probe pins; probeHTTP reports it as
// the loss Err with the last 3xx response's status + presented cert.
var errHTTPSDowngrade = errors.New("https target redirected to plain http (TLS endpoint not healthy)")

// Redirect census (BATCH 4.1 measurement, temporary): PULSEMON_REDIRECT_CENSUS=1
// makes CheckRedirect log every in-policy redirect hop (from host -> to host).
// A day of fleet logs then answers "do sensors redirect on every probe?" — the
// premise behind forcing a fresh conn on every HTTPS redirect hop (see
// cert-freshness-conn-reuse). Few/none redirecting keeps the current policy;
// many redirecting motivates the conditional staleness gate. Hosts only: URL
// paths can carry tokens and must never reach the log. Remove with the census.
// Host granularity stands in for sensor id: the probe seam (probeFunc) carries
// no sensor identity, and one sensor per target host is the fleet norm.
var redirectCensusOn atomic.Bool

func init() {
	redirectCensusOn.Store(os.Getenv("PULSEMON_REDIRECT_CENSUS") == "1")
}

// httpClient is shared by every HTTP sensor: the transport reuses
// keep-alive connections per host, so N sensors hitting one host pay one
// TCP handshake. HTTPS probes reuse the pooled connection while the cert
// is fresh (< cert.freshness, 10 min — the same window as IdleConnTimeout):
// probeHTTP sets req.Close when the cert is stale, or whenever the target
// carries userinfo — a credential-bearing first hop never rides the pool
// (the pool key has no userinfo, so a pooled conn's handshake may have run
// under a no-userinfo sensor's self-signed allowance). Redirect hops
// always force a fresh conn — the redirect
// target's cert is what we capture. Handshake time is EXCLUDED from
// reported latency (measured from connection-established), so HTTPS
// numbers stay comparable to HTTP ones. The pool stays bounded (default
// 512 idle conns, PULSEMON_PROBE_MAX_IDLE_CONNS-tunable; 32 per host;
// 10 min idle) regardless. Redirects are followed
// (up to maxHTTPRedirects): a target that 301/302s to its real
// destination is judged where it ends up. TLS is verified DURING the
// handshake, before any request byte is written — see probeDialTLS; a
// cert is accepted when system-trusted OR genuinely self-signed with
// hostname and validity matching the target.
var httpClient = &http.Client{
	Timeout: probeHTTPTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// via includes the original request, so len(via) is the number of
		// requests already made; the next one would be the (len+1)th.
		if len(via) > maxHTTPRedirects {
			return http.ErrUseLastResponse
		}
		// An expected status that IS a redirect (e.g. 302) must be judged,
		// not followed: the operator asked for that status, so stop here and
		// keep the 3xx response — its status is what httpStatusUp judges.
		// req.Response is the redirect response net/http is about to follow.
		// History: docs/DECISIONS.md → redirect-expected-status-stop
		if req.Response != nil {
			if want, _ := req.Context().Value(expectedStatusesKey{}).([]int); len(want) > 0 {
				for _, n := range want {
					if n == req.Response.StatusCode {
						return http.ErrUseLastResponse
					}
				}
			}
		}
		// Redirect census (see redirectCensusOn): one line per in-policy
		// hop — from host, to host, hop number. Downgrade-refused hops are
		// counted too (they are redirects the server issued); the scheme is
		// visible from the hosts themselves.
		if len(via) > 0 && redirectCensusOn.Load() {
			log.Printf("pulsemon: redirect census: %s -> %s (hop %d)",
				via[0].URL.Hostname(), req.URL.Hostname(), len(via))
		}
		// An HTTPS target redirected to plain HTTP is a loss, and the
		// http hop is refused BEFORE it is dialed: the target's URL token
		// (path/query) must not go out in cleartext, and the round-trip
		// is wasted. ErrUseLastResponse keeps the 3xx response (its
		// status + cert stay on the card); the flag in the per-probe
		// pins is how probeHTTP names the loss. The post-hoc check in
		// probeHTTP is a backstop.
		if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") &&
			strings.EqualFold(req.URL.Scheme, "http") {
			if p, _ := req.Context().Value(pinsKey{}).(*redirectPins); p != nil {
				p.mu.Lock()
				p.downgrade = true
				p.mu.Unlock()
			}
			return http.ErrUseLastResponse
		}
		var origURL *url.URL
		if len(via) > 0 {
			origURL = via[0].URL
		}
		checkedIPs, err := redirectTargetAllowed(req.Context(), req.URL, origURL)
		if err != nil {
			return err
		}
		// An absolute same-host Location arrives WITHOUT the target's
		// userinfo: net/http resolves a RELATIVE Location against the
		// base (keeping user:pass@), but an absolute one (http://nas/ui/)
		// carries only its own authority — the next hop would go out
		// without credentials, a permanent 401 false-down for servers
		// that add a trailing slash. Re-attach the OPERATOR'S OWN
		// userinfo on unjudged hops only; judged hops (other host/port)
		// strip credentials below and must not get them back.
		// History: docs/DECISIONS.md → redirect-absolute-userinfo
		if len(checkedIPs) == 0 && origURL != nil && req.URL.User == nil {
			req.URL.User = origURL.User
		}
		if len(checkedIPs) > 0 {
			// A judged hop is not the operator's exact same-(host, port)
			// target: do not forward credentials copied by net/http's
			// redirect header copier. History: docs/DECISIONS.md →
			// redirect-sensitive-headers.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			// Pin the dial to the checked IP WITHOUT rewriting the URL:
			// record host → checkedIPs in the per-probe pin map, and the
			// dial hooks (probeDial / probeDialTLS) dial that IP directly,
			// closing the DNS-rebinding TOCTOU (the transport no longer
			// re-resolves the hostname). The URL keeps the hostname, so
			// SNI and cert verification use it — a cert issued for the DNS
			// name (the normal cross-host redirect case) verifies correctly
			// (an IP literal fed to both would fail every DNS-name cert)
			// — and a later relative hop's Host header stays the hostname,
			// not the IP. The Host header is already the
			// hostname (net/http derives it from the un-rewritten URL), so no
			// req.Host override is needed.
			if p, _ := req.Context().Value(pinsKey{}).(*redirectPins); p != nil {
				p.mu.Lock()
				p.m[strings.ToLower(req.URL.Hostname())] = checkedIPs
				p.mu.Unlock()
			}
		}
		// Force a fresh connection on EVERY pinned or HTTPS redirect hop
		// (req.Close routes the hop to probeFreshTransport — on the POOLED
		// transport the flag alone does NOT force a dial, see the
		// uaRoundTripper invariant):
		//   - Pinned hops (cross-host, any scheme) MUST get a fresh conn:
		//     the pin is honored only at dial time, and a pooled conn was
		//     dialed WITHOUT this pin (or with a different one), so reusing
		//     it would bypass the DNS-rebinding protection.
		//   - HTTPS hops need it for cert freshness: a pooled conn reports
		//     the cert from its ORIGINAL handshake — a renewed cert stays
		//     invisible in the displayed expiry (and verifyHTTPCert judges
		//     the STALE cert, so a renewed-and-valid install can read as
		//     "expired") until the conn recycles. Closing only hops that
		//     CHANGE host or scheme would leave a SAME-host redirect
		//     (https://h/a → https://h/b) reusing the pooled conn a
		//     previous probe's redirect hop left behind, because the
		//     first-hop Close never touches the redirect hops.
		// Closing such hops costs one handshake (HTTPS) / one TCP connect
		// (HTTP) per hop — redirects are rare, and the first-hop Close
		// already accepts one handshake per probe. Unpinned plain-HTTP hops
		// (same-host) keep reusing pooled conns.
		if req.URL.Scheme == "https" || len(checkedIPs) > 0 {
			req.Close = true
		}
		return nil
	},
	Transport: uaRoundTripper{base: probeTransport, fresh: probeFreshTransport},
}

// certTracker owns the per-host HTTPS cert freshness state: readTimes
// tracks when each HTTPS host's cert was last read from a REAL handshake
// (keyed by scheme://host, the same key the transport uses for connection
// pooling); notAfter is the leaf's expiry from the last real handshake — a
// genuine renewal extends it, a multi-cert LB/CDN rotation keeps it the
// same; lastPrune is the
// prune watermark; freshness is the maximum age of a cached cert reading
// before probeHTTP forces a fresh TLS handshake. probeHTTP takes one, so
// a test drives its own tracker (including a shrunk freshness window)
// instead of swapping a shared global; the production instance is
// defaultCert.
//
// freshness matches the transport's IdleConnTimeout (10 min): a pooled
// connection's cert is at most that old, so reusing it keeps the displayed
// expiry as current as the pool itself. A cert renewal is rare (90 days
// for Let's Encrypt, a year for a CA cert), so 10 min staleness is
// negligible. A field (not a package var) so a test can shrink its own
// tracker's window and exercise the force-fresh cadence in seconds
// (TestCertFreshnessForcesHandshakeUnderContinuousPolling) without
// touching shared state.
//
// readTimes is consulted before deciding whether to force a fresh
// handshake; a probe whose FIRST hop was https and freshly dialed
// (the first httptrace.GotConn, Reused == false) updates it — later
// redirect hops say nothing about the keyed host. The update is
// conditional on a fresh handshake on purpose: a keep-alive reuse reports
// the cert from the pooled conn's ORIGINAL handshake, so recording "now"
// on every successful probe would refresh the timestamp forever for any
// sensor polling faster than freshness — the stale gate
// (time.Since(lastRead) > freshness) would never fire, and a renewed
// or expired cert would stay stale for the lifetime of the pooled
// connection. Recording only on a real handshake makes the gate mean "the
// cert was last seen from a handshake at most freshness ago."
//
// The map is pruned at most once per freshness window (lastPrune): a
// full scan under mu on every HTTPS probe is O(hosts) per probe at fleet
// scale. Stale entries carry no information — the only reader treats
// "stale" exactly like "absent" (both force a fresh handshake) — so
// window-granularity pruning is loss-free and keeps the map bounded by
// the set of LIVE sensor hosts. Without any prune, edited or deleted
// sensor targets would accumulate forever.
type certTracker struct {
	mu        sync.RWMutex // every probe reads, only fresh handshakes write
	readTimes map[string]time.Time
	notAfter  map[string]time.Time
	lastPrune time.Time
	freshness time.Duration
	// dialTimes is the plain-HTTP analogue of readTimes: when each http host's
	// connection was last freshly dialed, so a pooled conn cannot hide a dead
	// listener indefinitely. Separate map so the cert keys (readTimes/notAfter)
	// stay clean; pruned on the same freshness window.
	// History: docs/DECISIONS.md → http-fresh-dial
	dialTimes     map[string]time.Time
	dialLastPrune time.Time
}

func newCertTracker() *certTracker {
	return &certTracker{
		readTimes: make(map[string]time.Time),
		notAfter:  make(map[string]time.Time),
		dialTimes: make(map[string]time.Time),
		freshness: 10 * time.Minute,
	}
}

var defaultCert = newCertTracker()

// dialStale reports whether a plain-HTTP host's connection is old enough to
// force a fresh dial — the http analogue of the cert freshness gate. A host
// seen for the first time is stamped and reported NOT stale (normal pool
// reuse is kept); afterwards it is stale once the last fresh dial is older
// than freshness. The caller must stampDial after a SUCCESSFUL forced dial, so
// a failed fresh dial keeps forcing fresh dials until the service returns.
// History: docs/DECISIONS.md → http-fresh-dial
func (c *certTracker) dialStale(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.dialTimes == nil {
		c.dialTimes = map[string]time.Time{}
	}
	last, ok := c.dialTimes[key]
	if !ok {
		c.dialTimes[key] = now
		return false
	}
	return now.Sub(last) > c.freshness
}

// stampDial records a successful fresh dial for key and prunes entries older
// than the freshness window on the same cadence readTimes uses.
// History: docs/DECISIONS.md → http-fresh-dial
func (c *certTracker) stampDial(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.dialTimes == nil {
		c.dialTimes = map[string]time.Time{}
	}
	c.dialTimes[key] = now
	if now.Sub(c.dialLastPrune) > c.freshness {
		c.dialLastPrune = now
		for k, v := range c.dialTimes {
			if now.Sub(v) > c.freshness {
				delete(c.dialTimes, k)
			}
		}
	}
}

// certVerifyError is a TLS verification failure carrying the leaf
// certificate that failed. verifyHTTPCert now runs inside probeDialTLS
// (before the request is written), where probeHTTP cannot reach
// resp.TLS.PeerCertificates — so the leaf rides back on the error, and
// certNotAfterFromErr extracts its NotAfter to keep the card's expiry
// note alive on a failed verify.
type certVerifyError struct {
	leaf *x509.Certificate
	err  error
}

func (e *certVerifyError) Error() string { return "pulsemon: " + e.err.Error() }

func (e *certVerifyError) Unwrap() error { return e.err }

// probeCAPool is the HTTPS-sensor probe trust store loaded from
// PULSEMON_CA_FILE (a PEM bundle of CA certificates — private roots such
// as a step-ca/Smallstep CA), nil when unset (verify against the
// platform store). Loaded once at startup (initProbeCA), before probes
// start. Chosen over the stdlib SSL_CERT_FILE env: that works in a
// deployed process too, but Go caches the system pool at the FIRST TLS
// verification for the whole process lifetime (so it is un-settable
// after boot, untestable in-process, and undiscoverable from pulsemon's
// own surface) — and an explicit knob is documented product behavior.
// When set, the bundle REPLACES the system trust paths for probes: it
// must contain every CA you monitor.
var probeCAPool *x509.CertPool

// initProbeCA loads PULSEMON_CA_FILE into probeCAPool. Fails loud: a
// configured trust bundle that is unreadable or contains no parseable
// certificate must stop startup, not degrade silently to a trust store
// the operator did not ask for.
func initProbeCA() error {
	f := os.Getenv("PULSEMON_CA_FILE")
	if f == "" {
		return nil
	}
	data, err := os.ReadFile(f)
	if err != nil {
		return fmt.Errorf("PULSEMON_CA_FILE: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("PULSEMON_CA_FILE: no certificates parsed from %s", f)
	}
	probeCAPool = pool
	return nil
}

// verifyHTTPCert validates the certificate(s) the server presented during
// a skip-verify handshake (probeDialTLS runs it before the connection is
// handed to the transport, so a rejection writes zero request bytes). It
// accepts the cert when EITHER
// (a) it is trusted by the system roots, or
// (b) it is genuinely self-signed (issuer == subject) AND its hostname and
// validity hold for host — AND the target is homelab-shaped: NO userinfo
// on the target URL (no user:pass@) and, for IP-literal targets, a
// PRIVATE ip. Everything else — a cert from an untrusted CA, an expired
// cert, a cert whose names don't match host, or a self-signed cert on a
// credential-bearing / public-IP target — is rejected, so "allow
// self-signed" never becomes "allow anything" and never exposes
// credentials.
//
// Why branch (b) is gated on hasUserinfo and private IPs: an on-path
// attacker (ARP/DNS spoof on a LAN segment) minting a self-signed cert for
// the target takes milliseconds and passes the exact-SAN check. For a
// status-only sensor that is an availability spoof at worst; for a
// user:pass@ target it harvests the Authorization: Basic *** header — the
// exact threat probeDialTLS's pre-request verification exists to stop. A
// self-signed cert presented on a globally routable IP is not an operator's
// device (the homelab pattern is private targets); such a cert can be
// pinned by adding it (CA:TRUE) or its issuing CA to PULSEMON_CA_FILE,
// which branch (a) honors.
//
// Both branches require an EXACT hostname (or IP) match against host — the
// same standard a browser applies. There is NO www/bare variant fallback:
// a cert issued only for www.example.com does NOT pass for example.com (and
// vice versa), because that would hide a real misconfiguration the user's
// browser rejects. A www/bare fallback pattern (once observed against a
// www-only cert served to a bare request) is stale — current certs for
// google.com, github.com, cloudflare.com, and the like carry the exact
// requested name (or a covering wildcard), so exact matching loses
// nothing. Wildcard SANs
// (*.example.com) still match as x509 defines them; only the cross-variant
// (www↔bare) acceptance is gone.
//
// host is the target's hostname (e.g. "10.0.0.5" or "router.local"). An IP
// literal is normalized so x509 matches it against IP SANs, not DNS names.
// An empty presented slice FAILS CLOSED: this runs only inside the TLS
// dial, where zero peer certificates means the handshake proved nothing.
func verifyHTTPCert(presented []*x509.Certificate, host string, peerIP net.IP, hasUserinfo bool) error {
	if len(presented) == 0 {
		// the only caller is probeDialTLS, which ALWAYS ran a
		// TLS handshake — zero peer certificates there is not "plain
		// HTTP, nothing to verify", it is a handshake that proved
		// nothing. Fail closed.
		return &certVerifyError{err: errors.New("TLS handshake presented no peer certificate")}
	}
	if host == "" {
		return errors.New("pulsemon: no target host to verify TLS certificate against")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	// for a hostname target, judge public/private by the RESOLVED peer
	// IP (conn.RemoteAddr()), not the name — isPublicProbeIP returns false
	// for any hostname, so a self-signed cert served from a globally
	// routable IP on a public hostname would otherwise slip through branch
	// (b). An IP-literal host is judged as before.
	effHost := host
	// a HOSTNAME target whose peer address is unknown (a
	// non-TCP RemoteAddr) cannot be judged public/private at all —
	// isPublicProbeIP(hostname) is false, which used to fail OPEN into the
	// homelab self-signed acceptance. Unknown peer = no self-signed
	// acceptance (branch (b) below); a CA-trusted cert (branch (a)) is
	// judged by its chain, not by the peer, and still passes.
	peerUnknown := false
	if net.ParseIP(host) == nil {
		if len(peerIP) > 0 {
			effHost = peerIP.String()
		} else {
			peerUnknown = true
		}
	}
	leaf := presented[0]

	// The server presents the full chain: leaf first, then intermediates.
	// Chain building to a trusted root REQUIRES those intermediates even
	// when the root is in the system trust store — a standard TLS client
	// gets them for free from resp.TLS.PeerCertificates, but a manual
	// Verify() call must be handed them explicitly. Build the pool once and
	// use it for both branches below. (This is why a real CA-issued cert
	// must not be checked against system roots with an empty Intermediates
	// pool: the chain can't be completed and the cert reads untrusted.)
	inter := intermediatePool(presented)

	// (a) Trusted by the probe trust store, with the presented
	// intermediates — accept. Roots nil (no PULSEMON_CA_FILE) → the
	// platform/system trust store; set, the operator's PEM bundle
	// REPLACES it for probes (see initProbeCA). EXACT hostname match
	// (optsA.DNSName = host): no www/bare variant fallback, so the
	// probe's cert judgment matches what a browser does.
	optsA := x509.VerifyOptions{Roots: probeCAPool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	optsA.DNSName = host
	if _, err := leaf.Verify(optsA); err == nil {
		return nil
	}

	// (b) Not system-trusted: accept only if self-signed AND its hostname +
	// validity hold EXACTLY for this target. Self-signed here means issuer ==
	// subject AND the signature verifies with the leaf's OWN key — the check
	// that matters (a cert with the same names signed by a different key is a
	// forgery, not self-signed). A CheckSignatureFrom(leaf) gate would
	// additionally demand CA:TRUE plus a certSign key usage, which real
	// self-signed SERVER certs usually don't have (CA:FALSE, digSig+keyEnc) —
	// they would get a false down. Once self-signed is established, verifying the
	// leaf against itself as a root re-checks hostname + validity without
	// demanding a trusted issuing CA (Go accepts a self-signed leaf in the
	// roots pool without CA/key-usage demands on it).
	// NO www-variant fallback here: the operator generated
	// this cert and controls its SANs, so a homelab self-signed cert carries
	// the probed hostname (or IP) itself — a www-variant SAN is a public-CDN
	// pattern, not a homelab one. Hostname match is the only security control
	// on the self-signed path (there is no CA chain), so it must stay exact;
	// the www fallback would widen the accepted set for no realistic benefit.
	selfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	// Branch (b) is a homelab convenience, only safe for homelab-shaped
	// targets: no credentials on the URL (a minted matching self-signed
	// cert would harvest the Basic auth header) and no public IP literal
	// (a self-signed cert on a globally routable IP is not an operator's
	// device — pin it via PULSEMON_CA_FILE instead).
	if selfSigned && !hasUserinfo && !peerUnknown && !isPublicProbeIP(effHost) {
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		optsB := x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		optsB.DNSName = host
		if _, err := leaf.Verify(optsB); err == nil {
			return nil
		}
	}
	// Name the SPECIFIC refusal so the card tells the operator what to
	// do, not just "not trusted".
	var reason string
	switch {
	case selfSigned && hasUserinfo:
		reason = "TLS certificate is self-signed, but the target carries credentials (user:pass@) — self-signed certs are refused for credential-bearing targets (an on-path attacker minting a matching cert would harvest the Basic auth header); install a CA-signed cert or pin the issuing CA via PULSEMON_CA_FILE"
	case selfSigned && peerUnknown:
		reason = "TLS certificate is self-signed and the peer address is unknown — refused (cannot tell a homelab device from a public host); pin the exact cert or its issuing CA via PULSEMON_CA_FILE"
	case selfSigned && isPublicProbeIP(effHost):
		reason = "TLS certificate is self-signed for a public IP — refused; pin the exact cert (CA:TRUE) or its issuing CA via PULSEMON_CA_FILE"
	default:
		reason = "TLS certificate is not trusted and is not a self-signed cert matching the target"
	}
	return &certVerifyError{
		leaf: leaf,
		err:  errors.New(reason),
	}
}

// isPublicProbeIP reports whether host is an IP literal that is globally
// routable — i.e. NOT loopback, RFC 1918, link-local, the 0.0.0.0/8
// "this network" range, or IPv6 ULA (fc00::/7). CGNAT (100.64.0.0/10) is
// public by default and NOT public under the PULSEMON_ALLOW_CGNAT opt-out
// (the tailnet is the operator's extended LAN) — the same opt-out the
// webhook cleartext gates share via isPrivateOrAllowedCGNAT. An
// IPv4-mapped IPv6 address (::ffff:a.b.c.d) is judged as the embedded
// IPv4. Hostname targets return false here: verifyHTTPCert resolves a
// hostname to the dialed PEER address (conn.RemoteAddr) and judges THAT, and
// refuses the self-signed branch when the peer is unknown.
func isPublicProbeIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	// the cloud metadata services are never "private homelab
	// devices", whatever range they sit in — the Alibaba one is inside
	// CGNAT (private under PULSEMON_ALLOW_CGNAT), the AWS IPv6 one
	// inside ULA, and the AWS/GCP/Azure IPv4 one inside link-local
	// (169.254/16 would otherwise classify private, accepting a
	// self-signed cert from the metadata endpoint itself). Judge them
	// public BEFORE those exemptions so no self-signed cert is ever
	// accepted from them (webhook.go keeps the same entries
	// hard-blocked under the opt-out).
	// History: docs/DECISIONS.md -> m-batch-20261214-m13-imds-v4-public.
	if ip.Equal(imdsAlibabaV4) || ip.Equal(imdsAWSV6) || ip.Equal(imdsV4) {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 10, // 10.0.0.0/8
			ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31, // 172.16.0.0/12
			ip4[0] == 192 && ip4[1] == 168,                // 192.168.0.0/16
			ip4[0] == 127,                                 // loopback
			ip4[0] == 169 && ip4[1] == 254,                // link-local
			ip4[0] == 0:                                   // 0.0.0.0/8
			return false
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127: // 100.64.0.0/10 (CGNAT)
			return !allowCGNAT // a tailnet is "private" under the opt-out
		}
		return true
	}
	switch {
	case ip.IsLoopback(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return false
	}
	if ip[0]&0xfe == 0xfc { // ULA fc00::/7
		return false
	}
	return true
}

// Cloud instance-metadata addresses that sit inside otherwise-private
// ranges (see isPublicProbeIP and webhook.go blockedSubnets). Same
// entries webhook.go hard-blocks.
var (
	imdsAlibabaV4 = net.ParseIP(imdsAlibabaV4Lit)
	imdsAWSV6     = net.ParseIP(imdsAWSV6Lit)
	imdsV4        = net.ParseIP(imdsV4Lit)
)

const (
	imdsAlibabaV4Lit = "100.100.100" + ".200"
	imdsAWSV6Lit     = "fd00:ec2::" + "254"
	imdsV4Lit        = "169.254.169" + ".254"
)

// drainBodyCap bounds how much of a response body probeHTTP will read so
// the transport can reuse the keep-alive connection. An UNREAD body makes
// net/http discard the connection — which would defeat the whole point of
// the shared client (one TCP handshake per host, not one per probe). 64KB
// is far above any real health endpoint's response (a JSON status is bytes;
// even a small HTML page is under this); a body larger than the cap is
// closed unread, so a huge page costs one bounded read, not a full
// download — and the connection is simply not reused (the next probe pays
// one handshake, the same as the pre-keep-alive behavior).
const drainBodyCap = 64 << 10

// httpProbeResult is one HTTP probe: the round-trip time, whether it counts
// as a loss (no response OR status outside 200-299), the HTTP status code
// when a response arrived (nil when it didn't), the resolved IP, the
// server certificate's expiry (nil for plain HTTP or when no handshake
// happened), and any transport/verification error. Self-signed certs that
// match the target are accepted (see verifyHTTPCert), so an HTTPS probe to
// a self-signed homelab UI succeeds and the expiry is captured from the
// handshake; a cert that is neither system-trusted nor a valid self-signed
// match is a loss.
//
// Elapsed is the time from the FINAL connection's establishment
// (httptrace.GotConn) to the response headers — DNS, TCP, and the TLS
// handshake are EXCLUDED, so an HTTPS
// sensor's latency stays comparable to an HTTP sensor's and to what a
// warm browser tab sees. A fresh handshake (forced when the cert is
// stale, > cert.freshness) still counts against the probe timeout and
// failure detection; it just no longer inflates the displayed number.
// When no connection is ever established (dial/DNS/handshake failure),
// GotConn never fires and Elapsed falls back to the full request time.
//
// The cert expiry is INFORMATIONAL ONLY: it never affects Lost or status.
// A cert expiring in 3 days does not take the sensor down — it just earns
// an amber/red note on the card so the user renews it on purpose.
type httpProbeResult struct {
	Elapsed    time.Duration
	Lost       bool
	Status     *int
	IP         string
	CertExpiry *time.Time
	Err        error
}

// httpChecks is the optional per-sensor judgment layered on the final
// response of an HTTP probe: an expected-status allowlist (empty = the
// default final-2xx rule) and case-insensitive body substring checks,
// evaluated against the first drainBodyCap bytes of the body. A check
// failure is a lost probe — the same loss the status rule produces.
// History: docs/DECISIONS.md → http-status-content-checks.
type httpChecks struct {
	ExpectedStatuses string
	BodyContains     string
	BodyNotContains  string
}

func (c httpChecks) wantsBody() bool {
	return c.BodyContains != "" || c.BodyNotContains != ""
}

// probeHTTP performs one GET against target and classifies it. Redirects are
// followed (capped at maxHTTPRedirects), and the FINAL status decides: 2xx =
// success, anything else — timeout, connection error, TLS verification
// failure, a terminal 3xx/4xx/5xx, or a redirect loop — is a loss (the same
// loss that drives the card's loss%, sparkline, and status state, exactly as
// an ICMP loss does).
func probeHTTP(ctx context.Context, target string, timeout time.Duration, cert *certTracker) httpProbeResult {
	return probeHTTPChecked(ctx, target, timeout, cert, httpChecks{})
}

// probeHTTPChecked is probeHTTP with the per-sensor httpChecks applied to
// the final response (see httpChecks). The zero httpChecks preserves the
// historical behavior exactly: final 2xx, body drained and discarded.
func probeHTTPChecked(ctx context.Context, target string, timeout time.Duration, cert *certTracker, checks httpChecks) httpProbeResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Per-probe redirect pin map: CheckRedirect records each cross-host
	// hop's checked IP here, and the dial hooks (probeDial / probeDialTLS)
	// dial that IP — closing the DNS-rebinding TOCTOU while the URL keeps
	// its hostname for SNI and cert verification. A fresh map per probe so
	// pins never leak across sensors.
	ctx = context.WithValue(ctx, pinsKey{}, &redirectPins{m: make(map[string][]net.IP)})
	// Stash the expected-statuses allowlist so CheckRedirect can stop
	// following a redirect whose status the operator explicitly expects (e.g.
	// 302) and judge it instead of riding to the destination. History:
	// docs/DECISIONS.md → redirect-expected-status-stop
	if allow, aerr := parseExpectedStatuses(checks.ExpectedStatuses); aerr == nil && len(allow) > 0 {
		ctx = context.WithValue(ctx, expectedStatusesKey{}, allow)
	}
	// the per-probe timeout rides as a context VALUE — the transport
	// strips the request deadline from the dial context, values survive
	// the strip, so this is how dialWithProbeTimeout bounds each dial to
	// the probe's own budget (min(timeout, probeDialBound)).
	ctx = context.WithValue(ctx, probeTimeoutKey{}, timeout)
	// ...and the ABSOLUTE deadline too: the duration alone gives every
	// dial and redirect hop a fresh budget; this makes TCP dial + TLS
	// handshake across the whole chain share one.
	ctx = context.WithValue(ctx, probeDeadlineKey{}, time.Now().Add(timeout))

	origScheme := ""
	hasUserinfo := false
	if u, err := url.Parse(target); err == nil {
		origScheme = strings.ToLower(u.Scheme)
		// A user:pass@ target sends Authorization: Basic *** to every
		// hop carrying the credentials — carry the flag to the dial hook
		// so verifyHTTPCert refuses self-signed certs for this probe
		// (see tlsUserinfoKey), and force the first hop off the pooled
		// transport below (see the req.Close note there).
		if u.User != nil {
			hasUserinfo = true
			ctx = context.WithValue(ctx, tlsUserinfoKey{}, true)
		}
	}

	// The resolved_ip diagnostic comes from the ACTUAL connection
	// (httptrace.GotConn), not a separate DNS lookup: it is the IP the
	// request really went to (round-robin DNS included), it is populated
	// on keep-alive reuse (where no DNS happens at all), and it works for
	// IPv6 targets (a pre-flight resolver would be IPv4-only). GotConn
	// fires synchronously on this goroutine for every connection in the
	// redirect chain; connAt/resolved take the LAST one, which is the final
	// hop — the same connection that determines the terminal status.
	//
	// connAt stamps that same final GotConn: it is the start of the
	// reported RTT (see the Elapsed note on httpProbeResult) — the
	// handshake/DNS/TCP cost that precedes it is deliberately excluded
	// so HTTP and HTTPS sensors are comparable.
	//
	// The httptrace docs allow hooks on other goroutines (h2 does); a
	// small mutex makes the captures future-proof even though h1 + the
	// custom DialTLSContext (no h2) call GotConn on the caller goroutine.
	//
	// the cert-freshness gate keys the ORIGINAL target, so only the
	// FIRST hop's connection state may drive it — firstHopSeen/firstHopReused
	// capture the first GotConn only, and firstHopCertNA the first hop's
	// leaf expiry. The old shape let the LAST GotConn win (connReused), but
	// CheckRedirect forces req.Close on every https hop, so a redirecting
	// sensor's final hop always reported Reused == false and refreshed
	// readTimes[orig] every tick: the stale gate never fired, hop 0's pooled
	// TLS conn was reused indefinitely, and an expiring/rotated cert on the
	// original host was never re-verified (sensor stayed UP). Empirically
	// verified on the gate box (Go 1.27.4): info.Conn for a probeDialTLS hop
	// IS the handshaken *tls.Conn, so ConnectionState() reads it back here.
	// History: docs/DECISIONS.md → m7-cert-first-hop-freshness
	var mu sync.Mutex
	var resolved string
	var connAt time.Time
	var firstHopSeen, firstHopReused bool
	var firstHopCertNA time.Time
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			connAt = time.Now()
			if !firstHopSeen {
				firstHopSeen = true
				firstHopReused = info.Reused
				if tc, ok := info.Conn.(*tls.Conn); ok {
					if cs := tc.ConnectionState(); len(cs.PeerCertificates) > 0 {
						firstHopCertNA = cs.PeerCertificates[0].NotAfter
					}
				}
			}
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				if h, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String()); err == nil {
					resolved = h
				}
			}
			mu.Unlock()
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil {
		// Malformed URL. Validation at save time (validURL) should prevent
		// this; a loss row with the error is the honest fallback.
		return httpProbeResult{Lost: true, IP: resolved, Err: err}
	}
	// Probe identity stamped at the request's creator, NOT in the transport
	// wrapper: the RoundTripper contract forbids mutating the caller's
	// request. Client copies the initial request's headers onto every
	// redirect hop, so all hops carry it (TestProbeHTTPStampsUserAgent,
	// TestProbeHTTPRedirectHopsCarryUA).
	req.Header.Set("User-Agent", probeUserAgent)
	if req.URL.Scheme == "https" {
		// A credential-bearing first hop NEVER rides the pool: the pool
		// is keyed (scheme, host:port) — no userinfo — so an idle conn's
		// TLS handshake ran under the rules of the sensor that dialed
		// it, and a self-signed cert accepted for a no-userinfo sensor
		// must not carry an Authorization: Basic *** header. req.Close
		// routes the hop to probeFreshTransport (DisableKeepAlives): it
		// always dials, verifyHTTPCert runs with hasUserinfo=true, and
		// the conn dies after the response — it can never be pooled for
		// a later no-userinfo probe either.
		// History: docs/DECISIONS.md → http-userinfo-fresh-dial
		if hasUserinfo {
			req.Close = true
		}
		// Reuse the pooled connection when the cert is fresh
		// (< cert.freshness): the transport's IdleConnTimeout is 10 min,
		// so a pooled conn's cert is at most that old. A fresh handshake
		// is forced only when the cert is stale, keeping the displayed
		// expiry current without paying one handshake per probe.
		hostKey := certHostKey(req.URL)
		cert.mu.RLock()
		lastRead, ok := cert.readTimes[hostKey]
		na, hasNA := cert.notAfter[hostKey]
		cert.mu.RUnlock()
		// an already-expired cached leaf must not ride a pooled
		// keep-alive conn for up to the freshness window.
		if !ok || time.Since(lastRead) > cert.freshness || (hasNA && time.Now().After(na)) {
			// Forced fresh handshake to keep the displayed cert current.
			// We must NOT CloseIdleConnections() here: a single unreachable
			// or TLS-failing host never updates cert.readTimes and would
			// wipe the whole fleet's idle pool every tick. Actual pool
			// eviction happens in the write gate below — ONLY after a
			// fresh handshake reports a different cert (a real renewal).
			req.Close = true
		}
	}
	// A plain-HTTP host gets the same freshness rule the cert tracker applies
	// to HTTPS: force a fresh connection once the last fresh dial is older than
	// the window, so a pooled conn cannot hide a dead listener (new dials
	// refused, a firewall blocking only new conns, DNS moved). Stamp only on a
	// successful forced dial, so a failed fresh dial keeps forcing until the
	// service returns. History: docs/DECISIONS.md → http-fresh-dial
	forceFreshDial := false
	if req.URL.Scheme == "http" && cert.dialStale(certHostKey(req.URL)) {
		forceFreshDial = true
		req.Close = true
	}
	start := time.Now()
	resp, err := httpClient.Do(req)
	if err == nil && forceFreshDial {
		cert.stampDial(certHostKey(req.URL))
	}
	el := time.Since(start)
	// Reported RTT = final-connection-established (GotConn) -> response
	// headers. The DNS/TCP/TLS cost before connAt is the probe's own
	// connection policy (a fresh HTTPS handshake when the cert is stale),
	// not the server's responsiveness — excluding it keeps
	// HTTP and HTTPS sensor latencies comparable. No conn established ->
	// GotConn never fired -> the full elapsed is the honest number.
	rtt := el
	mu.Lock()
	if !connAt.IsZero() {
		rtt = time.Since(connAt)
	}
	ip := resolved
	mu.Unlock()
	if err != nil {
		// A transport-level failure: timeout, connection refused, DNS, or
		// a TLS handshake aborted by probeDialTLS's verify (a cert that is
		// neither system-trusted nor a valid self-signed match for this
		// hop's host). Verification runs during the handshake, so a bad
		// cert is a dial error here — no request bytes were written.
		// certNotAfterFromErr extracts the failing leaf's expiry from the
		// typed certVerifyError so the card still shows it.
		return httpProbeResult{Elapsed: rtt, Lost: true, IP: ip, CertExpiry: certNotAfterFromErr(err), Err: err}
	}

	// Capture the server's presented certs and their expiry for the
	// card's note, then close the body. We only need the status line and
	// the cert. Draining (capped) before close lets the transport REUSE a
	// keep-alive connection — but only when that connection will actually
	// be kept. probeHTTP sets req.Close only when the cert is stale
	// (> cert.freshness), and net/http builds each redirect hop as a fresh
	// request with Close = false, so the final
	// hop's resp.Request.Close is the exact "will this conn be discarded"
	// signal: drain only when it is false. Skipping the drain on a conn
	// that is closed anyway saves up to drainBodyCap of download on every
	// probe of a heavy HTTPS UI (Proxmox, Nextcloud). The cert itself was
	// already verified per-handshake in probeDialTLS (every hop, not just
	// the final one).
	var presented []*x509.Certificate
	var certExp *time.Time
	if resp.TLS != nil {
		presented = resp.TLS.PeerCertificates
	}
	if len(presented) > 0 {
		na := presented[0].NotAfter
		certExp = &na
		// Record the cert read ONLY when the FIRST hop was https AND its
		// connection was freshly dialed. The freshness key is the
		// ORIGINAL target's (req.URL, before redirects — the same key
		// probeHTTP reads above, so the map stays bounded by the sensor
		// count), and a later hop's dial says nothing about it: under the
		// old last-hop-wins gate every cross-host https redirect forced a
		// fresh FINAL hop (CheckRedirect sets req.Close on every https
		// hop), refreshed readTimes[orig] every tick, and hop 0's pooled
		// TLS conn was reused indefinitely — hop 0's cert was never
		// re-verified while the gate stayed permanently fresh. An http
		// first hop would key a dead "http://..." entry the gate never
		// reads (the lookup above only runs for https targets). The
		// recorded expiry is the FIRST hop's leaf, so the renewal-eviction
		// comparison below tracks the cert the pooled hop-0 conn was
		// handshaken against, not a redirect target's.
		//
		// A keep-alive REUSE of hop 0 must NOT advance the timestamp: it
		// reports the pooled conn's ORIGINAL handshake cert, so refreshing
		// on every successful probe would defeat the freshness gate for
		// any sensor polling faster than cert.freshness (see the
		// cert.readTimes doc).
		//
		// Track the leaf's expiry (notAfter) this probe saw. A genuine
		// renewal presents a cert whose expiry is LATER than the last
		// one seen; a load balancer / CDN serving different certs from
		// different nodes presents certs of the SAME (or non-increasing)
		// expiry. Comparing expiries — not the serial|expiry fingerprint
		// the code used to keep — is what keeps the latter from flipping
		// on every 10-min forced handshake.
		mu.Lock()
		writeCert := firstHopSeen && !firstHopReused &&
			strings.EqualFold(req.URL.Scheme, "https") && !firstHopCertNA.IsZero()
		mu.Unlock()
		if writeCert {
			hostKey := certHostKey(req.URL)
			cert.mu.Lock()
			now := time.Now()
			cert.readTimes[hostKey] = now
			prevNA, havePrev := cert.notAfter[hostKey]
			cert.notAfter[hostKey] = firstHopCertNA
			// evict the whole idle pool on ANY expiry change (not just a
			// later one): the pool holds the conn handshaken against the
			// PREVIOUS cert, which must not be reused after a replacement —
			// including replacing a long-lived cert with a shorter-lived one
			// (earlier expiry), which na.After(prevNA) misses. A multi-cert
			// host rotates serials at the SAME expiry and stays quiet. The
			// decision is made under cert.mu; the pool is closed OUTSIDE it
			// (CloseIdleConnections can block and must not hold the global
			// cert lock).
			evict := havePrev && !firstHopCertNA.Equal(prevNA)
			// Prune at most once per cert.freshness window: a full map
			// scan under the global lock on every HTTPS probe is O(N)
			// per probe at fleet scale, and stale entries are
			// indistinguishable from absent to the only reader.
			if now.Sub(cert.lastPrune) > cert.freshness {
				cert.lastPrune = now
				for k, v := range cert.readTimes {
					if now.Sub(v) > cert.freshness {
						delete(cert.readTimes, k)
						delete(cert.notAfter, k)
					}
				}
			}
			cert.mu.Unlock()
			if evict {
				probeTransport.CloseIdleConnections()
			}
		}
	}
	// Opportunistic keep-alive drain, bounded two ways: a body larger
	// than the cap can never reach EOF within it — the +1 read observes
	// EOF for an exact-cap body while still bounding an over-cap body.
	// A streaming/slow-drip body must not pin the probe loop for the
	// remaining timeout just to attempt reuse, so the drain carries a
	// short hard bound. History:
	// docs/DECISIONS.md -> m-batch-20261214-m8-bounded-body-drain,
	// docs/DECISIONS.md → n3-protocol-parsing-edges.
	//
	// When the sensor carries body checks the read is CAPTURED instead
	// of discarded — up to drainBodyCap+1 bytes, and regardless of
	// resp.Request.Close / ContentLength: the checks need the first
	// drainBodyCap bytes of the final body, so an over-cap or closing
	// response is still sampled (a needle past the cap is invisible to
	// the check — by design, not by accident). The capture carries the
	// probe's configured ctx timeout instead of the 250 ms drain bound,
	// and a read failure fails the probe rather than judging a truncated
	// sample.
	var bodySample []byte
	var bodyErr error
	if checks.wantsBody() {
		bodySample, bodyErr = io.ReadAll(io.LimitReader(resp.Body, drainBodyCap+1))
	} else if (resp.Request == nil || !resp.Request.Close) && resp.ContentLength <= drainBodyCap {
		// Abort via the request context's cancel — net/http's
		// concurrency-safe body-cancel path — NOT a concurrent
		// resp.Body.Close(): a compressed body is a *gzip.Reader (no
		// internal mutex), and Close racing a blocked Read is a data
		// race (and a panic risk). DisableCompression on the transport
		// removes the wrapper for probes; this bound covers the
		// slow-drip case without touching the body from two goroutines.
		// History: docs/DECISIONS.md -> m7-probe-no-gzip.
		bound := time.AfterFunc(250*time.Millisecond, cancel)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainBodyCap+1))
		bound.Stop()
	}
	resp.Body.Close()

	// CheckRedirect's pre-dial downgrade refusal: the 3xx response is the
	// terminal one (ErrUseLastResponse), the cleartext hop was never sent,
	// and the loss is named with its status + presented cert intact.
	if p, _ := ctx.Value(pinsKey{}).(*redirectPins); p != nil {
		p.mu.Lock()
		downgrade := p.downgrade
		p.mu.Unlock()
		if downgrade {
			code := resp.StatusCode
			return httpProbeResult{
				Elapsed:    rtt,
				Lost:       true,
				Status:     &code,
				IP:         ip,
				CertExpiry: certExp,
				Err:        errHTTPSDowngrade,
			}
		}
	}

	// A redirect chain that ENDS on plain HTTP after the configured target
	// was HTTPS is a loss: the TLS endpoint is what
	// we configured to watch, and a 301 to the http URL is exactly what
	// many servers emit when their cert is broken ("use the http version").
	// Following it and reading the http hop's 2xx would report UP while the
	// configured HTTPS endpoint is dead — the cert problem masked. The 2xx
	// belongs to the redirect target, not to the endpoint
	// under watch. The PRIMARY gate is CheckRedirect (pre-dial — the
	// cleartext hop is never sent); this check is the backstop for any
	// path that lets an http hop complete.
	if origScheme == "https" && resp.Request != nil &&
		strings.EqualFold(resp.Request.URL.Scheme, "http") {
		code := resp.StatusCode
		return httpProbeResult{
			Elapsed:    rtt,
			Lost:       true,
			Status:     &code,
			IP:         ip,
			CertExpiry: certExp,
			Err:        errHTTPSDowngrade,
		}
	}

	code := resp.StatusCode
	statusUp := httpStatusUp(code, checks.ExpectedStatuses)
	up := statusUp
	if up && checks.wantsBody() && bodyErr != nil {
		// A failed body read fails the probe: judging the checks on a
		// truncated sample read false-UP for body_not_contains (the
		// forbidden string may have followed the failure point) and
		// false-DOWN for body_contains.
		return httpProbeResult{
			Elapsed:    rtt,
			Lost:       true,
			Status:     &code,
			IP:         ip,
			CertExpiry: certExp,
			Err:        fmt.Errorf("body read: %w", bodyErr),
		}
	}
	if up && checks.wantsBody() {
		up = httpBodyChecksPass(bodySample, checks)
	}
	var probeErr error
	if !up {
		// Name the failure: a status miss and a body-check miss look
		// identical (Lost, no Err) to the card otherwise.
		if !statusUp {
			if len(checks.ExpectedStatuses) > 0 {
				probeErr = fmt.Errorf("HTTP %d not in expected statuses", code)
			} else {
				probeErr = fmt.Errorf("HTTP %d (expected 2xx)", code)
			}
		} else {
			probeErr = errors.New("body check failed")
		}
	}
	return httpProbeResult{
		Elapsed:    rtt,
		Lost:       !up,
		Status:     &code,
		IP:         ip,
		CertExpiry: certExp,
		Err:        probeErr,
	}
}

// httpStatusUp judges the final status against the sensor's allowlist.
// Empty allowlist = the default final-2xx rule. A stored allowlist that
// fails to parse (save-time validation should prevent it; a hand-edited
// DB row is the only source) judges NOTHING up — a corrupt check must
// fail the probe, never silently revert to 2xx.
// History: docs/DECISIONS.md → http-status-content-checks.
func httpStatusUp(code int, expectedStatuses string) bool {
	allow, err := parseExpectedStatuses(expectedStatuses)
	if err != nil {
		return false
	}
	if len(allow) == 0 {
		return code >= 200 && code <= 299
	}
	for _, n := range allow {
		if n == code {
			return true
		}
	}
	return false
}

// httpBodyChecksPass evaluates the case-insensitive substring checks
// against the captured first-drainBodyCap bytes of the body. A missing
// body_contains or a present body_not_contains fails the probe.
func httpBodyChecksPass(body []byte, checks httpChecks) bool {
	lower := strings.ToLower(string(body))
	if checks.BodyContains != "" && !strings.Contains(lower, strings.ToLower(checks.BodyContains)) {
		return false
	}
	if checks.BodyNotContains != "" && strings.Contains(lower, strings.ToLower(checks.BodyNotContains)) {
		return false
	}
	return true
}

// certNotAfterFromErr walks a failed handshake's error chain for the
// server's leaf certificate and returns its NotAfter, or nil. Covers the
// shapes probe failures surface: certVerifyError (our own policy, now the
// normal verify-failure path — probeDialTLS rejects during the handshake),
// tls.CertificateVerificationError carrying the full unverified chain
// (leaf first), and x509.UnknownAuthorityError carrying only the leaf.
// Plain transport errors (timeout, refused) return nil.
func certNotAfterFromErr(err error) *time.Time {
	var cvErr *certVerifyError
	if errors.As(err, &cvErr) && cvErr.leaf != nil {
		na := cvErr.leaf.NotAfter
		return &na
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) && len(certErr.UnverifiedCertificates) > 0 {
		na := certErr.UnverifiedCertificates[0].NotAfter
		return &na
	}
	var unknown *x509.UnknownAuthorityError
	if errors.As(err, &unknown) && unknown.Cert != nil {
		na := unknown.Cert.NotAfter
		return &na
	}
	return nil
}

// strictPort validates a port literal: 1-5 ASCII digits, 1..65535, no
// leading zero ("0080" is rejected even though strconv.Atoi would read it
// as 80), no sign or other punctuation ("+80" rejected). The same rules
// apply to the URL port and the host:port TCP target.
func strictPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	if s[0] == '0' && len(s) > 1 {
		return false // "0" and every "00xx" form
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return false
		}
	}
	return n >= 1
}

// validURL reports whether t is a usable HTTP/HTTPS target: an absolute URL
// with an http(s) scheme and a dotted, bracketed, port-carrying, or bare
// single-label host. The single-label stance matches validTarget for ICMP
// "nas" resolves on most home LANs via
// the resolver's search domain, and the probe's deadline-bounded resolver
// makes an unresolvable name a loss row, not a wedged tick. The port
// override below predates that change and stays.
func validURL(t string) bool {
	// Length bound (same as validTarget): the URL
	// target is echoed on every poll and into every alert body. 2048 is
	// the de-facto practical URL ceiling; the hostname inside is bounded
	// at 253 by the FQDN check below.
	if t == "" || len(t) > 2048 {
		return false
	}
	u, err := url.Parse(t)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	// An EXPLICIT port must pass the shared strict port check (the URL
	// parser's own error message is not a save-time gate — net/http will
	// happily dial a URL with a syntactically-valid-but-out-of-range port,
	// and a malformed one is a loss row waiting to happen).
	if portStr := u.Port(); portStr != "" && !strictPort(portStr) {
		return false
	}
	host := u.Hostname() // strips the port, keeps IPv6 brackets off
	if host == "" || len(host) > 253 {
		return false
	}
	// A bracketed IPv6 literal must be a valid IP literal, not a garbage
	// string that happens to contain a colon. A ZONE is refused too:
	// url.Parse decodes %25 to %, and netip parses "fe80::1%eth0" with
	// Zone()="eth0" — but a probe dial has no link scope to resolve a
	// zone in (the same stance the webhook validator takes).
	if strings.Contains(host, ":") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.IsValid() || ip.Zone() != "" {
			return false
		}
		return true
	}
	// IPv4 / dotted / bare single-label hostname: the same rules the
	// ICMP/TCP target validator applies (validTarget), not a bespoke
	// single-label-vs-dotted split. This rejects "http://.", "http://host:notaport"
	// (url.Parse actually errors, but a bespoke path must not rely on it),
	// and out-of-range octets like "999.999.999.999".
	return validTarget(host)
}
