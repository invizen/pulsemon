package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Google Chat webhook delivery lives on ProbeWorker (probe.go, sendAlert /
// postCard) — one code path for state-transition alerts. This file holds the
// shared outbound client and destination validation (SSRF hardening).

// webhookDialer is the TCP dialer seam (tcpDialer — see http.go) used by
// both checked dial paths below. Production value is the default dialer;
// tests inject a fake to exercise the cleartext SUCCESS path, which a real
// dial can never reach through the SSRF guard (loopback is refused,
// TEST-NET never connects) — that blind spot is exactly how the
// cancelled-context dial stayed green.
var webhookDialer tcpDialer = &net.Dialer{KeepAlive: 30 * time.Second}

type ipResolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// systemIPResolver reads net.DefaultResolver AT CALL TIME, so tests that
// swap the global fake-DNS resolver (startFakeDNS) keep working through
// this seam; a value captured at init would freeze the original pointer.
type systemIPResolver struct{}

func (systemIPResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

// webhookResolver is the DNS seam for the webhook SSRF checks (tests
// inject a fake resolver to exercise mixed-record and rebind shapes
// deterministically). Production value is the system resolver.
var webhookResolver ipResolver = systemIPResolver{}

// webhookLookupTimeout bounds every webhook/SMTP-side DNS lookup (dial-time
// and save-time). A var so tests can shorten it.
var webhookLookupTimeout = 5 * time.Second

// maxWebhookURLLen caps a webhook URL.
const maxWebhookURLLen = 2048

// dialIPsSliced dials the already-CHECKED ips in order, slicing the
// remaining deadline across the remaining addresses (mirroring the
// stdlib net.partialDeadline shape).
//
// The old shape passed the FULL parent ctx to every IP: a blackholed
// ips[0] (broken IPv6 route on a dual-stack host) consumed the entire
// 10s/15s budget, and the healthy ips[1] was dialed with an
// already-expired context — DialContext checks ctx.Err() first, so no
// SYN ever left for the address that would have worked, and all three
// alert retries failed. Each attempt now gets remaining/(attempts
// left), with a 1s floor (clamped to the remaining budget), a 3s cap, and
// a half-budget fallback reserve for non-final attempts. The last address
// keeps the uncapped remainder so the full budget stays usable on the final
// chance. Only the first eight checked addresses are tried. A single IP
// — or a ctx with no deadline — dials on the parent ctx unchanged.
//
// Pinning contract untouched: callers blocklist-CHECK every ip BEFORE
// calling this (checkWebhookIP, plus the cleartext privacy gate), and
// only checked addresses are ever dialed — the DNS-rebinding defense
// does not depend on the deadline shape.
// History: docs/DECISIONS.md → m13-dial-deadline-slicing, m15-webhook-dial-budget-bounds
func dialIPsSliced(ctx context.Context, network, port string, ips []net.IP) (net.Conn, error) {
	return dialIPsSlicedWith(ctx, webhookDialer, network, port, ips)
}

const (
	webhookMaxDialIPs   = 8
	webhookMinDialSlice = time.Second
	webhookMaxDialSlice = 3 * time.Second
)

// dialAttemptSlice returns one attempt's share of a positive remaining budget.
// Non-final attempts have a 1s floor and 3s cap, and reserve at least half the
// remaining budget for fallback; the final attempt keeps the remainder. The
// floor never extends beyond rem.
// History: docs/DECISIONS.md -> m15-webhook-dial-budget-bounds.
func dialAttemptSlice(rem time.Duration, remaining, index int) time.Duration {
	slice := rem / time.Duration(remaining-index)
	if slice < webhookMinDialSlice {
		slice = webhookMinDialSlice
	}
	if slice > rem {
		slice = rem
	}
	if index < remaining-1 {
		// A blackholed early address must not consume the fallback's budget.
		if slice > rem/2 {
			slice = rem / 2
		}
		if slice > webhookMaxDialSlice {
			slice = webhookMaxDialSlice
		}
	}
	return slice
}

// dialIPsSlicedWith is dialIPsSliced over an explicit dialer: the probe
// client's pinned redirect hops reuse the same slicing with the
// probeDialer seam instead of the webhook one.
func dialIPsSlicedWith(ctx context.Context, dialer tcpDialer, network, port string, ips []net.IP) (net.Conn, error) {
	// A resolver can return hundreds of records; only the first eight checked
	// addresses are candidates. History: docs/DECISIONS.md -> m15-webhook-dial-budget-bounds.
	if len(ips) > webhookMaxDialIPs {
		ips = ips[:webhookMaxDialIPs]
	}
	var lastErr error
	for i, ip := range ips {
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(ips) > 1 {
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem > 0 {
					slice := dialAttemptSlice(rem, len(ips), i)
					attemptCtx, cancel = context.WithTimeout(ctx, slice)
				}
			}
		}
		conn, err := dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// dialCheckedCleartext is the http-scheme dialer. On top of dialChecked it
// refuses every non-private address: a host that was allowed http:// only
// because it resolved PRIVATE must never be dialed in cleartext at a
// PUBLIC address (mixed A records, or DNS rebinding between the validation
// resolution and this one).
func dialCheckedCleartext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	// The 5s bound covers the LOOKUP only: the old
	// code shadowed ctx with this child, cancelled it, then handed the dead
	// child to DialContext — DialContext checks ctx.Err() first, so every
	// cleartext delivery failed with "context canceled" before a SYN left
	// the box. The dial runs on the transport-provided parent ctx.
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip} // literal — no DNS (parity with dialChecked)
	} else {
		lookCtx, cancel := context.WithTimeout(ctx, webhookLookupTimeout)
		ips, err = webhookResolver.LookupIP(lookCtx, "ip", host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP address for host %q", host)
	}
	for _, ip := range ips {
		if err := checkWebhookIP(ip, host); err != nil {
			return nil, err
		}
		if !isPrivateOrAllowedCGNAT(ip) {
			return nil, fmt.Errorf("cleartext http:// webhook target %q resolved to a public address (%s); use https://", host, ip)
		}
	}
	return dialIPsSliced(ctx, network, port, ips)
}

// dialChecked resolves host (or parses a literal IP), enforces the webhook
// blocklist on every resolved address, and then dials one of the CHECKED
// IPs directly. Checking and then letting the dialer re-resolve the
// hostname would leave a (tiny) window for a rebinding domain to return a
// different, forbidden IP; pinning the dial to the checked address closes
// it. For TLS the transport still performs the handshake with the original
// host as SNI/ServerName, so certificates and HSTS behave normally.
func dialChecked(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		// same 5s lookup bound as dialCheckedCleartext/validateWebhookURL
		// (the dial itself stays on the transport ctx).
		lookCtx, cancel := context.WithTimeout(ctx, webhookLookupTimeout)
		ips, err = webhookResolver.LookupIP(lookCtx, "ip", host)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	// An empty (but successful) resolver result must be an ERROR, not a
	// (nil, nil) return: both callers then dereference the conn (smtp.go's
	// conn.SetDeadline, net/http inside the transport) and panic. A
	// poisoned/empty resolver answer is a delivery failure, full stop.
	// dialCheckedCleartext carries the same guard.
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP address for host %q", host)
	}
	for _, ip := range ips {
		if err := checkWebhookIP(ip, host); err != nil {
			return nil, err
		}
	}
	// Fall through the checked addresses in order so a blackholed first
	// IP still yields working delivery — dialIPsSliced slices the
	// remaining deadline per attempt, because the old full-ctx loop let
	// the first blackhole consume the whole budget and the healthy
	// secondary IP was dialed with an already-expired context.
	return dialIPsSliced(ctx, network, port, ips)
}

// webhookTransport is a Clone of http.DefaultTransport so it inherits sane
// idle-lifecycle limits (IdleConnTimeout 90s, MaxIdleConns 100,
// TLSHandshakeTimeout 10s) — a bare &http.Transport{}
// leaves those at 0 (unbounded idle conns, no handshake timeout). Three
// overrides preserve the security contract:
//   - Proxy: nil — DefaultTransport uses ProxyFromEnvironment; webhook egress
//     must never route through an ambient proxy (SSRF pivot).
//   - DialContext: dialChecked — used for the TCP connect on BOTH http and
//     https, then the transport performs the TLS handshake itself (default
//     TLSClientConfig, ServerName = the URL host) — so SNI and certificate
//     verification behave normally while the connected IP is still the one
//     dialChecked verified against the blocklist. (Setting DialTLSContext
//     instead would make the transport assume the returned conn is already
//     past the handshake and skip TLSClientConfig entirely — wrong.)
//   - MaxConnsPerHost: 8 — DefaultTransport leaves this at 0 (unlimited
//     ACTIVE dials). A mass-recovery fan-out (N sensors × providers) must
//     not open thousands of parallel TLS handshakes to one endpoint and
//     slam its rate limit (Discord ~5 req/2s, Telegram ~1 msg/s); excess
//     requests queue in the transport instead of dialing.
var webhookTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = dialChecked
	t.MaxConnsPerHost = 8
	// MaxIdleConnsPerHost 2 (DefaultTransport) would discard 6 of the 8 conns
	// a mass-recovery fan-out opens; match the active cap so idle conns are
	// reused instead of re-handshaking on the next burst.
	t.MaxIdleConnsPerHost = 8
	return t
}()

// webhookClient is the ONLY client used for alert delivery. Three deliberate
// hardening choices:
//
//  1. No redirects. The default http.Client follows 302s, which is an SSRF
//     pivot: the save-time check requires https://, but a public URL that
//     redirects to http://169.254.169.254/ (cloud metadata) or an internal
//     admin console would get pulsemon's egress for free. Real webhook
//     endpoints (Google Chat, ntfy, …) don't redirect — a redirect is
//     reported to the caller instead of followed.
//  2. 10s timeout. The default client has none; a hung endpoint would
//     block the alert path indefinitely.
//  3. Dial-time IP check (DNS-rebinding defense). validateWebhookURL runs
//     at save time; the default transport resolves the host AGAIN at dial
//     time. A rebinding domain — allowed IP at save time, 127.0.0.1 /
//     169.254.169.254 a second later — would slip past the save-time
//     blocklist. webhookTransport enforces the blocklist at dial time AND
//     connects to the very IP it checked (dialChecked), so the connection
//     cannot land on an address the check never saw — not even one that
//     flips between two lookups microseconds apart.
var webhookClient = &http.Client{
	Timeout:   10 * time.Second,
	Transport: webhookTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// webhookClientCleartext serves http:// webhook URLs so the strict
// all-private dial rule (dialCheckedCleartext) applies to every cleartext
// delivery without touching https. Redirects stay off
// on both clients.
var webhookClientCleartext = &http.Client{
	Timeout: 10 * time.Second,
	Transport: func() *http.Transport {
		t := webhookTransport.Clone()
		t.DialContext = dialCheckedCleartext
		return t
	}(),
	CheckRedirect: webhookClient.CheckRedirect,
}

// webhookClientFor picks the delivery client by URL scheme.
func webhookClientFor(u *url.URL) *http.Client {
	if u.Scheme == "http" {
		return webhookClientCleartext
	}
	return webhookClient
}

// validateWebhookURLNoDNS runs validateWebhookURL's checks WITHOUT the DNS
// resolution pass: URL shape, scheme, IP-literal
// blocklist, mDNS-suffix rejection. It returns the host and scheme so the
// DNS variant can reuse them without re-parsing. The IN-TRANSACTION save
// path uses this: a 5-second DNS lookup must never run while holding the
// SQLite write lock (it stalls every concurrent probe INSERT). The
// pre-transaction validation pass runs the full with-DNS variant, so an
// unresolvable URL is still rejected before any write begins.
func validateWebhookURLNoDNS(raw string) (string, string, error) {
	// bound the stored/dialed URL (the alert body renders it, and
	// every delivery re-parses it).
	if len(raw) > maxWebhookURLLen {
		return "", "", fmt.Errorf("URL too long (max %d bytes)", maxWebhookURLLen)
	}
	// A fragment (#…) is never delivered to a webhook server, and the two
	// parsers disagree about it: delivery (http.NewRequestWithContext) uses
	// url.Parse, which splits '#' off BEFORE reading the authority, while
	// url.ParseRequestURI does not — so one string can parse as different
	// hosts at save time vs delivery time (an SSRF differential). Refuse
	// fragments outright and parse with url.Parse so save-time and
	// delivery-time agree on the host. History: docs/DECISIONS.md ->
	// c3-webhook-parser-differential.
	if strings.Contains(raw, "#") {
		return "", "", errors.New("webhook URL must not contain a fragment (#)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "", "", errors.New("not a valid URL")
	}
	// strictPort — url.Parse accepts any digit run, so:0 and:99999
	// saved cleanly and then failed every delivery. Atoi is NOT the
	// grammar gate: it reads "0080" as 80, so the check must be
	// strictPort (1-5 digits, 1..65535, no leading zero, no sign) —
	// the same rule every other port-bearing input (http.go, dns.go,
	// tcp.go, sensor_spec.go) already enforces. History:
	// docs/DECISIONS.md -> webhook-port-strictport-drift
	if p := u.Port(); p != "" {
		if !strictPort(p) {
			return "", "", fmt.Errorf("port %q out of range (1-65535)", p)
		}
	}
	host := u.Hostname()
	if host == "" {
		return "", "", errors.New("must include a host")
	}
	// Zone identifiers: a '%' in the host is a percent-encoded IPv6
	// zone id ([fe80::1%eth0] → host "fe80::1%eth0"). It is never a valid
	// webhook target (no link scope in a webhook dial), and letting it fall
	// through to DNS would die with a misleading "cannot resolve" — refuse
	// it here with the accurate reason. No legitimate hostname contains '%'.
	if strings.Contains(host, "%") {
		return "", "", fmt.Errorf("host %q contains a zone identifier; not a valid webhook target", host)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", "", errors.New("must be an http:// or https:// URL")
	}
	// A literal IP is judged against the blocklist FIRST, for every scheme.
	// This is where loopback / link-local / unspecified / multicast are
	// rejected with an accurate "blocked address" reason — up front, so a
	// blocked literal over http is never misreported as "not RFC1918".
	// RFC1918 / ULA literals pass the blocklist and are then gated by
	// scheme: https anywhere, http only when private.
	if ip := net.ParseIP(host); ip != nil {
		if err := checkWebhookIP(ip, host); err != nil {
			return "", "", err
		}
		if u.Scheme == "http" && !isPrivateOrAllowedCGNAT(ip) {
			return "", "", fmt.Errorf("must be an https:// URL unless %q is a private RFC1918/ULA host (or CGNAT under PULSEMON_ALLOW_CGNAT)", host)
		}
		return host, u.Scheme, nil
	}
	// Hostname path. Reject mDNS / dev domains that commonly resolve to
	// loopback or LAN addresses. This is NOT redundant with the blocklist:
	// a .local name that mDNS-resolves to a private RFC1918 address PASSES
	// checkWebhookIP (RFC1918 is allowed), so the suffix check is the only
	// thing that keeps those out of the http-relay path. Trailing dots
	// (FQDN form) are stripped BEFORE the suffix checks: "printer.local."
	// and "localhost." would otherwise slip past the .local suffix test
	// and the localhost equality, and DNS treats the dotted form as the
	// same name — a pure save-time filter bypass.
	lower := strings.TrimRight(strings.ToLower(host), ".")
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") {
		return "", "", fmt.Errorf("host %q cannot be used for alerts", host)
	}
	return host, u.Scheme, nil
}

// validateWebhookURL rejects webhook destinations that cannot be legitimate
// alert endpoints. Blocklist: loopback, link-local (covers the 169.254.0.0/16
// cloud-metadata range), unspecified, multicast. RFC1918 (10/8, 172.16/12,
// 192.168/16) and ULA (fc00::/7) are deliberately ALLOWED — a homelab may
// legitimately point at an internal relay (self-hosted ntfy, chat bridge),
// and an attacker on the same LAN can already reach those hosts directly, so
// blocking them buys nothing.
//
// Scheme: https:// anywhere; http:// ONLY when the host itself is (or
// resolves to) such a private address — internal relays commonly run plain
// HTTP with no local TLS certs. Public destinations must use https, because
// an attacker on the LAN who could see a public IP's cleartext can already
// intercept the alert anyway.
//
// Host forms: u.Hostname() already strips brackets and the port, so a
// bracketed IPv6 host ([::1], [fe80::1], [::ffff:127.0.0.1]) lands here as a
// bare address that net.ParseIP understands directly — no separate bracket
// handling is needed. Zone identifiers ([fe80::1%eth0], percent-encoded as
// %25eth0 in the URL) SURVIVE url.Parse and net.ParseIP rejects them, so
// they are refused explicitly (a webhook dial has no link scope; a zone'd
// literal is never a valid alert destination).
func validateWebhookURL(ctx context.Context, raw string) error {
	host, scheme, err := validateWebhookURLNoDNS(raw)
	if err != nil {
		return err
	}
	if net.ParseIP(host) != nil {
		return nil // IP literal: fully judged by the NoDNS pass.
	}
	// Resolve ONCE and reuse the answers for both the private-check (http
	// relaxation) and the blocklist pass — resolving twice
	// (httpAllowsPrivate + LookupIP) would double DNS and let the two
	// answers disagree across a round-robin/rebind boundary. Bounded at 5s
	// AND derived from the CALLER's context: a bare net.LookupIP has no
	// deadline, a hung resolver stalled the caller indefinitely, and a
	// settings PUT whose client left must not pin the resolver for the
	// full cap.
	lctx, cancel := context.WithTimeout(ctx, webhookLookupTimeout)
	defer cancel()
	ips, err := webhookResolver.LookupIP(lctx, "ip", host)
	if err != nil {
		if scheme == "http" {
			// An http host whose privacy
			// cannot be established is refused the same as a public one.
			return fmt.Errorf("must be an https:// URL unless %q is a private RFC1918/ULA host (or CGNAT under PULSEMON_ALLOW_CGNAT)", host)
		}
		return fmt.Errorf("cannot resolve host %q: %v", host, err)
	}
	// a resolver that returns no answers (no error) must be refused,
	// matching dial-time — an empty answer set would save clean but never
	// deliver.
	if len(ips) == 0 {
		return fmt.Errorf("cannot resolve host %q: no IP addresses", host)
	}
	// the blocklist runs BEFORE the plaintext gate. On the old order a
	// blocked address over http answered "must be an https:// URL ..." —
	// actionable advice for a target that is refused outright — while the
	// accurate "blocked address" reason stayed hidden behind it. The
	// IP-literal path (validateWebhookURLNoDNS) always judged the
	// blocklist first; now both paths agree. One resolution feeds both
	// passes (see above) — the order of the passes is all that changed.
	// History: docs/DECISIONS.md → m5-metadata-hardblock-gate-order
	for _, ip := range ips {
		if err := checkWebhookIP(ip, host); err != nil {
			return err
		}
	}
	if scheme == "http" {
		// ALL answers must be private — the SAME rule
		// dialCheckedCleartext enforces at dial time. The old any-private
		// gate accepted a host with mixed A records (one private, one
		// public) at save time that then failed EVERY delivery with
		// "resolved to a public address": a URL that saved clean but could
		// never deliver. Save-time and dial-time gates must agree.
		for _, ip := range ips {
			if !isPrivateOrAllowedCGNAT(ip) {
				return fmt.Errorf("must be an https:// URL unless %q is a private RFC1918/ULA host (or CGNAT under PULSEMON_ALLOW_CGNAT)", host)
			}
		}
	}
	return nil
}

// httpAllowsPrivate was the pre-consolidation double-resolve helper (DNS
// query #2 at save time, whose answer could disagree with the blocklist
// pass). validateWebhookURL now resolves once and judges the same answers;
// the helper is gone.

// blockedRange is one entry of the list. cgnat marks 100.64.0.0/10, the
// one entry an operator can opt out of (allowCGNAT / PULSEMON_ALLOW_CGNAT).
type blockedRange struct {
	cidr  *net.IPNet
	cgnat bool
}

// blockedSubnets are address ranges a webhook must NEVER target. None are
// covered by net.IP.IsPrivate() (RFC1918 + ULA only), so each needs an
// explicit check:
//
//   - 0.0.0.0/8 — on Linux the whole block routes to the local table, so
//     net.IP.IsUnspecified() alone leaves http://0.1.2.3 reaching local
//     services.
//   - 198.18.0.0/15 (RFC 2544) — IETF test range; never a destination.
//   - 100.64.0.0/10 (RFC 6598) — Carrier-Grade NAT. On a plain LAN this
//     is the ISP's carrier range, not the user's LAN: a self-hosted relay
//     reachable from the homelab sits in RFC1918 (still allowed), so
//     blocking CGNAT is defense-in-depth. EXCEPTION: a Tailscale/
//     Headscale tailnet assigns EVERY node an address in exactly this
//     range, so PULSEMON_ALLOW_CGNAT=1 skips this entry only
//     (allowCGNAT); 169.254/16 (cloud metadata) and the rest stay hard.
//   - 64:ff9b::/96 (RFC 6052) — NAT64 well-known prefix: an IPv6 literal
//     that TUNNELS an IPv4 destination (64:ff9b::7f00:1 == 127.0.0.1).
//   - 2002::/16 (RFC 3056) — 6to4: an IPv4 destination embedded in bits
//     16-47 (2002:7f00:0001:: == 127.0.0.1).
//   - 2001::/32 (RFC 4380) — Teredo: the same tunneling trick one level
//     deeper — the server keeps the client's mapped IPv4 in the INVITED
//     peer field, so a Teredo literal can relay toward an internal
//     address.
//   - 240.0.0.0/4 — Class E (reserved) through 255.255.255.255 (limited
//     broadcast lands in this block). Never a valid destination.
//
// hard entries — never cgnat-flagged, so PULSEMON_ALLOW_CGNAT must
// not reach them:
//   - 100.100.100.200/32 — Alibaba Cloud instance metadata service. It
//     sits INSIDE 100.64.0.0/10, which the opt-out exempts for tailnets:
//     without a hard entry of its own the metadata service would ride
//     the Tailscale allowance straight into an alert delivery.
//   - fd00:ec2::254/128 — AWS EC2 IPv6 instance metadata service. It
//     sits inside the deliberately-allowed ULA fc00::/7: the ULA
//     allowance stands for LAN relays, the metadata address itself never.
//   - 64:ff9b:1::/48 (RFC 8215) — local-use NAT64. Its embedded IPv4
//     sits in a placement embeddedIPv4 does not decode (it knows only
//     the ::a.b.c.d and ::ffff:0:a.b.c.d layouts), so the 64:ff9b::/96
//     entry above does NOT cover it — the prefix itself must be blocked.
//   - fec0::/10 (RFC 3513) — deprecated site-local. Not loopback,
//     link-local, or ULA in Go's view, and dead address space: never a
//     legitimate webhook or SMTP target.
//
// History: docs/DECISIONS.md → m5-metadata-hardblock-gate-order
//
// RFC1918 (10/8, 172.16/12, 192.168/16) and ULA (fc00::/7) are
// deliberately NOT here: the design allows them so a LAN relay works.
var blockedSubnets = []blockedRange{
	{cidr: mustCIDR("0.0.0.0/8")},
	{cidr: mustCIDR("198.18.0.0/15")},
	{cidr: mustCIDR("100.64.0.0/10"), cgnat: true},
	{cidr: mustCIDR("100.100.100.200/32")}, // Alibaba IMDS — inside the CGNAT range; HARD even under the opt-out
	{cidr: mustCIDR("fd00:ec2::254/128")},  // AWS EC2 IPv6 IMDS — inside the allowed ULA; HARD
	{cidr: mustCIDR("64:ff9b::/96")},
	{cidr: mustCIDR("64:ff9b:1::/48")}, // RFC 8215 local-use NAT64 — embeddedIPv4 never decodes its IPv4
	{cidr: mustCIDR("2002::/16")},      // 6to4
	{cidr: mustCIDR("2001::/32")},      // Teredo (RFC 4380) — was labeled but never blocked
	{cidr: mustCIDR("fec0::/10")},      // deprecated site-local (RFC 3513)
	{cidr: mustCIDR("240.0.0.0/4")},
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("pulsemon: bad hardcoded CIDR " + s + ": " + err.Error())
	}
	return n
}

// allowCGNAT reports whether the operator opted out of the CGNAT
// (100.64.0.0/10) block via PULSEMON_ALLOW_CGNAT. It is read once at startup — an install-time setting like
// PULSEMON_ALLOWED_HOSTS — and the only other writer is tests. When set,
// checkWebhookIP skips the CGNAT entry so webhooks, SMTP relays, and
// sensor-redirect hops can reach a Tailscale/Headscale tailnet (every
// tailnet node lives in 100.64.0.0/10). The opt-out is CGNAT-ONLY:
// 169.254/16 (cloud metadata), loopback, and every other blocked range
// stay hard.
var allowCGNAT = parseCGNATOptOut()

// parseCGNATOptOut parses PULSEMON_ALLOW_CGNAT: 1/true/yes (any case)
// enables the opt-out; anything else (including unset) keeps the block.
func parseCGNATOptOut() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("PULSEMON_ALLOW_CGNAT")))
	return v == "1" || v == "true" || v == "yes"
}

// cgnatCIDR is 100.64.0.0/10 (RFC 6598) — the one blockedSubnets entry the
// PULSEMON_ALLOW_CGNAT opt-out relaxes.
var cgnatCIDR = mustCIDR("100.64.0.0/10")

// isPrivateOrAllowedCGNAT reports whether ip is RFC1918/ULA private, or —
// under the operator's opt-out only — CGNAT (100.64.0.0/10). Every gate
// that asks "is this address private enough" (cleartext webhook save +
// dial, self-signed probe certs) must call this ONE helper: checkWebhookIP
// already relaxes the CGNAT blocklist under the opt-out, so a gate that
// asked only ip.IsPrivate() would refuse exactly the addresses the
// operator just allowed.
func isPrivateOrAllowedCGNAT(ip net.IP) bool {
	if ip.IsPrivate() {
		return true
	}
	if !allowCGNAT {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return cgnatCIDR.Contains(v4)
	}
	return false
}

func checkWebhookIP(ip net.IP, host string) error {
	// Also judge the IPv4 view of the address, so IPv4-mapped IPv6 forms
	// (::ffff:127.0.0.1, ::ffff:169.254.1.1) cannot slip past the IPv6
	// range checks.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("host %q resolves to a blocked address (%s)", host, ip)
	}
	// Reserved-for-testing (198.18/15), carrier-NAT (100.64/10 — skipped
	// under the PULSEMON_ALLOW_CGNAT opt-out, where it is the tailnet),
	// NAT64 (64:ff9b::/96), 6to4 (2002::/16), Teredo (2001::/32) and Class
	// E/broadcast (240/4) ranges: never a valid destination (see
	// blockedSubnets).
	for _, n := range blockedSubnets {
		if n.cgnat && allowCGNAT {
			continue
		}
		if n.cidr.Contains(ip) {
			return fmt.Errorf("host %q resolves to a reserved or carrier-NAT address (%s)", host, ip)
		}
	}
	// IPv4-embedded IPv6 forms. net.ParseIP
	// normalizes the dotted-quad notation (::a.b.c.d, ::ffff:0:a.b.c.d)
	// into 16-byte addresses whose IPv6 range checks (above) see only the
	// zero/ffff prefix and never the real IPv4 destination in the trailing
	// 32 bits — so ::127.0.0.1 passed every check. Judge that trailing
	// IPv4 with the full IPv4 rules (recursive call; a 4-byte IP has no
	// embedded view, so it terminates).
	if v4 := embeddedIPv4(ip); v4 != nil {
		if err := checkWebhookIP(v4, host); err != nil {
			return err
		}
	}
	return nil
}

// embeddedIPv4 returns the trailing 32 bits as an IPv4 address when the
// 16-byte address is one of the IPv4-embedded forms the dotted-quad
// notation produces, and nil for a genuine IPv6 address. The two recognized
// layouts:
//
//   - ::a.b.c.d            — leading 12 bytes zero (deprecated
//     IPv4-compatible form).
//   - ::ffff:0:a.b.c.d     — leading 8 bytes zero AND bytes 8-11 are
//     ff ff 00 00 (an IPv4-mapped form with an extra zero group; not
//     recognized by net.IP.To4).
//
// A genuine IPv6 address is left alone. The zero-prefix requirement on
// the ff ff 00 00 layout is load-bearing: it is what the :: in
// ::ffff:0:a.b.c.d expands to, and a ULA/GUA with ffff:0000 in bytes
// 8-11 and a non-zero prefix (e.g. fd12:3456::ffff:0:a9fe:1) is a
// legitimate IPv6 destination — judging its trailing 32 bits
// as IPv4 would let a trailing quad that happened to sit in a blocked IPv4
// range (169.254/16, 0/8, …) produce a false "blocked address" on a
// perfectly good literal.
func embeddedIPv4(ip net.IP) net.IP {
	if len(ip) != 16 {
		return nil
	}
	if allZero(ip[0:12]) {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	if allZero(ip[0:8]) && ip[8] == 0xff && ip[9] == 0xff && ip[10] == 0x00 && ip[11] == 0x00 {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	return nil
}

// allZero reports whether every byte of b is zero.
func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// validateSMTPHostNoDNS is validateSMTPHost without the resolution pass
// see validateWebhookURLNoDNS for why the
// in-transaction save path must not run DNS under the write lock.
func validateSMTPHostNoDNS(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("smtp host is required")
	}
	if ip := net.ParseIP(host); ip != nil {
		return checkWebhookIP(ip, host)
	}
	if !validSMTPHostname(host) {
		return fmt.Errorf("smtp host %q is not a valid hostname", host)
	}
	return nil
}

// validateSMTPHost validates the SMTP mail-server host with the same
// reserved-range rules the webhook path applies: a well-formed hostname or IP
// literal that does not land in a reserved range (loopback, link-local —
// including the 169.254.169.254 cloud-metadata address —, unspecified,
// multicast, or blockedSubnets). RFC1918/ULA are allowed, because a homelab
// mail server on the LAN is the point.
//
// Unlike validateWebhookURL there is no scheme gate (SMTP has no scheme) and
// no .local/.localhost suffix rejection: an mDNS-named LAN relay (mail.local)
// is a legitimate SMTP target, and the reserved-range check on the resolved
// answers is what keeps loopback/metadata out. Hostnames are resolved and
// every answer is checked, closing the save-time DNS-rebinding hole the
// webhook path closes.
func validateSMTPHost(ctx context.Context, host string) error {
	// Trim ONCE up front: the NoDNS pass once trimmed
	// its own copy, so a row stored as " mail.lan " passed the shape
	// check and then died as cannot resolve smtp host " mail.lan " —
	// the resolver must see the same name the shape check judged.
	host = strings.TrimSpace(host)
	if err := validateSMTPHostNoDNS(host); err != nil {
		return err
	}
	if net.ParseIP(host) != nil {
		return nil // IP literal: fully judged by the NoDNS pass.
	}
	// 5s deadline derived from the CALLER's context — Background alone
	// never times out, and a settings PUT whose client left must not pin
	// the resolver for the full cap. Resolved through the
	// webhookResolver seam (production = the system resolver), the same
	// seam the webhook SSRF checks use, so the resolved-answer path is
	// testable without live DNS.
	lctx, cancel := context.WithTimeout(ctx, webhookLookupTimeout)
	defer cancel()
	ips, err := webhookResolver.LookupIP(lctx, "ip", host)
	if err != nil {
		return fmt.Errorf("cannot resolve smtp host %q: %v", host, err)
	}
	// a resolver that returns no answers (no error) must be refused,
	// matching dial-time.
	if len(ips) == 0 {
		return fmt.Errorf("cannot resolve smtp host %q: no IP addresses", host)
	}
	for _, ip := range ips {
		if err := checkWebhookIP(ip, host); err != nil {
			return err
		}
	}
	return nil
}

// validSMTPHostname reports whether s is a syntactically valid RFC 1123
// hostname: labels of [a-zA-Z0-9-] separated by single dots, no leading or
// trailing hyphen, each label 1-63 chars, total 1-253. A single label (no
// dots) is allowed — a homelab mail server is often reached by a bare name on
// the LAN.
func validSMTPHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}
