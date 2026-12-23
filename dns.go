package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DNS probe type. Unlike ICMP/HTTP/TCP, a DNS probe does not judge
// reachability of a host — it judges whether a specific resolver
// answers a specific query correctly: the host can be pingable while
// its DNS service is dead, forwarding is broken, or the answer is
// wrong. The query goes DIRECTLY to the configured server (never the
// system resolver, which would mask exactly the failure being
// watched), over plain UDP/TCP 53. DoH (443) / DoT (853) resolvers
// are out of scope: those need a different probe, not a port flag.
// History: docs/DECISIONS.md → dns-sensor.

// dnsProbeResult is one DNS probe: the round-trip time, whether it
// counts as a loss (no answer, a lookup error, or an expected-answer
// miss), the first answer's string form for A/AAAA (the resolved_ip
// diagnostic), and the lookup error when one occurred.
type dnsProbeResult struct {
	Elapsed time.Duration
	Lost    bool
	IP      string
	Err     error
}

// probeDNS issues one query for name/qtype against server and judges
// the answer. qtype is A, AAAA or TXT (case-insensitive). An empty
// expected accepts any NOERROR answer with at least one record; a
// non-empty expected requires at least one answer containing it
// (case-insensitive substring). NXDOMAIN, SERVFAIL, timeout, no
// records, or an expected miss is a loss. ctx bounds the probe;
// timeout is the per-sensor budget (the caller already caps it).
func probeDNS(ctx context.Context, server, name, qtype, expected string, timeout time.Duration) dnsProbeResult {
	start := time.Now()
	addr, err := dnsServerAddr(server)
	if err != nil {
		return dnsProbeResult{Lost: true, Err: err}
	}
	qtype = strings.ToUpper(strings.TrimSpace(qtype))
	if qtype != "A" && qtype != "AAAA" && qtype != "TXT" {
		return dnsProbeResult{Lost: true, Err: fmt.Errorf("unsupported dns_type %q", qtype)}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Dial ignores the resolver's configured server address and always
	// dials the sensor's server — the whole point of the sensor.
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	var answers []string
	switch qtype {
	case "A", "AAAA":
		addrs, err := resolver.LookupIPAddr(ctx, name)
		if err != nil {
			return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
		}
		for _, a := range addrs {
			if qtype == "A" && a.IP.To4() == nil {
				continue
			}
			if qtype == "AAAA" && (a.IP.To16() == nil || a.IP.To4() != nil) {
				continue
			}
			answers = append(answers, a.IP.String())
		}
	case "TXT":
		texts, err := resolver.LookupTXT(ctx, name)
		if err != nil {
			return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
		}
		answers = texts
	}
	if len(answers) == 0 {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true,
			Err: errors.New("dns query returned no answer records")}
	}
	if expected != "" && !dnsAnswerContains(answers, expected) {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, IP: firstAnswer(qtype, answers),
			Err: fmt.Errorf("dns answer did not contain %q", expected)}
	}
	return dnsProbeResult{Elapsed: time.Since(start), IP: firstAnswer(qtype, answers)}
}

// dnsServerAddr normalizes a dns_server value (IP literal, optionally
// with :port) into a dialable host:port, defaulting the port to 53.
// Hostnames are refused: resolving the resolver's own address through
// DNS would be circular.
func dnsServerAddr(server string) (string, error) {
	server = strings.TrimSpace(server)
	if ip := net.ParseIP(server); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil || net.ParseIP(host) == nil {
		return "", fmt.Errorf("dns_server %q must be an IP address, optionally with :port", server)
	}
	if !strictPort(port) {
		return "", fmt.Errorf("dns_server %q has an invalid port", server)
	}
	return net.JoinHostPort(host, port), nil
}

// dnsAnswerContains reports whether any answer contains expected as a
// case-insensitive substring. IPs are digit/dot/hex strings, so the
// case fold is a no-op there and a real match for TXT payloads.
func dnsAnswerContains(answers []string, expected string) bool {
	needle := strings.ToLower(expected)
	for _, a := range answers {
		if strings.Contains(strings.ToLower(a), needle) {
			return true
		}
	}
	return false
}

// firstAnswer is the resolved_ip diagnostic: the first answer for
// A/AAAA queries, empty for TXT (a text payload is not an address).
func firstAnswer(qtype string, answers []string) string {
	if qtype == "TXT" || len(answers) == 0 {
		return ""
	}
	return answers[0]
}
