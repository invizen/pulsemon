package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS probe type. Unlike ICMP/HTTP/TCP, a DNS probe does not judge
// reachability of a host — it judges whether a specific resolver
// answers a specific query correctly: the host can be pingable while
// its DNS service is dead, forwarding is broken, or the answer is
// wrong. The query goes DIRECTLY to the configured server (never the
// system resolver, which would mask exactly the failure being
// watched), over plain UDP/TCP 53, as one raw dnsmessage question for
// exactly the requested qtype — no /etc/hosts, no IP-literal
// short-circuit, no search-domain expansion, no dual A+AAAA.
// DoH (443) / DoT (853) resolvers are out of scope: those need a
// different probe, not a port flag.
// History: docs/DECISIONS.md → dns-sensor, probe-dns-direct-wire.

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
	var qt dnsmessage.Type
	switch qtype {
	case "A":
		qt = dnsmessage.TypeA
	case "AAAA":
		qt = dnsmessage.TypeAAAA
	case "TXT":
		qt = dnsmessage.TypeTXT
	default:
		return dnsProbeResult{Lost: true, Err: fmt.Errorf("unsupported dns_type %q", qtype)}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// One raw question to the configured server — the whole point of the
	// sensor. net.Resolver is deliberately absent: it consults
	// /etc/hosts first, short-circuits IP literals, expands search
	// domains, and fires parallel A+AAAA queries, all of which mask
	// resolver failures. History: docs/DECISIONS.md →
	// probe-dns-direct-wire.
	// Wire names are canonical FQDNs: a bare sensor name gets the root
	// label appended — what every resolver puts on the wire, and what
	// dnsmessage.NewName requires.
	wireName := name
	if !strings.HasSuffix(wireName, ".") {
		wireName += "."
	}
	fqdn, err := dnsmessage.NewName(wireName)
	if err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	qid := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: qid, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	if err := b.Question(dnsmessage.Question{Name: fqdn, Type: qt, Class: dnsmessage.ClassINET}); err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	wire, err := b.Finish()
	if err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	answers, err := dnsWireQuery(ctx, addr, wire, qid, qt)
	if err != nil {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, Err: err}
	}
	if len(answers) == 0 {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true,
			Err: errors.New("dns query returned no answer records")}
	}
	if expected != "" && !dnsAnswerContains(answers, expected, qtype) {
		return dnsProbeResult{Elapsed: time.Since(start), Lost: true, IP: firstAnswer(qtype, answers),
			Err: fmt.Errorf("dns answer did not contain %q", expected)}
	}
	return dnsProbeResult{Elapsed: time.Since(start), IP: firstAnswer(qtype, answers)}
}

// dnsWireQuery sends one raw DNS query to addr and returns the answer
// strings for qt. It validates the response ID and RCodeSuccess, falls
// back to TCP on TC truncation, and keeps only class-IN answers of the
// requested type — an IPv4-mapped AAAA record stays excluded, matching
// the old resolver-path filter.
func dnsWireQuery(ctx context.Context, addr string, wire []byte, qid uint16, qt dnsmessage.Type) ([]string, error) {
	msg, err := dnsWireExchange(ctx, addr, "udp", wire)
	if err != nil {
		return nil, err
	}
	if msg.ID != qid {
		return nil, errors.New("dns response ID mismatch")
	}
	if msg.Header.Truncated {
		msg, err = dnsWireExchange(ctx, addr, "tcp", wire)
		if err != nil {
			return nil, err
		}
		if msg.ID != qid {
			return nil, errors.New("dns response ID mismatch")
		}
	}
	if msg.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("dns server returned %s", msg.RCode)
	}
	var answers []string
	for _, ans := range msg.Answers {
		if ans.Header.Class != dnsmessage.ClassINET || ans.Header.Type != qt {
			continue
		}
		switch body := ans.Body.(type) {
		case *dnsmessage.AResource:
			answers = append(answers, net.IP(body.A[:]).String())
		case *dnsmessage.AAAAResource:
			if ip := net.IP(body.AAAA[:]); ip.To4() == nil {
				answers = append(answers, ip.String())
			}
		case *dnsmessage.TXTResource:
			var s strings.Builder
			for _, p := range body.TXT {
				s.WriteString(p)
			}
			answers = append(answers, s.String())
		}
	}
	return answers, nil
}

// dnsWireExchange performs one UDP (datagram) or TCP (2-byte length
// prefix) DNS exchange and parses the response message.
func dnsWireExchange(ctx context.Context, addr, network string, wire []byte) (*dnsmessage.Message, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	// A bare cancellation must interrupt a waiting read, not just a
	// deadline: edit/delete/shutdown cancel the probe ctx, and without
	// this the read waits out the sensor timeout (up to 30s) against the
	// 10s shutdown budget. AfterFunc fires on any ctx termination.
	// History: docs/DECISIONS.md → dns-wire-exchange-cancel
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if network == "tcp" {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(wire)))
		if _, err := conn.Write(append(lb[:], wire...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf); err != nil {
			return nil, err
		}
		return &msg, nil
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	return &msg, nil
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

// dnsAnswerContains reports whether any answer matches expected. For A/AAAA
// queries whose expected value is a full IP address the match is an exact
// parsed-address comparison: a substring match would let "192.168.1.7" accept
// "192.168.1.70", a false-up on a resolver returning the wrong host. TXT keeps
// substring matching, and a partial value such as "192.168.1." does not parse
// as an address, so it (and any non-address expected) stays a substring.
// History: docs/DECISIONS.md → dns-answer-exact-address
func dnsAnswerContains(answers []string, expected, qtype string) bool {
	if qtype != "TXT" {
		if want, err := netip.ParseAddr(expected); err == nil {
			for _, a := range answers {
				if got, err := netip.ParseAddr(a); err == nil && got == want {
					return true
				}
			}
			return false
		}
	}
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
