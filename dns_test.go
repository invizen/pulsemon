package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCheckDNS struct {
	pc       net.PacketConn
	answers  map[uint16][]string // qtype -> answer strings (A/AAAA IPs, TXT text)
	nxdomain bool
	truncate bool
	badID    bool

	mu      sync.Mutex
	queries []uint16
}

type fakeDNSOpt func(*fakeCheckDNS)

func withTruncate(f *fakeCheckDNS) { f.truncate = true }
func withBadID(f *fakeCheckDNS)    { f.badID = true }

func startFakeCheckDNS(t *testing.T, answers map[uint16][]string, nxdomain bool) *fakeCheckDNS {
	return startFakeCheckDNSOpts(t, answers, nxdomain)
}

func startFakeCheckDNSOpts(t *testing.T, answers map[uint16][]string, nxdomain bool, opts ...fakeDNSOpt) *fakeCheckDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake DNS listen: %v", err)
	}
	f := &fakeCheckDNS{pc: pc, answers: answers, nxdomain: nxdomain}
	for _, o := range opts {
		o(f)
	}
	go f.serve()
	// TCP on the SAME port number (TCP/UDP port spaces are independent)
	// so the client's TC-truncation fallback lands on this fake.
	tcpL, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("fake DNS TCP listen: %v", err)
	}
	go f.serveTCP(tcpL)
	t.Cleanup(func() { pc.Close(); tcpL.Close() })
	return f
}

// receivedQtypes returns the qtype of every query the fake has received,
// in arrival order.
func (f *fakeCheckDNS) receivedQtypes() []uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint16(nil), f.queries...)
}

func (f *fakeCheckDNS) addr() string { return f.pc.LocalAddr().String() }

func (f *fakeCheckDNS) serve() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		// Copy before spawning: the next ReadFrom reuses buf, and a
		// reply goroutine still parsing the shared slice sees a
		// corrupted query (parallel A+AAAA queries make this race
		// certain, not occasional).
		query := append([]byte(nil), buf[:n]...)
		go f.reply(query, addr)
	}
}

func (f *fakeCheckDNS) reply(query []byte, addr net.Addr) {
	qtype, _, ok := f.queryQtype(query)
	if !ok {
		return
	}
	f.mu.Lock()
	f.queries = append(f.queries, qtype)
	f.mu.Unlock()
	resp := f.buildResp(query, qtype, f.truncate)
	if f.badID && len(resp) > 0 {
		resp[0] ^= 0xFF
	}
	_, _ = f.pc.WriteTo(resp, addr)
}

// serveTCP/handleTCP: the TC-truncation fallback leg — length-prefixed
// queries in, full (untruncated) answers out.
func (f *fakeCheckDNS) serveTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go f.handleTCP(conn)
	}
}

func (f *fakeCheckDNS) handleTCP(conn net.Conn) {
	defer conn.Close()
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return
	}
	query := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	qtype, _, ok := f.queryQtype(query)
	if !ok {
		return
	}
	f.mu.Lock()
	f.queries = append(f.queries, qtype)
	f.mu.Unlock()
	resp := f.buildResp(query, qtype, false)
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
	_, _ = conn.Write(append(out[:], resp...))
}

// queryQtype skips the question section (labels + QTYPE + QCLASS) and
// returns its qtype and the offset just past it.
func (f *fakeCheckDNS) queryQtype(query []byte) (qtype uint16, qend int, ok bool) {
	if len(query) < 12 {
		return 0, 0, false
	}
	off := 12
	for {
		if off >= len(query) {
			return 0, 0, false
		}
		l := int(query[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 { // compression pointer (never in a question)
			off += 2
			break
		}
		off += 1 + l
	}
	if off+4 > len(query) {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(query[off : off+2]), off + 4, true
}

// buildResp assembles the response: echoed ID + flags + question, then
// NXDOMAIN flags, TC-only (full answers ride over TCP), or the answer
// RRs keyed by qtype.
func (f *fakeCheckDNS) buildResp(query []byte, qtype uint16, tc bool) []byte {
	_, qend, _ := f.queryQtype(query)
	resp := make([]byte, 0, len(query)+64)
	resp = append(resp, query[:2]...) // ID
	resp = append(resp, 0x81, 0x80)   // flags: QR, AA, RD, RA
	if tc {
		resp[2] |= 0x02 // TC: the client must retry over TCP
	}
	resp = append(resp, query[4:6]...) // QDCOUNT
	switch {
	case f.nxdomain:
		resp = append(resp, 0, 0) // ANCOUNT = 0; RCODE set via flags below
		resp[3] = 0x83            // RCODE = 3
	case tc:
		resp = append(resp, 0, 0) // ANCOUNT = 0; full answers ride over TCP
	default:
		answers := f.answers[qtype]
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(len(answers)))
		resp = append(resp, b[:]...)
	}
	resp = append(resp, 0, 0, 0, 0)        // NSCOUNT, ARCOUNT (two bytes each)
	resp = append(resp, query[12:qend]...) // question verbatim
	if f.nxdomain || tc {
		return resp
	}
	for _, a := range f.answers[qtype] {
		resp = append(resp, 0xC0, 0x0C) // name: pointer to question
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], qtype)
		resp = append(resp, b[:]...)
		binary.BigEndian.PutUint16(b[:], 1) // CLASS IN
		resp = append(resp, b[:]...)
		var ttl [4]byte
		binary.BigEndian.PutUint32(ttl[:], 60) // TTL
		resp = append(resp, ttl[:]...)
		switch qtype {
		case 1: // A
			ip := net.ParseIP(a).To4()
			if ip == nil {
				continue
			}
			binary.BigEndian.PutUint16(b[:], 4)
			resp = append(resp, b[:]...)
			resp = append(resp, ip...)
		case 28: // AAAA
			ip := net.ParseIP(a).To16()
			if ip == nil {
				continue
			}
			binary.BigEndian.PutUint16(b[:], 16)
			resp = append(resp, b[:]...)
			resp = append(resp, ip...)
		case 16: // TXT: one length-prefixed string
			binary.BigEndian.PutUint16(b[:], uint16(len(a)+1))
			resp = append(resp, b[:]...)
			resp = append(resp, byte(len(a)))
			resp = append(resp, a...)
		}
	}
	return resp
}

func TestProbeDNSA(t *testing.T) {
	f := startFakeCheckDNS(t, map[uint16][]string{1: {"192.168.1.7"}}, false)
	r := probeDNS(context.Background(), f.addr(), "zendc1", "A", "192.168.1.7", 2*time.Second)
	if r.Lost {
		t.Fatalf("A with matching expected: want up, got lost (err=%v)", r.Err)
	}
	if r.IP != "192.168.1.7" {
		t.Fatalf("first answer should ride as IP, got %q", r.IP)
	}
	// Empty expected accepts any answer.
	if r := probeDNS(context.Background(), f.addr(), "zendc1", "A", "", 2*time.Second); r.Lost {
		t.Fatalf("A with empty expected: want up, got lost (err=%v)", r.Err)
	}
	// Expected miss is a loss.
	if r := probeDNS(context.Background(), f.addr(), "zendc1", "A", "10.0.0.9", 2*time.Second); !r.Lost {
		t.Fatal("A with wrong expected: want lost")
	}
	// Lowercase qtype works.
	if r := probeDNS(context.Background(), f.addr(), "zendc1", "a", "", 2*time.Second); r.Lost {
		t.Fatalf("lowercase qtype: want up, got lost (err=%v)", r.Err)
	}
}

func TestProbeDNSAAAAAndTXT(t *testing.T) {
	f := startFakeCheckDNS(t, map[uint16][]string{
		28: {"2001:db8::7"},
		16: {"v=spf1 -all"},
	}, false)
	if r := probeDNS(context.Background(), f.addr(), "example.com", "AAAA", "2001:db8::7", 2*time.Second); r.Lost {
		t.Fatalf("AAAA: want up, got lost (err=%v)", r.Err)
	}
	r := probeDNS(context.Background(), f.addr(), "example.com", "TXT", "V=SPF1", 2*time.Second)
	if r.Lost {
		t.Fatalf("TXT case-insensitive contains: want up, got lost (err=%v)", r.Err)
	}
	if r.IP != "" {
		t.Fatalf("TXT probe should not report an IP diagnostic, got %q", r.IP)
	}
	if r := probeDNS(context.Background(), f.addr(), "example.com", "TXT", "missing", 2*time.Second); !r.Lost {
		t.Fatal("TXT expected miss: want lost")
	}
}

func TestProbeDNSFailures(t *testing.T) {
	nx := startFakeCheckDNS(t, nil, true)
	if r := probeDNS(context.Background(), nx.addr(), "nope.example", "A", "", 2*time.Second); !r.Lost {
		t.Fatal("NXDOMAIN: want lost")
	}
	ok := startFakeCheckDNS(t, map[uint16][]string{1: {"192.168.1.7"}}, false)
	if r := probeDNS(context.Background(), ok.addr(), "example.com", "MX", "", 2*time.Second); !r.Lost {
		t.Fatal("unsupported qtype: want lost")
	}
	if r := probeDNS(context.Background(), "zendns", "example.com", "A", "", 2*time.Second); !r.Lost {
		t.Fatal("hostname dns_server: want lost (IP literals only)")
	}
	if r := probeDNS(context.Background(), "127.0.0.1:1", "example.com", "A", "", 300*time.Millisecond); !r.Lost {
		t.Fatal("dead server: want lost")
	}
	// Default port: bare IP with nothing listening on 53 in the test env
	// is environment-dependent — only assert the address parses.
	if _, err := dnsServerAddr("192.168.1.7"); err != nil {
		t.Fatalf("bare IP should parse: %v", err)
	}
	if got, err := dnsServerAddr("192.168.1.7:5353"); err != nil || got != "192.168.1.7:5353" {
		t.Fatalf("IP:port parse: got %q, err %v", got, err)
	}
	if _, err := dnsServerAddr("192.168.1.7:0"); err == nil {
		t.Fatal("port 0 must be rejected")
	}
}

// TestProbeDNSIgnoresHostsFile pins MAJ-4: a name present in /etc/hosts
// ("localhost" on every test host) must still be judged by the CONFIGURED
// server — a dead server is a loss, never a false-UP via the host
// resolver's files leg.
func TestProbeDNSIgnoresHostsFile(t *testing.T) {
	if r := probeDNS(context.Background(), "127.0.0.1:1", "localhost", "A", "", 500*time.Millisecond); !r.Lost {
		t.Fatal("dead server + hosts-file name: want lost (false-UP via /etc/hosts)")
	}
}

// TestProbeDNSNoIPShortCircuit pins MAJ-4: a numeric dns_name must be
// queried against the configured server, not short-circuited locally
// (the resolver path returned IP literals without dialing).
func TestProbeDNSNoIPShortCircuit(t *testing.T) {
	if r := probeDNS(context.Background(), "127.0.0.1:1", "192.0.2.53", "A", "", 500*time.Millisecond); !r.Lost {
		t.Fatal("dead server + IP-literal name: want lost (local short-circuit)")
	}
}

// TestProbeDNSOneQueryPerType pins MAJ-4: an A probe sends exactly ONE
// query, of exactly qtype A — the old resolver path fired parallel
// A+AAAA queries, stalling A-only sensors when AAAA was dropped/delayed.
func TestProbeDNSOneQueryPerType(t *testing.T) {
	f := startFakeCheckDNSOpts(t, map[uint16][]string{1: {"192.168.1.7"}}, false)
	if r := probeDNS(context.Background(), f.addr(), "example.com", "A", "", 2*time.Second); r.Lost {
		t.Fatalf("A probe: want up, got lost (err=%v)", r.Err)
	}
	qts := f.receivedQtypes()
	if len(qts) != 1 || qts[0] != 1 {
		t.Fatalf("queries received = %v, want exactly one qtype-1 (A) query", qts)
	}
}

// TestProbeDNSRejectsBadID pins MAJ-4: a response whose ID does not match
// the query is rejected — the resolver path ignored transaction IDs.
func TestProbeDNSRejectsBadID(t *testing.T) {
	f := startFakeCheckDNSOpts(t, map[uint16][]string{1: {"192.168.1.7"}}, false, withBadID)
	if r := probeDNS(context.Background(), f.addr(), "example.com", "A", "", 2*time.Second); !r.Lost {
		t.Fatal("mismatched response ID: want lost")
	}
}

// TestProbeDNSTCPFallback pins MAJ-4: a TC-truncated UDP reply is retried
// over TCP, and the TCP answers judge the probe.
func TestProbeDNSTCPFallback(t *testing.T) {
	f := startFakeCheckDNSOpts(t, map[uint16][]string{1: {"192.168.1.7"}}, false, withTruncate)
	r := probeDNS(context.Background(), f.addr(), "example.com", "A", "192.168.1.7", 2*time.Second)
	if r.Lost {
		t.Fatalf("TC-truncated UDP + TCP answers: want up, got lost (err=%v)", r.Err)
	}
	if r.IP != "192.168.1.7" {
		t.Fatalf("first answer should ride as IP, got %q", r.IP)
	}
}

// TestDNSAnswerExactAddress pins the dns-answer-exact-address fix: an A/AAAA
// expected that is a full IP must match only an exact parsed address — the
// substring match let "192.168.1.7" accept "192.168.1.70" (a false-up on a
// resolver returning the wrong host). TXT and partial values keep substring.
// History: docs/DECISIONS.md → dns-answer-exact-address
func TestDNSAnswerExactAddress(t *testing.T) {
	// The defect: substring matching accepts a longer address.
	if dnsAnswerContains([]string{"192.168.1.70"}, "192.168.1.7", "A") {
		t.Fatal("A answer 192.168.1.70 must not match expected 192.168.1.7 (substring false-up)")
	}
	// Exact match is accepted, among other answers.
	if !dnsAnswerContains([]string{"10.0.0.5", "192.168.1.7"}, "192.168.1.7", "A") {
		t.Fatal("exact A match must be accepted")
	}
	// AAAA is exact too.
	if dnsAnswerContains([]string{"2001:db8::1"}, "2001:db8::10", "AAAA") {
		t.Fatal("AAAA answer must not match a different address by substring")
	}
	// TXT keeps substring matching.
	if !dnsAnswerContains([]string{"v=spf1 include:_spf.example.com"}, "include:_spf.example", "TXT") {
		t.Fatal("TXT substring match must be accepted")
	}
	// A partial address does not parse, so it stays a substring (existing
	// sensors that rely on prefix matching keep working).
	if !dnsAnswerContains([]string{"192.168.1.70"}, "192.168.1.", "A") {
		t.Fatal("partial address must still substring-match")
	}
	// End-to-end: a resolver returning the wrong host is a loss.
	f := startFakeCheckDNS(t, map[uint16][]string{1: {"192.168.1.70"}}, false)
	if r := probeDNS(context.Background(), f.addr(), "example.com", "A", "192.168.1.7", 2*time.Second); !r.Lost {
		t.Fatal("A expected 192.168.1.7 with answer 192.168.1.70: want lost (false-up)")
	}
}

// TestDNSWireExchangeCancelAbortsRead pins the dns-wire-exchange-cancel
// fix: a bare context cancellation must interrupt a waiting read, not
// just a deadline. A blackhole server (reads datagrams, never replies)
// against a 5s deadline returns at ~200ms once cancelled; without the
// AfterFunc the read waits out the full 5s deadline. The control arm
// proves the deadline path itself is intact (no cancel → returns at
// the 500ms deadline, not instantly).
// History: docs/DECISIONS.md → dns-wire-exchange-cancel
func TestDNSWireExchangeCancelAbortsRead(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blackhole DNS listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	addr := pc.LocalAddr().String()

	// Defect arm: cancel at 200ms against a 5s deadline.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	r := probeDNS(ctx, addr, "example.com", "A", "", 5*time.Second)
	elapsed := time.Since(start)
	if !r.Lost {
		t.Fatal("cancelled probe: want lost")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("cancelled DNS probe returned after %v, want prompt return (read waited out the 5s deadline)", elapsed)
	}

	// Control arm: no cancel — the deadline still bounds the read.
	start = time.Now()
	r = probeDNS(context.Background(), addr, "example.com", "A", "", 500*time.Millisecond)
	elapsed = time.Since(start)
	if !r.Lost {
		t.Fatal("deadline probe: want lost")
	}
	if elapsed < 400*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("deadline probe returned after %v, want ~500ms (deadline path)", elapsed)
	}
}

// ---- consolidated from dns_target_bound_test.go ----
func TestSensorSpecDNSTargetBound(t *testing.T) {
	// Oversized dns target rejected (was unbounded; echoed on every poll).
	big := sensorSpec{Name: "d", Target: strings.Repeat("a", 254), Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	big.applyDefaults()
	if err := big.validate(); err == nil {
		t.Error("oversized dns target (254 chars): want validation error, got nil")
	}

	// Control-char dns target rejected.
	ctrl := sensorSpec{Name: "d", Target: "example.com\x00evil", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	ctrl.applyDefaults()
	if err := ctrl.validate(); err == nil {
		t.Error("control-char dns target: want validation error, got nil")
	}

	// A normal dns target still validates (the bound must not over-reject).
	okSpec := sensorSpec{Name: "d", Target: "mydns", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	okSpec.applyDefaults()
	if err := okSpec.validate(); err != nil {
		t.Errorf("normal dns target should validate: %v", err)
	}

	// Underscores accepted so standard TXT owner names are monitorable.
	if !validDNSName("_dmarc.example.com") {
		t.Error("validDNSName must accept _dmarc.example.com (RFC 4343 TXT owner)")
	}
	if !validDNSName("_acme-challenge.example.com") {
		t.Error("validDNSName must accept _acme-challenge.example.com")
	}
	// Regressions: plain name valid; leading/trailing hyphen rejected
	// (underscores are allowed anywhere in a label - _dmarc needs it).
	if !validDNSName("example.com") {
		t.Error("validDNSName regression: plain name rejected")
	}
	if validDNSName("-bad.example.com") {
		t.Error("validDNSName regression: leading-hyphen label accepted")
	}
	if validDNSName("bad-.example.com") {
		t.Error("validDNSName regression: trailing-hyphen label accepted")
	}
}
