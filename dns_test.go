package main

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// DNS sensor pins: probeDNS against a minimal in-process UDP DNS server
// (no external resolver, no network). History: docs/DECISIONS.md → dns-sensor.

// fakeCheckDNS answers queries from a fixed table keyed by qtype, or NXDOMAIN
// when nxdomain is set. It echoes the question section verbatim.
type fakeCheckDNS struct {
	pc       net.PacketConn
	answers  map[uint16][]string // qtype -> answer strings (A/AAAA IPs, TXT text)
	nxdomain bool
}

func startFakeCheckDNS(t *testing.T, answers map[uint16][]string, nxdomain bool) *fakeCheckDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake DNS listen: %v", err)
	}
	f := &fakeCheckDNS{pc: pc, answers: answers, nxdomain: nxdomain}
	go f.serve()
	t.Cleanup(func() { pc.Close() })
	return f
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
	if len(query) < 12 {
		return
	}
	// Skip the question section (labels + QTYPE + QCLASS) to find its end.
	off := 12
	for {
		if off >= len(query) {
			return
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
		return
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])

	resp := make([]byte, 0, len(query)+64)
	resp = append(resp, query[:2]...)  // ID
	resp = append(resp, 0x81, 0x80)    // flags: QR, AA, RD, RA
	resp = append(resp, query[4:6]...) // QDCOUNT
	if f.nxdomain {
		resp = append(resp, 0, 0) // ANCOUNT = 0; RCODE set via flags below
		resp[3] = 0x83            // RCODE = 3
	} else {
		answers := f.answers[qtype]
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(len(answers)))
		resp = append(resp, b[:]...)
	}
	resp = append(resp, 0, 0, 0, 0)         // NSCOUNT, ARCOUNT (two bytes each)
	resp = append(resp, query[12:off+4]...) // question verbatim
	if f.nxdomain {
		_, _ = f.pc.WriteTo(resp, addr)
		return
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
	_, _ = f.pc.WriteTo(resp, addr)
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
