package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// m9SMTPServer is a minimal in-process MTA: optional STARTTLS (self-signed),
// configurable AUTH advertisement, captures the DATA payload and counts
// connections. tlsAuth is the AUTH line advertised AFTER the upgrade (or on
// the plain wire when starttls is false).
type m9SMTPServer struct {
	host, port string
	mu         sync.Mutex
	conns      int
	data       string
	authSeen   bool
}

func (s *m9SMTPServer) snapshot() (conns int, data string, auth bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.data, s.authSeen
}

func newM9SMTPServer(t *testing.T, starttls bool, authLine string) *m9SMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := testSelfSigned(t, time.Now().Add(time.Hour))
	s := &m9SMTPServer{}
	s.host, s.port, _ = net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var rw io.ReadWriter = c
				r := bufio.NewReader(rw)
				w := func(x string) { fmt.Fprint(rw, x) }
				w("220 m9 ESMTP\r\n")
				tlsOn := false
				inData := false
				var data strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					tr := strings.TrimRight(line, "\r\n")
					if inData {
						if tr == "." {
							inData = false
							s.mu.Lock()
							s.data = data.String()
							s.mu.Unlock()
							w("250 OK\r\n")
							continue
						}
						data.WriteString(line)
						continue
					}
					up := strings.ToUpper(tr)
					switch {
					case strings.HasPrefix(up, "EHLO"):
						w("250-m9\r\n")
						if starttls && !tlsOn {
							w("250-STARTTLS\r\n")
						}
						if authLine != "" && (tlsOn || !starttls) {
							w("250-" + authLine + "\r\n")
						}
						w("250 OK\r\n")
					case up == "STARTTLS":
						w("220 go\r\n")
						tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
						if tc.Handshake() != nil {
							return
						}
						rw = tc
						r = bufio.NewReader(tc)
						tlsOn = true
					case strings.HasPrefix(up, "AUTH"):
						s.mu.Lock()
						s.authSeen = true
						s.mu.Unlock()
						w("235 ok\r\n")
					case strings.HasPrefix(up, "DATA"):
						w("354 go\r\n")
						inData = true
					case strings.HasPrefix(up, "QUIT"):
						w("221 bye\r\n")
						return
					default:
						w("250 OK\r\n")
					}
				}
			}(c)
		}
	}()
	return s
}

func m9Cfg(s *m9SMTPServer, mode, user, from string) smtpConfig {
	return smtpConfig{Host: s.host, Port: mustPort(t0, s.port), From: from, To: "ops@example.com", User: user, Pass: "pw", TLS: mode}
}

var t0 *testing.T // set per test for mustPort

func TestSMTPBodyQuotedPrintableLineCap(t *testing.T) {
	t0 = t
	loopbackDial(t)
	s := newM9SMTPServer(t, false, "")
	long := "http://example.com/" + strings.Repeat("a", 2040)
	body := "Sensor: ünï\nTarget: " + long + "\nState: error"
	err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "none", "", "pm@example.com"), "subj", body)
	if err != nil {
		t.Fatal(err)
	}
	_, data, _ := s.snapshot()
	hdr, rest, _ := strings.Cut(data, "\r\n\r\n")
	if !strings.Contains(hdr, "Content-Transfer-Encoding: quoted-printable") {
		t.Fatalf("headers lack quoted-printable CTE:\n%s", hdr)
	}
	for _, l := range strings.Split(rest, "\r\n") {
		if len(l) > 998 {
			t.Fatalf("body line of %d octets exceeds the RFC 5321 998 cap", len(l))
		}
	}
	dec, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(rest)))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(strings.TrimRight(string(dec), "\r\n"), "\r\n", "\n")
	if got != body {
		t.Fatalf("QP round-trip mismatch:\n got %q\nwant %q", got[:80], body[:80])
	}
}

func TestSMTPMessageIDDomain(t *testing.T) {
	cases := []struct{ from, host, want string }{
		{"pm@example.com", "mx.h", "example.com"},
		{`"we@ird"@example.org`, "mx.h", "example.org"},
		{"nodomain", "mx.h", "mx.h"},
		{"trailing@", "mx.h", "mx.h"},
	}
	for _, c := range cases {
		if got := smtpMsgIDDomain(c.from, c.host); got != c.want {
			t.Errorf("smtpMsgIDDomain(%q,%q) = %q, want %q", c.from, c.host, got, c.want)
		}
	}
}

func TestSMTPMessageIDDomainOnWire(t *testing.T) {
	t0 = t
	loopbackDial(t)
	s := newM9SMTPServer(t, false, "")
	if err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "none", "", `"we@ird"@example.org`), "s", "b"); err != nil {
		t.Fatal(err)
	}
	_, data, _ := s.snapshot()
	h := extractHeader(data, "Message-ID")
	if !strings.HasSuffix(h, "@example.org>") {
		t.Fatalf("Message-ID = %q, want domain example.org", h)
	}
}

// STARTTLS must build its tls.Config through smtpTLSConfigFn (the seam that
// carries the in-process CA); the old hardcoded config failed verification.
func TestSMTPStartTLSUsesConfigSeam(t *testing.T) {
	t0 = t
	loopbackDial(t)
	for _, mode := range []string{"starttls", "auto"} {
		t.Run(mode, func(t *testing.T) {
			t0 = t
			s := newM9SMTPServer(t, true, "AUTH PLAIN")
			orig := smtpTLSConfigFn
			var gotHost string
			smtpTLSConfigFn = func(h string) *tls.Config {
				gotHost = h
				return &tls.Config{ServerName: h, InsecureSkipVerify: true}
			}
			t.Cleanup(func() { smtpTLSConfigFn = orig })
			err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, mode, "user", "pm@example.com"), "s", "b")
			if err != nil {
				t.Fatalf("STARTTLS+AUTH send: %v", err)
			}
			if gotHost != s.host {
				t.Fatalf("smtpTLSConfigFn host = %q, want %q", gotHost, s.host)
			}
			if _, _, auth := s.snapshot(); !auth {
				t.Fatal("AUTH never reached the server over the upgraded conn")
			}
		})
	}
}

func TestSMTPCredsPlaintextAndAuthLoginOnlyArePermanentConfig(t *testing.T) {
	t0 = t
	loopbackDial(t)
	t.Run("auto+creds, relay without STARTTLS", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, false, "")
		err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "auto", "user", "pm@example.com"), "s", "b")
		if !errors.Is(err, errSMTPPermanentConfig) {
			t.Fatalf("err = %v, want errSMTPPermanentConfig", err)
		}
	})
	t.Run("AUTH LOGIN only", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, true, "AUTH LOGIN")
		orig := smtpTLSConfigFn
		smtpTLSConfigFn = func(h string) *tls.Config { return &tls.Config{ServerName: h, InsecureSkipVerify: true} }
		t.Cleanup(func() { smtpTLSConfigFn = orig })
		err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "starttls", "user", "pm@example.com"), "s", "b")
		if !errors.Is(err, errSMTPPermanentConfig) {
			t.Fatalf("err = %v, want errSMTPPermanentConfig", err)
		}
		if _, _, auth := s.snapshot(); auth {
			t.Fatal("client attempted AUTH PLAIN against an AUTH LOGIN-only relay")
		}
	})
	t.Run("not retried", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, false, "")
		pw := NewProbeWorker(newTestDB(t))
		t.Cleanup(pw.StopAlerts)
		cfg := m9Cfg(s, "auto", "user", "pm@example.com")
		start := time.Now()
		if got := pw.sendSMTPWithRetry(cfg, s.host, "s", "b"); got != deliveryPermanent {
			t.Fatalf("outcome = %v, want deliveryPermanent", got)
		}
		if n, _, _ := s.snapshot(); n != 1 {
			t.Fatalf("server saw %d connections, want 1 (no retries on a permanent config error)", n)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("permanent config error burned retry delays")
		}
	})
}
