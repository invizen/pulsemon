package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// implicitTLSAuthRelay is an implicit-TLS SMTP fixture that advertises AUTH
// PLAIN and records whether authentication and message delivery completed.
type implicitTLSAuthRelay struct {
	addr        string
	received    chan struct{}
	connections atomic.Int32
	authSeen    atomic.Bool
}

func newImplicitTLSAuthRelay(t *testing.T, largeChain bool) *implicitTLSAuthRelay {
	t.Helper()
	cert := c1SelfSignedCert(t)
	if largeChain {
		// Repeat a valid DER certificate to put more than the old 64 KiB
		// budget on the wire while staying comfortably below 128 KiB. The
		// test client skips chain verification, but the server still sends
		// the complete chain during the handshake.
		der := cert.Certificate[0]
		cert.Certificate = nil
		total := 0
		for total < 80<<10 {
			cert.Certificate = append(cert.Certificate, der)
			total += len(der)
		}
		if total <= 64<<10 || total >= 120<<10 {
			t.Fatalf("large-chain fixture = %d bytes, want >64 KiB and <120 KiB", total)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { _ = tlsLn.Close() })

	relay := &implicitTLSAuthRelay{
		addr:     tlsLn.Addr().String(),
		received: make(chan struct{}),
	}
	var receivedOnce sync.Once
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			relay.connections.Add(1)
			go relay.serve(conn, &receivedOnce)
		}
	}()
	return relay
}

func (r *implicitTLSAuthRelay) serve(conn net.Conn, receivedOnce *sync.Once) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tc, ok := conn.(*tls.Conn)
	if !ok || tc.Handshake() != nil {
		return
	}

	reader := bufio.NewReader(tc)
	write := func(s string) { _, _ = fmt.Fprint(tc, s) }
	write("220 implicit-test ESMTP\r\n")
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				write("250 OK\r\n")
				receivedOnce.Do(func() { close(r.received) })
			}
			continue
		}

		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-implicit\r\n250-AUTH PLAIN\r\n250 OK\r\n")
		case strings.HasPrefix(upper, "AUTH"):
			r.authSeen.Store(true)
			write("235 ok\r\n")
		case strings.HasPrefix(upper, "DATA"):
			write("354 go ahead\r\n")
			inData = true
		case strings.HasPrefix(upper, "QUIT"):
			write("221 bye\r\n")
			return
		default:
			write("250 OK\r\n")
		}
	}
}

// TestSMTPImplicitTLSAuthenticatedNonLocalhost pins the production implicit-
// TLS shape: a concrete *tls.Conn must reach net/smtp so PlainAuth sees TLS as
// true. The configured host is deliberately non-localhost; only the test dial
// seam redirects the socket to the in-process relay. The large-chain arm also
// proves the read budget includes TLS handshake bytes without false trips.
func TestSMTPImplicitTLSAuthenticatedNonLocalhost(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		port465    bool
		largeChain bool
	}{
		{name: "tls", mode: "tls"},
		{name: "auto_465", mode: "auto", port465: true},
		{name: "large_certificate_chain", mode: "tls", largeChain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := newImplicitTLSAuthRelay(t, tc.largeChain)
			_, portText, err := net.SplitHostPort(relay.addr)
			if err != nil {
				t.Fatalf("relay address: %v", err)
			}
			relayPort, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatalf("relay port: %v", err)
			}
			configuredPort := relayPort
			if tc.port465 {
				configuredPort = 465
			}

			origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
			t.Cleanup(func() {
				smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
			})
			smtpPostHandshakeHook = nil
			var dialedAddr string
			smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
				dialedAddr = daddr
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, relay.addr)
			}
			smtpTLSConfigFn = func(host string) *tls.Config {
				// Test-only trust seam: the fixture presents c1SelfSignedCert;
				// production certificate verification is unchanged.
				return &tls.Config{ServerName: host, InsecureSkipVerify: true}
			}

			cfg := smtpConfig{
				Host: "mail.example.test",
				Port: configuredPort,
				From: "pulsemon@example.test",
				To:   "ops@example.test",
				User: "alerts",
				Pass: "pw",
				TLS:  tc.mode,
			}
			if err := (&ProbeWorker{}).sendSMTPWith(t.Context(), cfg, "subject", "body"); err != nil {
				t.Fatalf("authenticated implicit-TLS send failed: %v", err)
			}
			select {
			case <-relay.received:
			case <-time.After(10 * time.Second):
				t.Fatal("timed out waiting for the relay to receive the message")
			}
			if !relay.authSeen.Load() {
				t.Fatal("relay never saw AUTH PLAIN")
			}
			if got := relay.connections.Load(); got != 1 {
				t.Fatalf("relay saw %d connections, want 1", got)
			}
			host, port, err := net.SplitHostPort(dialedAddr)
			if err != nil {
				t.Fatalf("dialed address %q: %v", dialedAddr, err)
			}
			if host != cfg.Host || port != strconv.Itoa(cfg.Port) {
				t.Fatalf("dialed address = %q, want non-localhost %s:%d", dialedAddr, cfg.Host, cfg.Port)
			}
		})
	}
}
