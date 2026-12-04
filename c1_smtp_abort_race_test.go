package main

// C1 regression pins (Gemini review v1.2.8): sendSMTPWith's budget-abort
// callback used to capture the local INTERFACE variable `conn` by reference
// (`context.AfterFunc(budget, func() { _ = conn.Close() })`), while the
// implicit-TLS block reassigns `conn = tc` after the handshake. A budget
// expiry (StopAlerts, abandoned test) firing concurrently with that
// reassignment was a two-word-interface data race — -race-detectable, and a
// torn value can crash the process — and closing the TLS wrapper contends on
// the TLS write mutex instead of unblocking the socket. The fix captures the
// raw net.Conn in an immutable `rawConn` BEFORE registering the callback.
//
// The race pin is deterministic, not randomized: smtpPostHandshakeHook is a
// no-op seam placed at the exact critical interleave (handshake succeeded,
// `conn = tc` not yet executed). The test cancels the budget there, so the
// abort callback's read of `conn` and the reassignment write are both
// guaranteed to occur with NO happens-before edge between them — the race
// detector reports the unordered pair every time on the old shape, and the
// fixed shape (callback touches only rawConn) has no shared variable at all.
// The seams (smtpTLSConfigFn for trust, smtpPostHandshakeHook for the
// interleave) are test infrastructure orthogonal to the defect and survive
// sabotage verification in both shapes.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// c1SelfSignedCert makes the throwaway ECDSA pair the in-process TLS SMTP
// server presents. The pins inject InsecureSkipVerify through the
// smtpTLSConfigFn seam, so verification never runs — the cert only has to
// complete a handshake.
func c1SelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// c1CountingConn counts Close calls atomically: the abort callback closes
// from its own goroutine, and the test reads the counter after the call
// returns.
type c1CountingConn struct {
	net.Conn
	closes *atomic.Int32
}

func (c *c1CountingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// c1TLSSMTPServer starts an in-process implicit-TLS SMTP relay on
// 127.0.0.1:0 speaking 220/EHLO/MAIL/RCPT/DATA/QUIT. The DATA phase stays
// SILENT until the "." terminator (a per-line 250 would leave a stale reply
// in the stream and desync the client by one response). received closes
// exactly once the message is fully received.
func c1TLSSMTPServer(t *testing.T) (addr string, received chan struct{}) {
	t.Helper()
	cert := c1SelfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { tlsLn.Close() })
	received = make(chan struct{})
	var once sync.Once
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				r := bufio.NewReader(tc)
				w := func(s string) { fmt.Fprint(tc, s) }
				w("220 test ESMTP\r\n")
				dataMode := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					upper := strings.ToUpper(trimmed)
					switch {
					case dataMode:
						if trimmed == "." {
							dataMode = false
							w("250 OK\r\n")
							once.Do(func() { close(received) })
						}
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						w("250 OK\r\n")
					case strings.HasPrefix(upper, "DATA"):
						w("354 go ahead\r\n")
						dataMode = true
					case strings.HasPrefix(upper, "QUIT"):
						w("221 bye\r\n")
						return
					default:
						w("250 OK\r\n")
					}
				}
			}()
		}
	}()
	return tlsLn.Addr().String(), received
}

// TestC1ImplicitTLSAbortNoInterfaceRace pins C1: the budget-abort callback
// closes the RAW conn captured immutably, never the `conn` variable the
// implicit-TLS block reassigns. The hook cancels the budget at the exact
// pre-reassignment interleave; on the old shape the callback's read of `conn`
// and the `conn = tc` write form an unordered pair and -race reports it (a
// genuine runtime error, the only red this defect can produce — the race
// fires on the interleave, not on a value). Controls keep the pin from
// passing for the wrong reason: the hook MUST fire (else the interleave was
// never exercised and the pin is vacuous), and the RAW conn's Close MUST be
// called (the prior review's abort contract — budget cancellation aborts an
// in-flight SMTP by closing the socket — survives the fix).
func TestC1ImplicitTLSAbortNoInterfaceRace(t *testing.T) {
	addr, _ := c1TLSSMTPServer(t)
	host, portStr, _ := net.SplitHostPort(addr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port: %v", err)
	}

	var closes atomic.Int32
	origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
	t.Cleanup(func() {
		smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
	})
	// The production dial (dialChecked) refuses loopback by design; a plain
	// dialer reaches the in-process server (house pattern, smtp_test.go).
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
		if err != nil {
			return nil, err
		}
		return &c1CountingConn{Conn: c, closes: &closes}, nil
	}
	smtpTLSConfigFn = func(host string) *tls.Config {
		return &tls.Config{ServerName: host, InsecureSkipVerify: true}
	}
	hookFired := make(chan struct{}, 1)
	smtpPostHandshakeHook = func(budget context.Context, cancel context.CancelFunc) {
		// Fire the abort callback exactly between handshake success and the
		// `conn = tc` reassignment — no waiting, so the callback's read and
		// the write stay unordered (the race the detector must report).
		cancel()
		select {
		case hookFired <- struct{}{}:
		default:
		}
	}

	pw := &ProbeWorker{}
	// The conversation is expected to die on the aborted conn; the error
	// text is not the point — the race report and the two controls are.
	_ = pw.sendSMTPWith(t.Context(), smtpConfig{
		Host: host, Port: port,
		From: "pulsemon@test.local", To: "ops@test.local",
		TLS: "tls",
	}, "pulsemon: c1", "body")

	select {
	case <-hookFired:
	case <-time.After(5 * time.Second):
		t.Fatal("smtpPostHandshakeHook never fired — the implicit-TLS interleave was never exercised; this pin would be vacuous")
	}
	// The abort callback must have closed the RAW conn (prior review's
	// contract). Poll: the callback runs on its own goroutine.
	deadline := time.Now().Add(5 * time.Second)
	for closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closes.Load() == 0 {
		t.Fatal("budget abort never closed the raw conn — the AfterFunc abort contract (StopAlerts / abandoned test unblocks in-flight SMTP) is broken")
	}
}

// TestC1ImplicitTLSHappyPathStillDelivers is the positive control for the C1
// fix: a normal implicit-TLS send with NO abort (hook nil — the production
// shape) still completes the whole conversation end to end. The fix
// restructured the TLS block; this proves the restructure did not break the
// upgrade path itself, so the race pin above cannot pass on a build where
// implicit TLS is dead.
func TestC1ImplicitTLSHappyPathStillDelivers(t *testing.T) {
	addr, received := c1TLSSMTPServer(t)
	host, portStr, _ := net.SplitHostPort(addr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port: %v", err)
	}

	origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
	t.Cleanup(func() {
		smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
	})
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
	}
	smtpTLSConfigFn = func(host string) *tls.Config {
		return &tls.Config{ServerName: host, InsecureSkipVerify: true}
	}
	// smtpPostHandshakeHook stays nil: production shape, no abort.

	pw := &ProbeWorker{}
	if err := pw.sendSMTPWith(t.Context(), smtpConfig{
		Host: host, Port: port,
		From: "pulsemon@test.local", To: "ops@test.local",
		TLS: "tls",
	}, "pulsemon: c1 control", "body"); err != nil {
		t.Fatalf("implicit-TLS send failed: %v", err)
	}
	select {
	case <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the TLS SMTP server to receive the message")
	}
}
