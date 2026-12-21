//go:build linux

package main

import (
	"context"
	"errors"
	"log"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// isPlatformBrokenSendErr reports the LINUX engine-level send errnos:
// EBADF/ENOTSOCK mean the datagram socket handle itself is gone. Windows
// overrides this with native Winsock matching (ping_windows.go) — Go's
// EBADF/ENOTSOCK sentinels are synthetic APPLICATION_ERROR constants there
// that Winsock never returns. The portable closed-conn checks stay in
// isBrokenSendErr (ping.go).
// History: docs/DECISIONS.md → m12-windows-broken-send-err
func isPlatformBrokenSendErr(err error) bool {
	return errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.ENOTSOCK)
}

// isPlatformTransientRecvErr reports Linux receive errors that can be
// retried without treating the socket as broken. Both raw and datagram
// readers use this same classifier.
func isPlatformTransientRecvErr(err error) bool {
	return errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOBUFS)
}

// dgramBootAttempts / dgramBootRetryBase cap the boot retry loop in
// retryOpenDgram (ping.go). They live per-platform: Windows defines them in
// ping_windows.go (the boot-retry path is Windows-only; Linux carries them
// so retryOpenDgram compiles everywhere).
const (
	dgramBootAttempts  = 10
	dgramBootRetryBase = 500 * time.Millisecond
)

// linuxDgram: unprivileged SOCK_DGRAM ICMP via x/net/icmp (the Linux
// datagram path). The kernel fills in the ICMP identifier itself, so
// replies are dispatched by seq + source IP (no constant-ID filter).
//
// x/net/icmp.ListenPacket("udp4", "0.0.0.0") opens the same
// SOCK_DGRAM/IPPROTO_ICMP socket the `ping` binary uses as a normal user
// (gated by the kernel's ping_group_range, NO CAP_NET_RAW, NO root). The
// socket integrates with the netpoller: Close() wakes a blocked ReadFrom,
// so no Poll loop is needed. A hand-rolled dgramTransport (raw syscall +
// SOCK_NONBLOCK + unix.Poll loop) is unnecessary: it would exist because a
// comment in ping.go claims Message.Marshal() cannot write to the datagram
// socket — that claim is inaccurate (the round-trip works empirically, and
// the kernel overwrites the ID as expected).
//
// This type implements the shared dgramState interface (run + stop), so
// the portable Engine in ping.go drives it without knowing about sockets.
type linuxDgram struct {
	conn *icmp.PacketConn

	// readFn is the read implementation readDgram drives. It is a field
	// (not a direct conn.ReadFrom call) so a test can inject a fatal
	// error and deterministically verify the restart path — see
	// TestFix_ICMPReaderRestartsAfterFatalError. Set in newLinuxDgram;
	// Engine literals in unit tests that only exercise deliver() never
	// touch it.
	readFn func(buf []byte) (int, net.Addr, error)
}

func newLinuxDgram() (*linuxDgram, error) {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return &linuxDgram{conn: c, readFn: c.ReadFrom}, nil
}

func (t *linuxDgram) send(dst net.IP, seq uint16) error {
	// x/net/icmp: marshal a full message (we control seq + payload), then
	// write to the destination. The kernel overwrites the ID on Linux
	// datagram ICMP, so the ID here is a socket-binding key the kernel
	// manages, not an application-level filter.
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{ID: int(probeID), Seq: int(seq), Data: probePayload},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	_, err = t.conn.WriteTo(wb, &net.UDPAddr{IP: dst})
	return err
}

func (t *linuxDgram) close() error { return t.conn.Close() }

// run starts the reader goroutine, tracked by the Engine's wg so Close()
// can block until it has stopped.
func (t *linuxDgram) run(e *Engine) {
	// Shared supervisor (ping.go): restart after an unexpected stop, back
	// off + give up after readerGiveUpStreak immediate failures, and record
	// the give-up (readerGaveUp → EngineDead). This loop had no
	// immediate-failure cap — a permanently dead socket restarted the reader
	// once per readerRestartDelay forever, spamming the log. The raw reader
	// already had the cap; now all three share it.
	runReaderSupervisor(e, "linux dgram", func(backoff time.Duration) { t.readDgram(e, backoff) })
}

// stop closes the socket, which unblocks the reader's pending ReadFrom
// (the netpoller delivers net.ErrClosed). Engine.Close calls this BEFORE
// wg.Wait() — a blocking receive is not woken by the done channel alone,
// so the conn must go first. This is the same pattern as the Windows
// datagram path (stop closes the handle) and the raw transport (stop
// closes the conn).
func (t *linuxDgram) stop() { _ = t.conn.Close() }

// readDgram is the reader for the datagram socket. The kernel strips the
// IP header and demuxes by the per-socket identifier, so replies are
// dispatched by seq + source IP. The socket is managed by the netpoller:
// a ready reply wakes ReadFrom immediately (no RTT impact), EINTR is
// retried internally (the v0.1.21 SIGURG bug is gone — the netpoller
// handles it), and Close() (called by stop) returns net.ErrClosed, so the
// reader always terminates.
func (t *linuxDgram) readDgram(e *Engine, backoff time.Duration) {
	atomic.StoreInt32(&e.readerAlive, 1)
	defer atomic.StoreInt32(&e.readerAlive, 0)
	buf := make([]byte, 1500)
	for {
		// Stop signal first, every iteration — so a busy socket still exits.
		select {
		case <-e.done:
			return
		default:
		}
		read := t.readFn
		if read == nil {
			read = t.conn.ReadFrom
		}
		n, addr, err := read(buf)
		if err != nil {
			// Known transient/per-packet errors: continue (a burst must
			// not feed the supervisor's give-up streak).
			// History: docs/DECISIONS.md ->
			// m-batch-20261214-m9-transient-recv-errors.
			if isPlatformTransientRecvErr(err) {
				// m-3: brief backoff — a SUSTAINED ENOBUFS/EAGAIN must not
				// tight-spin a core; the select keeps shutdown immediate.
				select {
				case <-e.done:
					return
				case <-time.After(backoff):
				}
				continue
			}
			// errors.Is, not ==: ReadFrom wraps it in a *net.OpError.
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("pulsemon: icmp reader (linux dgram): read: %v (reader stopping)", err)
			}
			return
		}
		rm, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		em, isEcho := rm.Body.(*icmp.Echo)
		if !isEcho {
			continue
		}
		// The kernel overwrites the ID, so we can't filter by ID.
		// Dispatch by seq + source IP (the same invariant as the old
		// hand-rolled code). The source IP comes from the ReadFrom
		// address.
		if ua, ok := addr.(*net.UDPAddr); ok && ua.IP != nil {
			e.deliver(uint16(em.Seq), ua.IP)
		}
	}
}

// openDgram is the Linux implementation of the shared datagram opener (see
// ping.go). It returns the dgramState driver plus the send/close funcs the
// Engine uses for the datagram path. closeFn is a no-op: the conn is closed
// by stop() (before the reader wait), so the post-wait close in
// Engine.Close must not run again (same pattern as the Windows datagram
// path).
func openDgram(ctx context.Context) (dgramState, sendFunc, closeFunc, error) {
	t, err := newLinuxDgram()
	if err != nil {
		return nil, nil, nil, err
	}
	return t, t.send, func() error { return nil }, nil
}
