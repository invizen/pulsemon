//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// winDgram: unprivileged SOCK_DGRAM ICMP on Windows — the same socket kind
// ping.exe uses as a normal user (no admin, no CAP_NET_RAW). The Windows IP
// driver demuxes echo replies to the socket by the ICMP identifier, so we set
// a per-engine random ID (winDgram.id) in every request; replies are then
// dispatched by seq + source IP (the source-IP check in Engine.deliver stops cross-sensor
// misattribution — the same invariant as the Linux datagram path).
//
// Unlike Linux, the reader uses a BLOCKING Recvfrom: closing the handle from
// Close() (via stop) is what unblocks a pending receive (Winsock returns
// WSAENOTSOCK), so no Poll loop is needed here. This is simpler than the Linux
// path and sidesteps the SIGURG/EINTR trap entirely.
//
// fd is a RAW windows.Handle — unlike Linux's *icmp.PacketConn it has no
// reference-counted fdMutex, so a Closesocket racing a Sendto could hit a
// REUSED handle value (another socket the process opened in between).
// mu + closed serialize them: send holds RLock across Sendto, close takes the
// write lock, flips closed and only then closes the handle, and every later
// send / reader iteration sees closed and refuses. The blocking Recvfrom
// cannot hold the lock (close must be able to unblock it), so the reader
// snapshots fd under RLock immediately before the call; the residual window
// (a handle closed and re-issued between snapshot and syscall) is the
// accepted floor without a Windows host to prove a timeout-based redesign.
// id is the echo ID, random per engine (newRawEchoID) so two instances or
// tests on one Windows host do not share a demux key.
// History: docs/DECISIONS.md → m4-windgram-close-race-and-random-echo-id
type winDgram struct {
	mu     sync.RWMutex
	fd     windows.Handle
	closed bool
	id     uint16
}

func newWinDgram() (*winDgram, error) {
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_DGRAM, windows.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	if err := windows.Bind(fd, &windows.SockaddrInet4{}); err != nil {
		_ = windows.Closesocket(fd)
		return nil, err
	}
	return &winDgram{fd: fd, id: newRawEchoID()}, nil
}

func (t *winDgram) send(dst net.IP, seq uint16) error {
	// Full ICMP echo request: 8-byte header + payload, incl. checksum. The ID
	// is set to t.id — the Windows driver uses it to demux replies to our
	// socket (unlike Linux, the kernel does NOT overwrite the ID).
	msg := make([]byte, 8+len(probePayload))
	msg[0] = 8                                // ICMPTypeEcho
	binary.BigEndian.PutUint16(msg[4:], t.id) // ID (driver demux key)
	binary.BigEndian.PutUint16(msg[6:], seq)  // seq
	copy(msg[8:], probePayload)
	binary.BigEndian.PutUint16(msg[2:], icmpChecksum(msg))

	v4 := dst.To4()
	if v4 == nil {
		// An IPv6 (or nil) destination would copy NOTHING into addr.Addr,
		// silently sending the probe to 0.0.0.0. Refuse it: the caller
		// treats a send error as a per-target loss (not a broken socket).
		return fmt.Errorf("winDgram.send: destination %v is not IPv4", dst)
	}
	addr := &windows.SockaddrInet4{}
	copy(addr.Addr[:], v4)
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		// Same errno a Sendto on the closed handle produced, so the
		// broken-send classifier (isPlatformBrokenSendErr) behaves as before.
		return windows.WSAENOTSOCK
	}
	return windows.Sendto(t.fd, msg, 0, addr)
}

// close is idempotent: the first call closes the handle under the write
// lock (waiting out any in-flight Sendto), later calls are no-ops.
func (t *winDgram) close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	return windows.Closesocket(t.fd)
}

// isPlatformBrokenSendErr reports the WINDOWS engine-level send errnos:
// winDgram.send calls windows.Sendto directly, so an invalidated socket
// surfaces NATIVE Winsock errnos (WSAENOTSOCK/WSAEBADF/WSANOTINITIALISED),
// never Go's EBADF/ENOTSOCK sentinels — those map to synthetic
// APPLICATION_ERROR constants (0x20000000+) on Windows that Winsock never
// returns. Matching the sentinels here would leave every broken-socket
// probe unclassified: sensors flip to false "error" outages instead of
// "warning" + healthz degraded.
// History: docs/DECISIONS.md → m12-windows-broken-send-err
func isPlatformBrokenSendErr(err error) bool {
	return errors.Is(err, windows.WSAENOTSOCK) ||
		errors.Is(err, windows.WSAEBADF) ||
		errors.Is(err, windows.WSANOTINITIALISED)
}

// isPlatformTransientRecvErr reports Windows receive errors that can be
// retried without treating the socket as broken. The raw reader in ping.go
// uses this Winsock classifier too, rather than POSIX errno sentinels.
func isPlatformTransientRecvErr(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.WSAEMSGSIZE) ||
		errors.Is(err, windows.WSAENOBUFS) ||
		errors.Is(err, windows.WSAEINTR) ||
		errors.Is(err, windows.WSAEWOULDBLOCK)
}

// run starts the reader goroutine, tracked by the Engine's wg so Close() can
// block until it has stopped.
func (t *winDgram) run(e *Engine) {
	// Shared supervisor (ping.go): same restart + immediate-failure cap as
	// the Linux dgram and raw readers. readDgram returns on done (clean) or
	// an unexpected Recvfrom error (WSAENOBUFS, a driver-raised WSAECONNRESET,
	// ...); the supervisor gives up after readerGiveUpStreak immediate
	// failures and records it (readerGaveUp → EngineDead), so a dead reader
	// is healthz-visible instead of a silent false-loss machine.
	runReaderSupervisor(e, "win dgram", func(backoff time.Duration) { t.readDgram(e, backoff) })
}

// stop closes the socket, which unblocks the reader's pending Recvfrom
// (Winsock returns WSAENOTSOCK). Engine.Close calls this BEFORE wg.Wait() — a
// blocking receive is not woken by the done channel alone, so the handle must
// go first.
func (t *winDgram) stop() { _ = t.close() }

// readDgram is the reader for the Windows datagram socket: a blocking
// Recvfrom loop. A ready reply returns immediately (no RTT impact); the done
// channel gives a fast exit between reads; and Close() (via stop) closes the
// handle to unblock a pending receive, so the reader always terminates.
func (t *winDgram) readDgram(e *Engine, backoff time.Duration) {
	atomic.StoreInt32(&e.readerAlive, 1)
	defer atomic.StoreInt32(&e.readerAlive, 0)
	buf := make([]byte, 1500)
	for {
		select {
		case <-e.done:
			return
		default:
		}
		t.mu.RLock()
		fd, closed := t.fd, t.closed
		t.mu.RUnlock()
		if closed {
			return
		}
		n, from, err := windows.Recvfrom(fd, buf, 0)
		if err != nil {
			// Known transient/per-packet errors (an ICMP unreachable
			// surfacing as 10054 on the datagram socket, an oversized
			// reply, a receive-buffer overrun): continue — the socket is
			// fine. A burst of them must not feed the supervisor's
			// give-up streak. History: docs/DECISIONS.md ->
			// m-batch-20261214-m9-transient-recv-errors.
			if isPlatformTransientRecvErr(err) {
				// m-3: brief backoff — a SUSTAINED WSAENOBUFS must not
				// tight-spin a core; the select keeps shutdown immediate.
				select {
				case <-e.done:
					return
				case <-time.After(backoff):
				}
				continue
			}
			// WSAENOTSOCK (the handle was closed by stop) is the normal
			// shutdown path — exit quietly. Any other error stops the reader
			// (logged, never silent: a dead probe path must leave a trace).
			select {
			case <-e.done:
				return
			default:
			}
			log.Printf("pulsemon: icmp reader (win dgram): recvfrom: %v (reader stopping)", err)
			return
		}
		// Echo reply (type 0), code 0, and OUR probe ID. The Windows driver
		// demuxes by ID, so a foreign echo reply (another process's ping, a
		// spoofed packet) is rejected here instead of being delivered as a
		// probe success. The payload prefix is NOT checked: every probe sends
		// the identical constant payload, so it cannot distinguish probes, and
		// a driver that clips the payload would turn the check into false
		// losses (unverifiable without a Windows host).
		if n >= 8 && buf[0] == 0 && buf[1] == 0 && binary.BigEndian.Uint16(buf[4:]) == t.id {
			seq := binary.BigEndian.Uint16(buf[6:])
			if sa, ok := from.(*windows.SockaddrInet4); ok {
				src := make(net.IP, 4)
				copy(src, sa.Addr[:])
				e.deliver(seq, src)
			}
		}
	}
}

// dgramBootAttempts and dgramBootRetryBase cap the boot-retry loop in
// retryOpenDgram (ping.go): at boot a Windows service can start before the
// network stack is ready, and the first ICMP datagram socket open then fails
// transiently. Linear backoff (500ms * attempt) across 10 attempts tops out
// at 22.5s — long enough for the stack, short enough to stay out of healthz.
const (
	dgramBootAttempts  = 10
	dgramBootRetryBase = 500 * time.Millisecond
)

// openDgram is the Windows implementation of the shared datagram opener (see
// ping.go). closeFn is a no-op: the handle is closed by stop() (before the
// reader wait), so the post-wait close in Engine.Close must not run again.
//
// At boot a Windows service can start before the network stack is ready, and
// the first ICMP datagram socket open then fails transiently. The retry loop
// lives in retryOpenDgram (ping.go): it is interruptible by ctx and bails
// immediately on non-transient Winsock errors. The service runs as a virtual
// account that CANNOT open the raw fallback (SOCK_RAW needs elevation), so
// this retry is the effective last line for ICMP — a socket that never opens
// means no probes at all, not a degraded transport.
func openDgram(ctx context.Context) (dgramState, sendFunc, closeFunc, error) {
	return retryOpenDgram(ctx, func() (dgramState, sendFunc, closeFunc, error) {
		t, err := newWinDgram()
		if err != nil {
			return nil, nil, nil, err
		}
		return t, t.send, func() error { return nil }, nil
	}, isFatalWinsockErr)
}

// isFatalWinsockErr reports whether err is a non-transient Winsock error:
// retrying would fail identically, so the boot retry loop aborts at once.
// Transient boot errors (e.g. WSAETIMEDOUT, WSAECONNRESET) are NOT fatal.
func isFatalWinsockErr(err error) bool {
	for _, fatal := range []syscall.Errno{
		windows.WSAEACCES,
		windows.WSAEPROTONOSUPPORT,
		windows.WSAESOCKTNOSUPPORT,
		windows.WSAEINVAL,
		windows.WSAEAFNOSUPPORT,
	} {
		if errors.Is(err, fatal) {
			return true
		}
	}
	return false
}
