//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// winDgram: unprivileged SOCK_DGRAM ICMP on Windows — the same socket kind
// ping.exe uses as a normal user (no admin, no CAP_NET_RAW). The Windows IP
// driver demuxes echo replies to the socket by the ICMP identifier, so we set
// a constant ID (probeID) in every request; replies are then dispatched by
// seq + source IP (the source-IP check in Engine.deliver stops cross-sensor
// misattribution — the same invariant as the Linux datagram path).
//
// Unlike Linux, the reader uses a BLOCKING Recvfrom: closing the handle from
// Close() (via stop) is what unblocks a pending receive (Winsock returns
// WSAENOTSOCK), so no Poll loop is needed here. This is simpler than the Linux
// path and sidesteps the SIGURG/EINTR trap entirely.
type winDgram struct {
	fd windows.Handle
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
	return &winDgram{fd: fd}, nil
}

func (t *winDgram) send(dst net.IP, seq uint16) error {
	// Full ICMP echo request: 8-byte header + payload, incl. checksum. The ID
	// is set to probeID — the Windows driver uses it to demux replies to our
	// socket (unlike Linux, the kernel does NOT overwrite the ID).
	msg := make([]byte, 8+len(probePayload))
	msg[0] = 8                                   // ICMPTypeEcho
	binary.BigEndian.PutUint16(msg[4:], probeID) // ID (driver demux key)
	binary.BigEndian.PutUint16(msg[6:], seq)     // seq
	copy(msg[8:], probePayload)
	binary.BigEndian.PutUint16(msg[2:], icmpChecksum(msg))

	addr := &windows.SockaddrInet4{}
	copy(addr.Addr[:], dst.To4())
	return windows.Sendto(t.fd, msg, 0, addr)
}

func (t *winDgram) close() error { return windows.Closesocket(t.fd) }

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

// run starts the reader goroutine, tracked by the Engine's wg so Close() can
// block until it has stopped.
func (t *winDgram) run(e *Engine) {
	e.wg.Add(1)
	// Capture the restart delay BEFORE spawning: the repo's -race rule
	// forbids reading a package var (tests swap it) inside a spawned
	// goroutine — the reader outlives the test's restore, and the
	// unsynchronized read/write is a data race the detector flags.
	delay := readerRestartDelay
	go func() {
		defer e.wg.Done()
		// Supervisor loop, mirroring the Linux dgram
		// reader and the raw reader: readDgram returns on done (clean) or
		// an unexpected Recvfrom error (WSAENOBUFS, a driver-raised
		// WSAECONNRESET, ...). An unsupervised exit would turn EVERY later
		// probe into a silent false loss — sensors all read down, healthz
		// still reports unprivileged-datagram — until process restart.
		// Come back after the shared restart delay unless we are closing;
		// Engine.Close closes done BEFORE stop() and wg.Wait(), so a
		// shutdown-stopped reader exits on the done case.
		for {
			t.readDgram(e)
			select {
			case <-e.done:
				return
			case <-time.After(delay):
				log.Printf("pulsemon: icmp reader (win dgram) restarted after an unexpected stop")
			}
		}
	}()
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
func (t *winDgram) readDgram(e *Engine) {
	atomic.StoreInt32(&e.readerAlive, 1)
	defer atomic.StoreInt32(&e.readerAlive, 0)
	buf := make([]byte, 1500)
	for {
		select {
		case <-e.done:
			return
		default:
		}
		n, from, err := windows.Recvfrom(t.fd, buf, 0)
		if err != nil {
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
		if n >= 8 && buf[0] == 0 { // ICMPTypeEchoReply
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
		windows.WSAEINVAL,
		windows.WSAEAFNOSUPPORT,
	} {
		if errors.Is(err, fatal) {
			return true
		}
	}
	return false
}
