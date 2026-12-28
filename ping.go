package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sync/singleflight"
)

// One shared ICMP socket for the whole process.
//
// TWO TRANSPORTS, same architecture (one socket, one reader goroutine,
// seq-dispatched replies, source-IP verification — the fix that stopped
// replies being attributed to the wrong sensor under load):
//
//  1. "unprivileged-datagram" (preferred): a SOCK_DGRAM / IPPROTO_ICMP
//     socket — the same kind the `ping` binary uses as a normal user. On
//     Linux it is gated by the kernel's `ping_group_range` (NO CAP_NET_RAW,
//     NO root); on Windows the IP driver allows it for any user. The
//     datagram driver is platform-specific (ping_linux.go / ping_windows.go)
//     and implements the dgramState interface below.
//
//  2. "raw" (fallback): icmp.ListenPacket("ip4:icmp") — SOCK_RAW, needs
//     root / CAP_NET_RAW (Linux) or an elevated process (Windows). Kept so
//     the tool also works where the datagram socket is unavailable.
//
// EngineMode() reports which transport is active (shown in /api/healthz).
const (
	probeID     = 0x5a11
	payloadSize = 32 // max probe payload in bytes (probePayload must fit within this)
)

// rawEchoID is the ICMP echo ID used ONLY by the raw transport: a per-process random value so two raw instances in the same
// netns can't cross-accept each other's replies (a fixed 0x5a11 would be
// a shared, guessable filter key). Windows datagram (winDgram) also uses
// a per-engine random ID (newRawEchoID) and filters replies on it.
// Only Linux datagram relies on the kernel-assigned ID: it keeps the
// fixed probeID because the kernel demuxes datagram replies to the
// socket by that ID, so there it is a socket-binding key, not an
// application-level filter.
var rawEchoID = newRawEchoID()

func newRawEchoID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return probeID // crypto/rand unavailable: fall back to the constant
	}
	return binary.BigEndian.Uint16(b[:])
}

// probePayload is the ICMP echo payload: a fixed human-readable identifier.
// Its size is bounded by payloadSize (enforced in init) so the on-wire
// echo request stays well under any MTU concern.
var probePayload = []byte("PULSEMON-PING-0123456789ABCDEF") // 30 bytes, <= payloadSize

func init() {
	// Enforce the payload cap at startup: a future edit that lengthens the
	// identifier past payloadSize would otherwise silently send an oversized
	// ICMP echo payload, so fail loudly instead.
	if len(probePayload) > payloadSize {
		panic(fmt.Sprintf("ping: probePayload is %d bytes, exceeds max payloadSize %d", len(probePayload), payloadSize))
	}
}

type PingResult struct {
	RTT        time.Duration
	Lost       bool
	Error      error
	ResolvedIP string
	// Broken is true when the probe could not even be ATTEMPTED because the
	// ICMP engine itself is unusable (socket closed/invalid, no transport).
	// A per-target send failure (ENETUNREACH, EHOSTUNREACH, a netfilter EPERM)
	// is NOT broken: it is simply a lost probe for that one sensor.
	Broken bool
	// DNS is true when the probe was lost at the NAME-RESOLUTION step —
	// the target IP could not be determined (resolver down, NXDOMAIN,
	// lookup timeout) — as opposed to a packet loss against a resolved IP.
	// It is surfaced on the probe row (probes.dns_error) so a dead local
	// resolver reads as "DNS failure", not "N hosts down".
	DNS bool
}

// isBrokenSendErr reports whether a send error means the shared ICMP socket
// itself is unusable (as opposed to a problem reaching one particular target).
// Only engine-level failures may degrade OTHER sensors' status; treating a
// per-target error (a withdrawn VPN route, say) as engine-wide would flag
// every concurrently-probed sensor as "warning".
// Platform errno matching lives in isPlatformBrokenSendErr (ping_linux.go /
// ping_windows.go): Winsock returns native WSA* errnos that Go's EBADF/
// ENOTSOCK sentinels never equal on Windows. The portable closed-conn checks
// stay here — every platform's net stack returns them.
// History: docs/DECISIONS.md → m12-windows-broken-send-err
func isBrokenSendErr(err error) bool {
	return isPlatformBrokenSendErr(err) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}

// pendingPing is one in-flight probe; the reader delivers its RTT by key.
type pendingPing struct {
	start time.Time
	ch    chan time.Duration
}

// pingKey uniquely identifies an in-flight probe. The sequence number alone
// is not enough: a 16-bit seq recycles every 65536 pings, and a stale reply
// (latency > timeout) arriving after the slot was handed to a NEW probe
// would, with a seq-only key, be looked up against the new probe and —
// because deliver() removed the entry before its source-IP check ran —
// prematurely evict the new probe's slot, dropping its genuine reply as a
// false loss. Keying by seq + destination makes a reply only ever match the
// probe that actually sent to that destination.
type pingKey struct {
	seq uint16
	dst netip.Addr // normalized (v4 as 4-byte, v6 as 16-byte); comparable, no per-ping alloc
}

// mkKey builds the map key, normalizing the IP to its 4-byte form so a
// 16-byte IPv4-in-IPv6 source (possible from the raw transport) matches the
// 4-byte destination stored at send time. IPv6 (To4() nil) falls back to the
// full string, which never collides with a 4-byte key.
func mkKey(seq uint16, ip net.IP) pingKey {
	// netip.Addr is a comparable value type — keying on it eliminates
	// the per-ping string allocation the old v4.String() / ip.String() made.
	if v4 := ip.To4(); v4 != nil {
		a, _ := netip.AddrFromSlice(v4)
		return pingKey{seq: seq, dst: a}
	}
	a, _ := netip.AddrFromSlice(ip)
	return pingKey{seq: seq, dst: a}
}

var (
	pendingMu sync.Mutex
	pending   = map[pingKey]*pendingPing{}

	// Monotonic counter of send errors since start.
	probeErrCount atomic.Int64
)

// LastProbeError returns a human-readable description of the current
// shared-socket send-error state, or "" if none. probeErrCount tracks
// ENGINE-LEVEL send failures (see isBrokenSendErr) SINCE the last successful
// send (reset on success, see Ping); per-target failures are not counted. A
// non-empty value means ICMP sends are CURRENTLY failing (e.g. no
// CAP_NET_RAW and no ping_group_range, or the socket is unavailable) rather
// than any sensor being down. A single transient failure (e.g. the first
// probe at boot, before the network is up) no longer pins this forever.
func LastProbeError() string {
	if probeErrCount.Load() == 0 {
		return ""
	}
	return fmt.Sprintf("%d pulse send failures since the last success (ICMP socket unavailable?)",
		probeErrCount.Load())
}

// ---------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------

type sendFunc func(dst net.IP, seq uint16) error
type closeFunc func() error

// dgramState is the platform-specific unprivileged-datagram transport driver:
// the socket handle plus the reply-reader it runs. Implemented in
// ping_linux.go (x/net/icmp netpoller-driven ReadFrom) and ping_windows.go
// (blocking Recvfrom). The portable Engine drives it through this interface
// so the platform socket details never leak into the shared code.
type dgramState interface {
	// run starts the reader goroutine (the Engine tracks it via its wg).
	run(e *Engine)
	// stop interrupts the reader's blocking read so it can exit. Engine.Close
	// calls this BEFORE wg.Wait(). Linux: closes the conn (netpoller wakes
	// the blocked ReadFrom with net.ErrClosed). Windows: closes the handle,
	// which unblocks Recvfrom.
	stop()
}

// rawTransport: SOCK_RAW via x/net/icmp (root / CAP_NET_RAW / elevated).
type rawTransport struct {
	conn *icmp.PacketConn
}

func newRawTransport() (*rawTransport, error) {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return &rawTransport{conn: c}, nil
}

func (t *rawTransport) send(dst net.IP, seq uint16) error {
	// x/net/icmp: marshal a full message (we control ID + seq), then write
	// to the destination.
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		// Per-process random ID — the raw reader matches this exact
		// value, so a second raw instance in the netns is filtered out.
		Body: &icmp.Echo{ID: int(rawEchoID), Seq: int(seq), Data: probePayload},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	_, err = t.conn.WriteTo(wb, &net.IPAddr{IP: dst})
	return err
}

func (t *rawTransport) close() error { return t.conn.Close() }

// icmpChecksum computes the ICMP one's-complement checksum (RFC 1071 / RFC
// 792) over a message. Each 16-bit half-word is read big-endian (byte order
// independent); a trailing odd byte is placed in the HIGH-order position
// (<< 8), which is the canonical network-order padding. The final fold is the
// standard two-step end-around carry: the first fold brings a 32-bit sum under
// 2^17, the second clears the remaining carry, and the uint16() on return
// drops any residual carry bit.
//
// Why hand-rolled: x/net/icmp's checksum is UNEXPORTED (message.go
// `func checksum`, no public Checksum symbol). The Windows datagram
// transport (ping_windows.go) hand-builds the raw packet at the byte level
// and needs this. The Linux datagram transport now uses x/net/icmp
// (Message.Marshal, which has its own checksum), and the raw transport
// (rawTransport.send) also uses Message.Marshal — so this function exists
// only for the Windows datagram path.
//
// NOTE: the previous odd-length handling was already correct — this is the
// canonical form, not a bug fix. TestIcmpChecksumMatchesReference locks it
// against an independent reference across every length (odd and even).
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	return ^uint16(sum)
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

type Engine struct {
	send    sendFunc
	closeFn closeFunc
	isDgram bool
	mode    string

	// Concrete handles for the reader goroutine (exactly one is set): dgram
	// (the platform datagram driver, nil in raw mode) or rawConn.
	dgram   dgramState
	rawConn *icmp.PacketConn

	// wg tracks the reply-reader goroutine so Close() can block until it has
	// actually stopped. Without it, Close() returns the instant the socket
	// closes while the reader is still unwinding — and deliver() targets the
	// package-global pending map, so a not-fully-stopped reader is a hazard
	// for anyone who creates/destroys engines (tests, future code). The reader
	// exits when the socket closes (Recvfrom/ReadFrom return an error), so the
	// wait is bounded. closeOnce guards against a double close.
	wg        sync.WaitGroup
	closeOnce sync.Once

	// done is closed by Close() to signal the reader to exit. The Linux
	// reader is netpoller-managed (Close() wakes a blocked ReadFrom with
	// net.ErrClosed), but it still checks done every iteration so a busy
	// socket exits promptly; the Windows blocking reader is unblocked by
	// the handle close in stop(). (Closing the fd alone does NOT wake a
	// goroutine blocked in a raw blocking Recvfrom on Linux — which is why
	// the Linux transport goes through the netpoller instead.)
	done chan struct{}

	// readerAlive tracks whether the reader goroutine is currently running
	// (set in the platform readDgram, cleared on return). Used by tests to
	// detect the silent-exit regression.
	readerAlive int32 // atomic

	// readerGaveUp records that the reply reader quit for good after
	// readerGiveUpStreak immediate failures (a broken socket). EngineDead()
	// surfaces it to healthz — the same silent failure mode as a failed open:
	// server up, healthz "ok", no pings.
	readerGaveUp atomic.Bool
}

// retryOpenDgram runs open attempt after attempt with a growing backoff,
// aborting immediately when ctx is done (shutdown / cancel) and bailing
// immediately when isFatal reports a non-transient error — a configuration
// error must not burn the full boot retry budget while SharedEngine holds
// the init lock. Returns the last error.
func retryOpenDgram(ctx context.Context, open func() (dgramState, sendFunc, closeFunc, error), isFatal func(error) bool) (dgramState, sendFunc, closeFunc, error) {
	var lastErr error
	for attempt := 0; attempt < dgramBootAttempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(dgramBootRetryBase * time.Duration(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, nil, nil, ctx.Err()
			case <-timer.C:
			}
		}
		t, send, closeFn, err := open()
		if err == nil {
			return t, send, closeFn, nil
		}
		lastErr = err
		if isFatal(err) {
			return nil, nil, nil, err
		}
	}
	return nil, nil, nil, lastErr
}

// NewEngine opens the shared ICMP socket: datagram (unprivileged) first,
// raw (root/CAP_NET_RAW) as fallback. Failing both means ICMP cannot work
// on this host at all.
func NewEngine(ctx context.Context) (*Engine, error) {
	if d, send, closeFn, err := openDgram(ctx); err == nil {
		return &Engine{send: send, closeFn: closeFn, isDgram: true, mode: "unprivileged-datagram", dgram: d, done: make(chan struct{})}, nil
	} else {
		// A cancelled ctx (shutdown racing the boot retry) must NOT spin up
		// the raw fallback: the caller is going away, and opening a raw
		// socket during shutdown can only strand it.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fmt.Fprintf(os.Stderr, "pulsemon: datagram ICMP socket unavailable (%v); falling back to raw\n", err)
	}
	if t, err := newRawTransport(); err == nil {
		return &Engine{send: t.send, closeFn: t.close, isDgram: false, mode: "raw", rawConn: t.conn, done: make(chan struct{})}, nil
	} else {
		return nil, fmt.Errorf("%w (need root/CAP_NET_RAW or ping_group_range): %w", errNoIcmpTransport, err)
	}
}

// Mode reports the active transport: "unprivileged-datagram" or "raw".
func (e *Engine) Mode() string { return e.mode }

// Close stops the engine: it signals the reader to exit (done), then
// interrupts the reader's blocking read, then blocks until the reader
// goroutine has actually stopped. The interruption is transport-specific:
//
//   - datagram: stop() — closes the conn (Linux: netpoller wakes the
//     blocked ReadFrom with net.ErrClosed) or the handle (Windows:
//     unblocks the blocking Recvfrom). Both happen before wg.Wait().
//     The post-wait closeFn is a no-op (the conn/handle is already
//     closed by stop()).
//   - raw: ReadFrom blocks indefinitely and is NOT woken by the done
//     channel alone — closing the conn is what makes it return
//     net.ErrClosed. The conn must be closed BEFORE the wait for this
//     transport (closing AFTER wg.Wait() would deadlock: wait for the
//     reader ⇄ reader waits for the close).
//
// wg.Wait() guarantees no stale reader is left delivering into the
// package-global pending map. Safe to call when run() was never called (no
// reader to wait for) and safe to call twice (closeOnce).
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.closeDone()
		if e.isDgram {
			if e.dgram != nil {
				e.dgram.stop()
			}
		} else if e.closeFn != nil {
			// raw transport: closing the conn is the wake-up, so it must
			// happen before wg.Wait(), not after.
			_ = e.closeFn()
		}
		e.wg.Wait()
		if e.isDgram && e.closeFn != nil {
			_ = e.closeFn()
		}
	})
}

// deliver hands a reply's RTT to its waiting probe. Called by the reader
// goroutine. The compound (seq, destination) key IS the source check: a
// reply's src is part of its lookup key, so a stale reply that recycled a
// seq can only match a slot for the destination it actually came from —
// cross-destination stale replies miss the map and are dropped without
// evicting the live probe's entry (the eviction bug a seq-only key has).
// A redundant p.dst.Equal(src) check
// after the lookup was unconditionally true (net.IP.Equal normalizes the
// same v4-in-v6 forms the key normalizes) and was removed as dead.
func (e *Engine) deliver(seq uint16, src net.IP) {
	key := mkKey(seq, src)
	pendingMu.Lock()
	p, ok := pending[key]
	if ok {
		delete(pending, key)
	}
	pendingMu.Unlock()
	if !ok {
		return
	}
	select {
	case p.ch <- time.Since(p.start):
	default:
	}
}

// closeDone closes the stop-signal channel exactly once (nil-safe:
// test-constructed engines that never set done are handled).
func (e *Engine) closeDone() {
	if e.done != nil {
		close(e.done)
	}
}

// run starts the single reply-reader goroutine for the active transport,
// tracked by wg so Close() can wait for it to finish.
func (e *Engine) run() {
	if e.done == nil {
		e.done = make(chan struct{})
	}
	if e.isDgram {
		// The platform datagram driver starts (and wg-tracks) its own reader.
		if e.dgram != nil {
			e.dgram.run(e)
		}
		return
	}
	runReaderSupervisor(e, "raw", e.readRaw)
}

// readerGiveUpStreak is how many near-immediate read failures in a row make
// the supervisor declare the socket broken and stop restarting the reader.
const readerGiveUpStreak = 5

// runReaderSupervisor drives a blocking reader (readRaw, or a platform
// readDgram) for the engine's lifetime, tracked by e.wg so Close() can wait
// for it. After an unexpected stop it restarts the reader post-restartDelay;
// a read that returns almost immediately means the socket is broken, so it
// backs off on a streak and gives up for good after readerGiveUpStreak of
// them (the old fixed-rate loop would spin forever and spam the log). The
// give-up is recorded on the engine (readerGaveUp) so EngineDead() surfaces
// it to healthz: an unsupervised dead reader is the silent failure mode —
// server up, healthz "ok", no pings.
//
// The restart delay and transient backoff are captured BEFORE spawning: the
// repo's -race rule forbids reading package vars (tests swap them) inside a
// spawned goroutine. The backoff is passed into each reader invocation.
func runReaderSupervisor(e *Engine, name string, read func(time.Duration)) {
	e.wg.Add(1)
	delay := readerRestartDelay
	backoff := transientReadBackoff
	go func() {
		defer e.wg.Done()
		immStreak := 0
		for {
			start := time.Now()
			read(backoff)
			select { // read returns on done (clean) or an unexpected error
			case <-e.done:
				return
			default:
			}
			if time.Since(start) < 100*time.Millisecond {
				immStreak++
				if immStreak >= readerGiveUpStreak {
					log.Printf("pulsemon: icmp reader (%s) gave up after %d immediate failures (socket broken)", name, immStreak)
					e.readerGaveUp.Store(true)
					return
				}
				select {
				case <-e.done:
					return
				case <-time.After(time.Duration(immStreak) * delay):
				}
				continue
			}
			immStreak = 0
			select {
			case <-e.done:
				return
			case <-time.After(delay):
				log.Printf("pulsemon: icmp reader (%s) restarted after an unexpected stop", name)
			}
		}
	}()
}

// readerRestartDelay is the pause before a stopped reader goroutine is
// restarted (both transports). A var so tests can shrink it.
var readerRestartDelay = time.Second

// transientReadBackoff is the pause a reader takes before retrying a
// transient receive error (EAGAIN/ENOBUFS class): all three readers
// continue immediately on those, so a SUSTAINED kernel buffer exhaustion
// (ENOBUFS under a flood) tight-spun a core at 100%. The pause rides a
// select on the reader's done channel, so shutdown stays immediate.
var transientReadBackoff = 5 * time.Millisecond

// readRaw is the reader for the raw socket: parse IP/ICMP, filter by our
// constant ID, dispatch by seq (source-IP verified in deliver).
//
// The raw conn is blocking, and Close() closes the connection (before
// waiting for this reader) precisely because that is what makes the pending
// ReadFrom return net.ErrClosed — so this reader always terminates. The done
// check also gives a fast exit between reads.
func (e *Engine) readRaw(backoff time.Duration) {
	atomic.StoreInt32(&e.readerAlive, 1)
	defer atomic.StoreInt32(&e.readerAlive, 0)
	buf := make([]byte, 1500)
	for {
		select {
		case <-e.done:
			return
		default:
		}
		n, src, err := e.rawConn.ReadFrom(buf)
		if err != nil {
			// Known transient/per-packet errors: the socket is fine, this
			// read failed — continue instead of returning. A burst of
			// them must not feed the supervisor's give-up streak (5 in
			// quick succession bricked ICMP until restart).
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
			// errors.Is, not ==: ReadFrom wraps it in a *net.OpError, so the
			// bare sentinel compare never matched.
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("pulsemon: icmp reader (raw): read: %v (reader stopping)", err)
			}
			return
		}
		rm, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		em, isEcho := rm.Body.(*icmp.Echo)
		// rawEchoID, not probeID: the raw reader must match the ID
		// the raw transport sends, which is the per-process random value.
		if !isEcho || em.ID != int(rawEchoID) {
			continue // not ours
		}
		// Payload magic: a raw socket sees EVERY echo
		// reply on the host; the 16-bit ID match alone leaves a 1/65536
		// crosstalk window with any other process that happens to use the
		// same echo ID. The fixed probePayload marker closes it: a reply
		// that does not carry our payload prefix is never ours.
		if !bytes.HasPrefix(em.Data, probePayload) {
			continue
		}
		if src == nil {
			continue
		}
		ipAddr, ok := src.(*net.IPAddr)
		if !ok {
			continue
		}
		e.deliver(uint16(em.Seq), ipAddr.IP)
	}
}

// Ping sends one ICMP echo to dst and waits for the reply. ctx bounds the
// wait: a cancelled ctx (shutdown, sensor remove/restart) returns a loss
// immediately instead of holding the caller until the timeout — this is what
// keeps Run's wg.Wait() (and main's 10s shutdown budget) honest for sensors
// with long timeouts (up to 30s).
func (e *Engine) Ping(ctx context.Context, dst net.IP, timeout time.Duration) PingResult {
	// An already-cancelled/expired ctx must not transmit: the pending
	// insert, the Echo send, the probeErrCount reset and the timer are
	// all wasted work for a caller that gave up, and on a fast reply
	// the select picks p.ch vs ctx.Done() non-deterministically. Mirror
	// the ctx.Done arm's shapes exactly (deadline = clean loss, cancel
	// keeps its error) so the doc contract above holds from the first
	// instruction.
	// History: docs/DECISIONS.md -> m-batch-20261214-m14-ping-ctx-first.
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return PingResult{Lost: true}
		}
		return PingResult{Lost: true, Error: ctx.Err()}
	}
	// A reader that gave up (readerGiveUpStreak immediate failures) will
	// never deliver another reply, yet sends can still succeed — without
	// this gate every probe waits out its timeout and reports an ordinary
	// loss (Broken=false), which deriveStatus treats as real packet loss:
	// the whole ICMP fleet flips to "error" and alerts. Report it as the
	// broken-probe path instead (hold/degrade to warning, banner stays up).
	// History: docs/DECISIONS.md → m1-ping-reader-gave-up
	if e.readerGaveUp.Load() {
		probeErrCount.Add(1)
		return PingResult{Lost: true, Error: errIcmpReaderDead, Broken: true}
	}
	// Sequence is 16-bit (the ICMP field width, RFC 792). The pending map is
	// keyed by (seq, destination), so a reply only ever matches the probe
	// that sent to that destination. Normally the counter's next value is
	// free for this destination, but if a stale probe to the SAME destination
	// (latency > timeout) still occupies that (seq, dst) slot, skip to the
	// next free value — up to 16 tries. Overwriting it would let the stale
	// reply deliver its RTT into the NEW probe's channel (a false success);
	// the destination in the key stops the cross-destination variant. The
	// loop is bounded so a full table can never deadlock on the lock — after
	// 16 misses we fall through and take the next counter value unconditionally.
	seq := uint16(atomic.AddUint32(&seqCounter, 1) & 0xffff)
	key := mkKey(seq, dst)
	p := &pendingPing{ch: make(chan time.Duration, 1)}
	tries := 0
	for ; tries < 16; tries++ {
		pendingMu.Lock()
		if _, busy := pending[key]; !busy {
			// Stamp the start INSIDE the lock, at the publish point: the
			// reader's time.Since(p.start) on a map hit must be ordered
			// against this write (mutex release/acquire is the edge —
			// stamping after the unlock raced the reader per the memory
			// model; fdMutex in the send path made it benign in practice,
			// not in law). Stamping here keeps the RTT free of the slot
			// loop's bookkeeping: the stamp lands the instant the slot is
			// claimed, and only the unlock + send syscall follow.
			p.start = time.Now()
			pending[key] = p
			pendingMu.Unlock()
			break
		}
		pendingMu.Unlock()
		seq = uint16(atomic.AddUint32(&seqCounter, 1) & 0xffff)
		key = mkKey(seq, dst)
	}
	if tries == 16 {
		// Table full: no free (seq, dst) slot in 16 tries. Take the next
		// counter value anyway (least-­bad option here).
		pendingMu.Lock()
		p.start = time.Now()
		pending[key] = p
		pendingMu.Unlock()
	}
	defer func() {
		pendingMu.Lock()
		if cur, ok := pending[key]; ok && cur == p {
			delete(pending, key)
		}
		pendingMu.Unlock()
	}()

	if err := e.send(dst, seq); err != nil {
		if isBrokenSendErr(err) {
			probeErrCount.Add(1)
			return PingResult{Lost: true, Error: err, Broken: true}
		}
		return PingResult{Lost: true, Error: err} // per-target failure: just a loss
	}
	// A successful send proves the socket is usable, so clear the error
	// state: probeErrCount tracks failures SINCE the last success, not the
	// total since start. Without this reset, one transient failure (e.g. the
	// first probe at boot, before the network stack is ready) would pin the
	// "pulsing is broken" banner forever even after ICMP recovers.
	probeErrCount.Store(0)
	// Explicit timer, stopped on every return path. (time.After works on
	// Go 1.23+ — the runtime reclaims an abandoned timer's object early,
	// verified empirically on this toolchain — but an abandoned After
	// timer still occupies the runtime's timer heap until it fires, so a
	// 2ms reply on a 1s timeout parks a useless pending wake-up for ~1s.
	// NewTimer + Stop removes it the instant the probe returns.)
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case d := <-p.ch:
		return PingResult{RTT: d, Lost: false}
	case <-t.C:
		return PingResult{Lost: true}
	case <-ctx.Done():
		// Two shapes of ctx loss. pingHost wraps every probe ctx with
		// WithTimeout(start+timeout) and the reply timer starts only
		// after DNS + send, so the ctx deadline lands no later than the
		// timer — in production THIS arm is the ordinary loss (the
		// timer arm is the deadline-less callers' backstop, e.g.
		// tests). A deadline expiry returns the timer arm's CLEAN
		// shape: an ordinary loss carries no Error (callers read Error
		// only under res.DNS). A CANCELED ctx IS caller-gone-away
		// (shutdown / sensor removed or reconfigured) — keep its error
		// so the caller can tell. ctx.Err() is this ctx's own cause (a
		// parent cancel reports Canceled even on a deadline-carrying
		// child), so no parent inspection is needed.
		// History: docs/DECISIONS.md → ping-deadline-loss-is-clean-loss
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return PingResult{Lost: true}
		}
		return PingResult{Lost: true, Error: ctx.Err()}
	}
}

var seqCounter uint32

var (
	sharedEngineMu   sync.RWMutex
	sharedEngineInst *Engine
	sharedEngineErr  error
	// initSem is the 1-buffered semaphore serializing the one-shot engine
	// open (m-5): acquired via select with ctx.Done, so a caller whose
	// ctx expires (a 1s-timeout PingNow racing the 22.5s Windows boot
	// retry) leaves instead of blocking unconditionally. The open itself
	// still runs under the held slot — serialization is unchanged.
	initSem = make(chan struct{}, 1)
)

// newEngineSeam is the test seam for SharedEngine's one-shot engine open
// (the pattern: deleteRowsBatched, schedPreLeaveSeam): production is
// NewEngine; pins stub it to force open-failure shapes without a real
// socket. SharedEngine must call the seam, never NewEngine directly.
var newEngineSeam = NewEngine

// SharedEngine returns the process-wide ICMP engine, opening it on first use.
// The open is memoized under the write lock: concurrent callers wait for it
// (honoring their ctx — a cancelled probe leaves instead of blocking on the
// one-shot open), and a failed open (both transports down) is cached for the
// process lifetime. Readers (EngineMode/EngineDead) take only the read lock —
// they must never participate in the one-shot init, because a read that wins
// the race would leave (nil engine, nil error) behind.
func SharedEngine(ctx context.Context) (*Engine, error) {
	sharedEngineMu.RLock()
	inst, err := sharedEngineInst, sharedEngineErr
	sharedEngineMu.RUnlock()
	if inst != nil || err != nil {
		return inst, err
	}
	select {
	case initSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-initSem }()
	sharedEngineMu.RLock()
	inst, err = sharedEngineInst, sharedEngineErr
	sharedEngineMu.RUnlock()
	if inst != nil || err != nil {
		return inst, err
	}
	// NewEngine runs WITH the initSem slot held (taken above, released by
	// defer): the slot serializes the one-shot open, and the RLock re-check above
	// catches the instance the first opener published. The Windows
	// boot-retry inside NewEngine can sleep up to 22.5s — healthz never
	// waits on it, because EngineMode/EngineDead take only
	// sharedEngineMu's read lock and never touch initMu.
	e, err := newEngineSeam(ctx)
	if err != nil {
		// a CANCELLED caller ctx (a short-timeout sensor's PingNow at
		// boot, racing the Windows up-to-22.5s retryOpenDgram loop) is not a
		// real engine failure. Caching it would mark ICMP dead for the
		// process lifetime; only a genuine open failure is cached.
		if ctx.Err() == nil {
			sharedEngineMu.Lock()
			if sharedEngineErr == nil {
				sharedEngineErr = err
			}
			sharedEngineMu.Unlock()
		}
		return nil, err
	}
	// start the reader goroutine BEFORE publishing the engine, so a
	// concurrent reader that sees sharedEngineInst != nil never gets an
	// engine whose reader has not started.
	e.run()
	sharedEngineMu.Lock()
	sharedEngineInst = e
	sharedEngineMu.Unlock()
	return e, nil
}

// getSharedConn is kept for the probe worker's startup warm-up. It ensures
// the shared engine (and its reader) is open; in raw mode it returns the
// underlying *icmp.PacketConn, in unprivileged-datagram mode nil with a nil
// error. Callers should only inspect the error.
func getSharedConn(ctx context.Context) (*icmp.PacketConn, error) {
	e, err := SharedEngine(ctx)
	if err != nil {
		return nil, err
	}
	return e.rawConn, nil
}

// EngineMode reports which ICMP transport the shared engine is using
// ("unprivileged-datagram", "raw", or "" if the engine has not started).
// Shown in /api/healthz. Read-lock only: it must observe the state without
// participating in the one-shot init.
func EngineMode() string {
	sharedEngineMu.RLock()
	defer sharedEngineMu.RUnlock()
	if sharedEngineInst != nil {
		return sharedEngineInst.mode
	}
	return ""
}

// EngineDead reports whether the shared ICMP engine cannot probe: either the
// one-shot open failed (BOTH transports: datagram — gid outside
// net.ipv4.ping_group_range; raw → no CAP_NET_RAW / root) or the shared
// engine's reply reader gave up after readerGiveUpStreak immediate failures
// (a broken socket post-open). Once dead it stays dead for the process
// lifetime (the open is memoized once; a gave-up reader is never restarted),
// so healthz can surface it as a stable condition instead of the silent
// failure mode of a server running, healthz "ok", no pings. The probe worker
// warms the engine at startup precisely so this is visible immediately, not
// after the first failed probe tick. Read-lock only: it must observe the
// state without participating in the one-shot init.
func EngineDead() bool {
	sharedEngineMu.RLock()
	defer sharedEngineMu.RUnlock()
	return sharedEngineErr != nil || (sharedEngineInst != nil && sharedEngineInst.readerGaveUp.Load())
}

// errIcmpReaderDead is the Ping error once the reply reader has given up.
var errIcmpReaderDead = errors.New("icmp: reply reader stopped (socket broken)")

// errNoIcmpTransport is the sentinel for "neither ICMP transport could open".
// It wraps the underlying errors so diagnostics still surface, but gives
// healthz / tests a stable thing to match against (errors.Is).
var errNoIcmpTransport = errors.New("icmp: no transport available")

// dnsCacheTTL is how long a resolved ICMP target is reused before
// re-resolving. A fresh A+AAAA lookup per probe
// added full DNS latency on top of the probe timeout (a 700ms-slow
// resolver made every probe "time out" before the first packet went
// out) and doubled the query load on the local resolver. With a 30s TTL a
// cache hit costs ~0 DNS; a target that changes address picks up the new
// answer within one TTL.
const dnsCacheTTL = 30 * time.Second

// dnsStaleMaxAge is how long an EXPIRED resolution keeps being served
// while re-resolution FAILS (bounded staleness). The homelab resolver
// (Pi-hole/AdGuard) is itself a monitored sensor: when it dies, every
// hostname sensor's re-resolution fails at once — without a fallback each
// probe becomes a loss and the whole cohort flips to "error" together
// (one root cause, an N-sensor storm that reads as "N hosts down").
// Serving the last good IP keeps those sensors probing the right address
// (and up) for up to dnsStaleMaxAge past cache EXPIRY — the code measures
// from the entry's expires stamp, so in practice ~dnsStaleMaxAge +
// dnsCacheTTL past the last SUCCESSFUL resolution;
// after that the IP is too old to trust and the probe is a loss again,
// with the DNS error surfaced on the row (probes.dns_error) instead of
// masquerading as packet loss.
const dnsStaleMaxAge = 10 * time.Minute

// dnsStaleLogInterval rate-limits the per-target "serving stale IP" log:
// a dead resolver re-triggers it on every probe, and a 5s-interval sensor
// would otherwise log 12 lines/minute/target.
const dnsStaleLogInterval = 30 * time.Second

// dnsSweepInterval rate-limits the opportunistic cache sweep: once the
// cache passes 128 entries a per-lookup sweep is an O(n) scan on the hot
// probe path, so the sweep runs at most once per interval (the
// auth-throttle nextSweep idiom) instead of on every successful lookup.
const dnsSweepInterval = 30 * time.Second

type dnsCacheEntry struct {
	ip           net.IP
	expires      time.Time
	lastStaleLog time.Time
}

// dnsResolver bundles the ICMP DNS state: the resolution function, the
// short-TTL cache, and the singleflight group that collapses concurrent
// same-name lookups into one shared lookup (when many hostname sensors'
// cache entries expire at once, N probes would otherwise fire N lookups at
// the same — possibly dying — resolver). A struct (not package globals) so
// a test drives its OWN resolver: stub the resolve func, seed/clear the
// cache — without mutating shared state, which is what lets the DNS tests
// run in parallel. Production uses the shared defaultDNS.
type dnsResolver struct {
	mu       sync.RWMutex // read-heavy cache — hits take RLock
	cache    map[string]dnsCacheEntry
	sf       singleflight.Group
	resolve  func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error)
	ttl      time.Duration
	staleMax time.Duration
	staleLog time.Duration
	// nextSweep rate-limits the opportunistic cache sweep (see
	// dnsSweepInterval): a per-lookup sweep is O(n) once the cache is
	// large, so it runs at most once per interval.
	nextSweep time.Time
}

func newDNSResolver() *dnsResolver {
	return &dnsResolver{
		cache:    make(map[string]dnsCacheEntry),
		resolve:  resolveIPAddr,
		ttl:      dnsCacheTTL,
		staleMax: dnsStaleMaxAge,
		staleLog: dnsStaleLogInterval,
	}
}

// defaultDNS is the production resolver, shared across all ICMP probes.
var defaultDNS = newDNSResolver()

// lookup is the singleflight-wrapped resolution. The shared call is
// bounded by its OWN 5s deadline rooted at context.Background(), not by
// any single caller's probe ctx: the first caller to trigger the lookup
// may be cancelled (shutdown, sensor removed) while other callers are
// still waiting on its result — keying the shared call to one caller's
// ctx would fail the lookup for everyone on that one cancellation.
//
// DoChan (not Do) so a caller whose own ctx is done stops WAITING
// immediately instead of blocking for the shared call's full 5s: a
// 1s-timeout sensor must not stall 5s on a hung resolver, and shutdown
// / remove must not wait out an in-flight lookup. The shared call keeps
// running to completion for the other callers — and caches its own
// successful result (storeCache below), so an answer from a
// slow-but-healthy resolver that outlives a caller's sub-budget is not
// discarded. History: docs/DECISIONS.md → m11-dns-callback-cache
func (d *dnsResolver) lookup(ctx context.Context, target string) (*net.IPAddr, error) {
	// DNS names are case-insensitive (RFC 4343): normalize the target ONCE
	// here so the singleflight key and every cache key agree — a sensor
	// named "Router.Local" and one named "router.local" must share ONE
	// resolution and ONE cache entry, not duplicate them (the
	// redirectPins map already lowercases for the same reason).
	target = strings.ToLower(target)
	// Capture the resolver once, before the shared goroutine is spawned: the
	// shared call outlives this caller (tests and shutdown paths), so it must
	// not read a mutable field after the caller has returned.
	fn := d.resolve
	ch := d.sf.DoChan(target, func() (any, error) {
		lctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ip, err := fn(lctx, target, 5*time.Second)
		if err == nil && ip != nil {
			// Cache INSIDE the shared call: every waiting caller may
			// have timed out on its sub-budget already (a 600ms-4s
			// resolver outlives the 500ms stale-refresh budget), and a
			// result cached only by a live caller would be discarded —
			// re-stalling the next probe. One write also serves N
			// coalesced callers.
			d.storeCache(target, ip)
		}
		return ip, err
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*net.IPAddr), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// storeCache records a successful resolution and runs the rate-limited
// opportunistic sweep. It is called from INSIDE the singleflight callback,
// not from resolveICMP after the wait: when every waiting caller has timed
// out on its sub-budget (a slow-but-healthy resolver outlives 500ms), a
// caller-side write never happens and the next probe repeats the stall for
// the whole dnsStaleMaxAge window. IPv4-only, per the resolveICMP
// invariant: an IPv6-only answer is re-resolved next probe (caching it
// would pin the loss for the TTL).
// History: docs/DECISIONS.md → m11-dns-callback-cache
func (d *dnsResolver) storeCache(target string, ip *net.IPAddr) {
	v4 := ip.IP.To4()
	if v4 == nil {
		return
	}
	d.mu.Lock()
	d.cache[target] = dnsCacheEntry{ip: v4, expires: time.Now().Add(d.ttl)}
	// Opportunistic sweep so the map cannot grow unbounded as sensor
	// targets churn: drop entries EXPIRED past the staleness window
	// (an entry inside the window is still a live fallback for a
	// failing re-resolution — sweeping it here would destroy it).
	// Rate-limited by nextSweep (the auth-throttle idiom): once the
	// cache passes 128 entries a per-lookup sweep is O(n) on the hot
	// path, so it runs at most once per dnsSweepInterval.
	if len(d.cache) > 128 && !time.Now().Before(d.nextSweep) {
		now := time.Now()
		cutoff := now.Add(-d.staleMax)
		for k, e := range d.cache {
			if cutoff.After(e.expires) {
				delete(d.cache, k)
			}
		}
		d.nextSweep = now.Add(dnsSweepInterval)
	}
	d.mu.Unlock()
}

// hasEntry reports whether the cache holds a USABLE fallback for target: a
// fresh entry, or one expired but still within the staleness window — the
// same condition resolveICMP serves. dialHostname uses it to decide whether
// a stale fallback is worth reserving half the dial budget for. Reads under
// RLock. History: docs/DECISIONS.md → http-stale-dns-cache-seed
func (d *dnsResolver) hasEntry(target string) bool {
	target = strings.ToLower(target)
	d.mu.RLock()
	e, ok := d.cache[target]
	d.mu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().Before(e.expires.Add(d.staleMax))
}

// resolveICMP resolves target to an IPv4 address through the
// short-TTL cache, with bounded staleness: when re-resolution FAILS,
// the last good IP is served for up to dnsStaleMaxAge past the last
// successful resolution (see dnsStaleMaxAge for the why). Literal IPs
// short-circuit (no cache, no DNS). Only successful IPv4 resolutions are
// cached: an IPv6-only answer is re-resolved next probe (it is a loss path
// for the IPv4-only engine anyway, and caching a nil would pin the loss
// for the whole TTL); the write happens inside the shared singleflight
// call (storeCache), so a result that outlives a caller's sub-budget
// still lands. ctx bounds the lookup phase; the caller bounds the
// reply wait.
func (d *dnsResolver) resolveICMP(ctx context.Context, target string) (net.IP, error) {
	if ip := net.ParseIP(target); ip != nil {
		return ip.To4(), nil
	}
	var stale dnsCacheEntry
	d.mu.RLock()
	target = strings.ToLower(target) // case-insensitive DNS: one cache key per name (see lookup)
	if e, ok := d.cache[target]; ok {
		if time.Now().Before(e.expires) {
			d.mu.RUnlock()
			return e.ip, nil
		}
		stale = e // expired — keep as fallback if re-resolution fails
	}
	d.mu.RUnlock()

	// When a fresh stale IP exists, cap the re-resolution to a sub-budget:
	// a blackholing resolver must not burn the whole probe timeout before
	// we fall back to the stale IP.
	var ip *net.IPAddr
	var err error
	staleFresh := stale.ip != nil && time.Since(stale.expires) < d.staleMax
	if staleFresh {
		// Cap the sub-budget by the parent's REMAINING time: sensor_spec
		// allows timeout_ms down to 100ms, so a fixed 500ms budget would
		// outlive the parent ctx — the lookup would burn the sensor's
		// entire probe budget and leave zero time for the probe itself.
		// Half the remaining time keeps the "a blackholing resolver must
		// not burn the whole probe timeout" property at any timeout
		// (floor 1ms: an already-expired parent fails the lookup
		// promptly and the stale fallback below decides).
		budget := 500 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			if half := time.Until(dl) / 2; half < budget {
				budget = max(half, time.Millisecond)
			}
		}
		lctx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		ip, err = d.lookup(lctx, target)
	} else {
		ip, err = d.lookup(ctx, target)
	}
	if err == nil && ip == nil {
		err = fmt.Errorf("dns: empty lookup result for %s", target)
	}
	if err == nil {
		v4 := ip.IP.To4()
		if v4 == nil {
			return nil, fmt.Errorf("no IPv4 address found for %s", target)
		}
		// The cache write (and the rate-limited sweep) happens INSIDE the
		// singleflight callback (storeCache), before this caller's wait
		// even ends — a successful background result is never discarded
		// when every caller timed out on its sub-budget.
		return v4, nil
	}
	// Bounded staleness: re-resolution failed — serve the last good IP
	// while it is young enough to trust. Never fall back on a parent-
	// cancellation: shutdown/delete must abort, not probe a stale address.
	if staleFresh && ctx.Err() == nil {
		d.mu.Lock()
		if e, ok := d.cache[target]; ok && e.ip.Equal(stale.ip) {
			if now := time.Now(); now.Sub(e.lastStaleLog) >= d.staleLog {
				e.lastStaleLog = now
				d.cache[target] = e
				// Log the REMAINING staleness budget, not the total —
				// "up to 10m0s more" was wrong after the first minutes
				// of a stale window. stale.expires is in the PAST (the
				// entry is expired — that is why we are here), so the
				// remaining budget is staleMax minus the time since expiry,
				// the same arithmetic as staleFresh above; time.Until here
				// logged "up to -3m0s more".
				// History: docs/DECISIONS.md → ping-stale-log-remaining
				log.Printf("dns: %s: re-resolution failed (%v); serving stale IP %s for up to %s more", target, err, stale.ip, d.staleMax-time.Since(stale.expires))
			}
		}
		d.mu.Unlock()
		return stale.ip, nil
	}
	return nil, err
}

// pingHost is the probe worker's entry point: resolve the target, then
// ping the resolved IP through the shared engine. ctx bounds BOTH phases
// (DNS + reply wait) so a cancelled probe (shutdown, remove, restart)
// aborts immediately instead of running out its full timeout.
func pingHost(ctx context.Context, target string, timeout time.Duration, dns *dnsResolver) PingResult {
	// Bound DNS + reply wait TOGETHER by `timeout` (mirror of probeTCP and
	// probeHTTP, which wrap their ctx in WithTimeout before resolving).
	// Without this, the DNS lookup (up to its own 5s cap) runs IN ADDITION
	// to the `timeout` passed to Ping, so an ICMP Pulse Now at 30s can run
	// ~35s and outlast the server's 30s WriteTimeout — the client gets
	// nothing.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dst, err := dns.resolveICMP(ctx, target)
	if err != nil {
		return PingResult{Lost: true, Error: err, DNS: true}
	}
	if dst == nil {
		// IPv6-only result — ICMP is IPv4-only by design; count as loss.
		return PingResult{Lost: true}
	}
	e, err := SharedEngine(ctx)
	if err != nil {
		// A cancelled caller ctx (deadline fired during engine init) is
		// not a broken engine — the pulse is cancelled, not the ICMP
		// path; marking Broken would trip the degraded banner falsely.
		// History: docs/DECISIONS.md -> m-batch-20261214-m10-cancelled-ctx-not-broken.
		if ctx.Err() != nil {
			return PingResult{Lost: true, Error: ctx.Err(), ResolvedIP: dst.String()}
		}
		probeErrCount.Add(1)
		return PingResult{Lost: true, Error: err, ResolvedIP: dst.String(), Broken: true}
	}
	res := e.Ping(ctx, dst, timeout)
	res.ResolvedIP = dst.String()
	return res
}

// resolveIPAddr resolves an IP with a hard deadline so a hung DNS lookup
// can't wedge a sensor's probe (it becomes a loss row instead of a permanent
// block). Uses a context so the lookup is CANCELLED on timeout — a goroutine
// + net.ResolveIPAddr pattern would return on time but leave the
// un-cancellable resolver goroutine behind, leaking one per probe. It is the
// default dnsResolver.resolve; a test installs its own on a resolver it
// drives.
func resolveIPAddr(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("DNS resolution of %q timed out after %s", host, timeout)
		}
		return nil, err
	}
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			return &ip, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address found for %s", host)
}
