//go:build linux

package main

// 4.3 measurement (BATCH 4): how long between a reply's ReadFrom return and
// deliver actually running it, under 500 in-flight probes + GC pressure?
// The display is whole-millisecond, so the recvAt plumbing the finding
// proposes only pays for itself if the gap reaches milliseconds.
//
// The harness bounds the gap from the probe side: t0 is stamped inside
// readFn at the exact point a real ReadFrom would return, t1 when the RTT
// lands on the probe's channel. It is an UPPER bound on the gap (it also
// includes the channel handoff and the probe's wake-up). Ordering is
// race-free by construction:
//   - t0[i] is written only by the reader goroutine, read only by probe i.
//   - reader writes t0[i] -> sends on ch[i] -> probe i receives -> probe i
//     reads t0[i] -> probe i pushes ready -> harness feeds serveQ -> reader
//     serves i again (next t0[i] write). Every read therefore happens-before
//     the next write.
//   - per-probe gap stats live in the probe's own slot (single writer).
//
// Measurement, not a correctness pin: no hard timing assertions (the -race
// detector inflates everything, conservatively). Run standalone:
//   go test -run TestRecvToDeliverGapUnderLoad -v -count=1 .

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestRecvToDeliverGapUnderLoad(t *testing.T) {
	const (
		nSensors = 500
		window   = 2 * time.Second
	)

	// One echo reply per sensor, distinct source IPs (the pending key is
	// seq+dst, so replies demux exactly like a real fleet).
	replies := make([][]byte, nSensors)
	srcs := make([]net.IP, nSensors)
	for i := range replies {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		srcs[i] = net.ParseIP(ip).To4()
		b, err := (&icmp.Message{
			Type: ipv4.ICMPTypeEchoReply, Code: 0,
			Body: &icmp.Echo{ID: 4242, Seq: i + 1, Data: probePayload},
		}).Marshal(nil)
		if err != nil {
			t.Fatalf("marshal reply %d: %v", i, err)
		}
		replies[i] = b
	}

	// Serve queue: the harness pushes the sensor indices it wants replies
	// for; readFn blocks on it exactly like a real socket blocking on
	// ReadFrom with no replies in flight.
	serveQ := make(chan int, nSensors)
	ready := make(chan int, nSensors)

	var t0 [nSensors]time.Time // reader-written, probe-i-read (ordering above)
	d := &linuxDgram{readFn: func(buf []byte) (int, net.Addr, error) {
		i, ok := <-serveQ
		if !ok {
			return 0, nil, fmt.Errorf("harness done")
		}
		t0[i] = time.Now() // the recvAt stand-in: ReadFrom just returned
		copy(buf, replies[i])
		return len(replies[i]), &net.UDPAddr{IP: srcs[i]}, nil
	}}

	e := &Engine{dgram: d, isDgram: true, done: make(chan struct{})}

	// Pre-insert the in-flight probes.
	pendingMu.Lock()
	chans := make([]chan time.Duration, nSensors)
	for i := 0; i < nSensors; i++ {
		chans[i] = make(chan time.Duration, 1)
		pending[mkKey(uint16(i+1), srcs[i])] = &pendingPing{start: time.Now(), ch: chans[i]}
	}
	pendingMu.Unlock()
	t.Cleanup(func() {
		close(e.done)
		close(serveQ)
		pendingMu.Lock()
		for i := range chans {
			delete(pending, mkKey(uint16(i+1), srcs[i]))
		}
		pendingMu.Unlock()
	})

	// GC pressure: churn the allocator so the window sees real GC cycles.
	gcDone := make(chan struct{})
	go func() {
		for {
			select {
			case <-gcDone:
				return
			default:
			}
			junk := make([]byte, 256*1024)
			junk[0]++
		}
	}()
	defer close(gcDone)

	// Per-probe stats (single writer each). Samples recorded only while
	// measuring is set: the first few hundred ms are the cold-start herd
	// (500 probe goroutines waking on their first replies), which is NOT
	// what a real fleet looks like — probes there are long-lived and the
	// reader nearly idle between replies. Steady state is the question.
	type stat struct {
		max   time.Duration
		count int
		sum   time.Duration
	}
	stats := make([]stat, nSensors)
	var measuring atomic.Bool
	time.AfterFunc(300*time.Millisecond, func() { measuring.Store(true) })

	var wg sync.WaitGroup
	for i := 0; i < nSensors; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ch := chans[i]
			for {
				select {
				case <-ch:
				case <-time.After(2 * time.Second):
					return // window over (or starved): stop this probe
				}
				if measuring.Load() {
					g := time.Since(t0[i]) // t1 (deliver ran ~= now) - t0 (recv)
					if g > stats[i].max {
						stats[i].max = g
					}
					stats[i].sum += g
					stats[i].count++
				}
				// Next probe of this sensor: re-insert so the reader keeps
				// finding work and pendingMu keeps real-fleet contention.
				pendingMu.Lock()
				pending[mkKey(uint16(i+1), srcs[i])] = &pendingPing{start: time.Now(), ch: ch}
				pendingMu.Unlock()
				ready <- i
			}
		}(i)
	}

	// Seed the queue and keep it fed for the window.
	for i := 0; i < nSensors; i++ {
		serveQ <- i
	}
	deadline := time.Now().Add(window)
	go func() {
		for time.Now().Before(deadline) {
			select {
			case i := <-ready:
				select {
				case serveQ <- i:
				default:
				}
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()

	e.run()
	time.Sleep(window)
	wg.Wait()

	// float64(time.Duration) is NANOSECONDS — display converts once.
	var sumMean, maxNs float64
	var served, withSamples int
	for i := range stats {
		if stats[i].count == 0 {
			continue
		}
		withSamples++
		served += stats[i].count
		sumMean += float64(stats[i].sum) / float64(stats[i].count)
		if float64(stats[i].max) > maxNs {
			maxNs = float64(stats[i].max)
		}
	}
	t.Logf("recv->deliver gap (steady state): probes=%d samples=%d max=%.3fms mean=%.3fms",
		nSensors, served, maxNs/1e6, (sumMean/float64(withSamples))/1e6)
	// Sanity only — the numbers above are the measurement.
	if served == 0 {
		t.Fatal("no samples collected")
	}
}
