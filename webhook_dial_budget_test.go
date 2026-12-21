package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestDialAttemptSliceFloor(t *testing.T) {
	if got := dialAttemptSlice(2*time.Second, 8, 0); got != time.Second {
		t.Fatalf("dialAttemptSlice floor = %v, want 1s", got)
	}
}

func TestDialAttemptSliceClamp(t *testing.T) {
	if got := dialAttemptSlice(400*time.Millisecond, 8, 0); got != 200*time.Millisecond {
		t.Fatalf("dialAttemptSlice clamp/reserve = %v, want 200ms (half-budget fallback reserve)", got)
	}
}

func TestDialAttemptSliceCap(t *testing.T) {
	if got := dialAttemptSlice(10*time.Second, 2, 0); got != 3*time.Second {
		t.Fatalf("dialAttemptSlice cap = %v, want 3s", got)
	}
}

func TestDialAttemptSliceFinalRemainder(t *testing.T) {
	if got := dialAttemptSlice(10*time.Second, 2, 1); got != 10*time.Second {
		t.Fatalf("final attempt remainder = %v, want 10s", got)
	}
}

type budgetDialRecorder struct {
	calls     int
	deadlines []time.Duration
}

func (r *budgetDialRecorder) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	r.calls++
	if dl, ok := ctx.Deadline(); ok {
		r.deadlines = append(r.deadlines, time.Until(dl))
	} else {
		r.deadlines = append(r.deadlines, -1)
	}
	return nil, errors.New("dial budget probe")
}

func TestDialIPsSlicedWithCapsAddressList(t *testing.T) {
	ips := make([]net.IP, 12)
	for i := range ips {
		ips[i] = net.IPv4(192, 0, 2, byte(i+1))
	}
	recorder := &budgetDialRecorder{}
	_, err := dialIPsSlicedWith(context.Background(), recorder, "tcp", "80", ips)
	if err == nil {
		t.Fatal("fake dialer unexpectedly succeeded")
	}
	if recorder.calls != 8 {
		t.Fatalf("dial attempts = %d, want 8 (first eight checked addresses only)", recorder.calls)
	}
	for i, deadline := range recorder.deadlines {
		if deadline != -1 {
			t.Fatalf("attempt %d gained a deadline without a parent deadline: %v", i, deadline)
		}
	}
}
