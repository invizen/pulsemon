package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestRetryOpenDgramAbortsOnCancel pins M10 (part 1): a cancelled ctx
// aborts the boot-retry loop immediately instead of sleeping through the
// linear backoff — a shutdown during a boot stall must not hang.
func TestRetryOpenDgramAbortsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	start := time.Now()
	_, _, _, err := retryOpenDgram(ctx, func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		cancel() // cancel while the loop is sleeping or re-opening
		return nil, nil, nil, errors.New("transient (test)")
	}, func(error) bool { return false })
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error from the aborted retry loop")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("retry loop blocked %v after cancellation; it must return on ctx.Done()", elapsed)
	}
	if calls > 2 {
		t.Fatalf("open called %d times after cancellation; the loop must abort", calls)
	}
}

// TestRetryOpenDgramBailsOnFatal pins M10 (part 2): a non-transient error
// aborts the retry loop immediately — no 10-attempt, 22.5s burn.
func TestRetryOpenDgramBailsOnFatal(t *testing.T) {
	calls := 0
	start := time.Now()
	_, _, _, err := retryOpenDgram(context.Background(), func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		return nil, nil, nil, errors.New("WSAEACCES (test)")
	}, func(error) bool { return true }) // everything is fatal
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error from the fatal open")
	}
	if calls != 1 {
		t.Fatalf("open called %d times on a fatal error; it must bail immediately", calls)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("retry loop took %v on a fatal error; it must return at once", elapsed)
	}
}

// TestRetryOpenDgramRecovers pins the transient-failure path: a retry that
// eventually succeeds returns the engine without burning the full budget.
func TestRetryOpenDgramRecovers(t *testing.T) {
	calls := 0
	d, send, closeFn, err := retryOpenDgram(context.Background(), func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		if calls < 3 {
			return nil, nil, nil, errors.New("transient (test)")
		}
		return &fakeDgram{}, nil, func() error { return nil }, nil
	}, func(error) bool { return false })
	_ = send
	_ = closeFn
	if err != nil {
		t.Fatalf("expected recovery after transient failures, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("open called %d times, want 3", calls)
	}
	_ = d
}

type fakeDgram struct{}

func (f *fakeDgram) run(e *Engine) {}
func (f *fakeDgram) stop()         {}
