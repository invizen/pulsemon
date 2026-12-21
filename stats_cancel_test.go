package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

// cancelOnArmedDone cancels only after arm is called. warmStats uses the
// pre-publish seam to arm it, so earlier warm-up queries keep a live context
// and the publish QueryContext is the cancellation point under test.
type cancelOnArmedDoneContext struct {
	context.Context
	mu    sync.Mutex
	armed bool
	once  sync.Once
	done  chan struct{}
}

func newCancelOnArmedDoneContext() *cancelOnArmedDoneContext {
	return &cancelOnArmedDoneContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *cancelOnArmedDoneContext) arm() {
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
}

func (c *cancelOnArmedDoneContext) Done() <-chan struct{} {
	c.mu.Lock()
	armed := c.armed
	c.mu.Unlock()
	if !armed {
		return nil
	}
	c.once.Do(func() { close(c.done) })
	return c.done
}

func (c *cancelOnArmedDoneContext) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func TestWarmStatsCancelledDuringPublishQueryPublishesNothing(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "m9cancel", "m9cancel", "active")
	fcProbe(t, db, "m9cancel", time.Now().Add(-time.Minute), 5.0)

	ctx := newCancelOnArmedDoneContext()
	oldSeam := warmPrePublishSeam
	warmPrePublishSeam = func(*ProbeWorker) { ctx.arm() }
	t.Cleanup(func() { warmPrePublishSeam = oldSeam })

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(ctx)
	if len(pw.statsCache) != 0 {
		t.Fatalf("cancellation during publish QueryContext published %d series, want 0", len(pw.statsCache))
	}

	pw = &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(context.Background())
	if len(pw.statsCache) != 1 {
		t.Fatalf("live-context control published %d series, want 1", len(pw.statsCache))
	}
}
