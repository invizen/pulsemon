// http_drain_bound_test.go — M8 pin: the opportunistic keep-alive body
// drain must not pin the probe for the remaining timeout on a streaming
// or slow-drip 200 response.
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestProbeHTTPDrainBoundedOnStreamingBody: a chunked (ContentLength -1)
// 200 that drips one byte every 50ms for 10s. Pre-fix the drain's
// io.Copy blocks past the probe timeout (Lost, ~30s); post-fix the
// bounded drain returns in well under a second with the probe intact.
func TestProbeHTTPDrainBoundedOnStreamingBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush()
		}
		for i := 0; i < 200; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			_, _ = w.Write([]byte("x"))
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer srv.Close()

	start := time.Now()
	res := probeHTTP(context.Background(), srv.URL, 30*time.Second, newCertTracker())
	elapsed := time.Since(start)
	if res.Lost {
		t.Errorf("probe lost on a healthy 200 streaming endpoint (%v)", res.Err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("probeHTTP took %v on a streaming body — the keep-alive drain is not bounded", elapsed)
	}
}
