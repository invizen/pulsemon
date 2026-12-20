package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// acceptsGzip reports whether r's Accept-Encoding advertises gzip with a
// non-zero quality factor. A bare "gzip" (the common case, e.g.
// "gzip, deflate, br") qualifies; an explicit "gzip;q=0" declines it.
// Encoding names compare case-insensitively (RFC 9110 §8.4: coding names
// are case-insensitive), so "GZIP" qualifies too. Multiple Accept-Encoding
// header lines are treated as one comma-joined list (RFC 9110 §5.3), and q
// parameter NAMES are case-insensitive too, so "gzip;Q=0" declines gzip.
func acceptsGzip(r *http.Request) bool {
	// RFC 9110: multiple Accept-Encoding field lines are equivalent to one
	// comma-joined list — Header.Get would see only the first and miss the
	// rest. Parameter NAMES are case-insensitive too, so "gzip;Q=0" declines
	// gzip just like "gzip;q=0".
	for _, ae := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(ae, ",") {
			enc := strings.TrimSpace(part)
			q := 1.0
			if i := strings.IndexByte(enc, ';'); i >= 0 {
				name := strings.TrimSpace(enc[:i])
				for _, p := range strings.Split(enc[i+1:], ";") {
					p = strings.TrimSpace(p)
					// trim around '=' — "gzip; q = 0" is a legal
					// q=0 decline (OWS around the parameter value).
					// The old shape compared the untrimmed "q " and
					// ParseFloat'd " 0" (both fail), so the decline
					// was missed and gzip rode onto a client that
					// refused it.
					if nm, val, found := strings.Cut(p, "="); found && strings.EqualFold(strings.TrimSpace(nm), "q") {
						if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
							q = f
						}
					}
				}
				enc = name
			}
			if strings.EqualFold(enc, "gzip") && q > 0 {
				return true
			}
		}
	}
	return false
}

// gzipPool reuses deflate compressors across requests: a fresh
// gzip.NewWriter allocates ~800 KB of window + hash state, and every /api/
// response on the 5s dashboard poll would pay that allocation. A pointer
// (not a value) so tests can swap in an instrumented pool without copying
// the noCopy Pool.
var gzipPool = &sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// gzipResponseWriter streams the response body through gzip. The
// compressor is initialized LAZILY on the first body write, so a
// bodyless response (204 No Content, 304 Not Modified, 1xx, or a
// status-only WriteHeader with no body) gets no gzip trailer AND no
// Content-Encoding — a 20-byte footer after a 204 is a protocol
// violation, a 0-byte "gzip" body is an invalid stream
// (ERR_CONTENT_DECODING_FAILED), and that trailer is exactly what a
// SIGTERM'd update handler (performRestart) leaves truncated mid-stream.
//
// The final status is forwarded to the server DEFERRED — at the first
// body byte (beginBody) or at Close if the response is bodyless —
// because Go 1.24+ snapshots the header map at WriteHeader: a
// Content-Encoding set after the handler's WriteHeader (the old
// "lazy" shape) is silently dropped, while a CE set in WriteHeader
// leaks onto bodyless statuses. Deferring puts the CE decision in the
// snapshot exactly when a body is about to flow. A 1xx is forwarded
// immediately (it is informational and bodyless by definition); a later
// final status then defers as usual and clears the bypass.
//
// Unwrap exposes the underlying writer: http.ResponseController
// (handleUpdate's 90s SetWriteDeadline) and http.MaxBytesReader's
// requestTooLarge connection-close reach the real connection only through
// it — without it both fail silently (ErrNotSupported leaves the 30s
// server WriteTimeout active on a ~60s self-update; the hook cannot close
// the connection after a 413).
type gzipResponseWriter struct {
	http.ResponseWriter
	gz        *gzip.Writer // nil until the first body write
	status    int
	bypass    bool // true while the current status is bodyless (1xx/204/304)
	forwarded bool // the recorded status has been forwarded to the server
}

// Unwrap implements the http.ResponseWriter unwrapper contract.
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// headerOnly reports the bodyless FINAL statuses. 1xx informational
// responses never reach it — WriteHeader gives them their own early
// return (they must not record state).
func headerOnly(status int) bool {
	return status == http.StatusNoContent || status == http.StatusNotModified
}

// WriteHeader records the status. The FIRST final status (>= 200) wins:
// a later WriteHeader is ignored, matching net/http's superfluous-
// WriteHeader semantics. Without the guard, a 500 after a forwarded 204
// would reset g.bypass/g.forwarded, and the next Write would re-emit the
// headers with Content-Encoding: gzip on top of the already-sent 204 —
// gzip bytes on a bodyless status, a protocol violation. A 1xx is
// forwarded as-is and records NOTHING: the response continues
// after an informational status, so a later implicit-200 Write must
// still flush with Content-Encoding.
func (g *gzipResponseWriter) WriteHeader(status int) {
	if g.status >= 200 {
		return
	}
	if status >= 100 && status < 200 {
		// 1xx: forward as-is, record NOTHING. The old shape conflated
		// these with 204/304 (bypass+forwarded), so an implicit-200
		// Write after a 1xx discarded the entire body — the response
		// continues after an informational status.
		g.ResponseWriter.Header().Del("Content-Encoding")
		g.ResponseWriter.WriteHeader(status)
		return
	}
	g.status = status
	if headerOnly(status) {
		g.bypass = true
		g.forwarded = true
		g.ResponseWriter.Header().Del("Content-Encoding")
		g.ResponseWriter.WriteHeader(status)
		return
	}
	g.bypass = false
	g.forwarded = false
}

// flushHeaders forwards the recorded status with Content-Encoding set —
// called only when a body is about to flow (first Write / Flush), so the
// CE lands in the server's header snapshot.
func (g *gzipResponseWriter) flushHeaders() {
	if g.forwarded {
		return
	}
	g.forwarded = true
	h := g.ResponseWriter.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	g.ResponseWriter.WriteHeader(g.status)
}

// beginBody applies the header handling before the first body byte: for
// the implicit-200 case (no explicit WriteHeader) it records 200, then
// forwards the status with the gzip advertisement.
func (g *gzipResponseWriter) beginBody() {
	if g.status == 0 {
		g.status = http.StatusOK
	}
	g.flushHeaders()
}

// ensureGz takes a pooled compressor (re-pointed at this response) on
// first use.
func (g *gzipResponseWriter) ensureGz() *gzip.Writer {
	if g.gz == nil {
		g.gz = gzipPool.Get().(*gzip.Writer)
		g.gz.Reset(g.ResponseWriter)
	}
	return g.gz
}

// Write streams the body through gzip. Writes after a bodyless status
// are rejected with ErrBodyNotAllowed — the same contract net/http's
// response.Write enforces for 204/304 — WITHOUT touching the compressor,
// so no trailer can appear after a 204.
//
// If the handler never set a Content-Type, the FIRST write sniffs one
// (http.DetectContentType) BEFORE the headers are forwarded: flushHeaders
// calls the underlying WriteHeader explicitly (the deferred CE snapshot
// requires it), and net/http only sniffs on an implicit first write —
// the explicit WriteHeader would otherwise leave Content-Type unset on
// every body this wrapper forwards.
func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if g.bypass {
		// io.Writer contract: a bodyless status (204/304) rejects body
		// writes — (0, nil) claims "all written" and stalls
		// io.Copy-style loops forever.
		// History: docs/DECISIONS.md -> m-batch-20261214-minor-m3-gzip-contract.
		return 0, http.ErrBodyNotAllowed
	}
	if !g.forwarded && len(b) == 0 {
		// A zero-length write must not commit the gzip headers or
		// borrow the ~800 KB writer before any real body byte.
		return 0, nil
	}
	if !g.forwarded && g.ResponseWriter.Header().Get("Content-Type") == "" {
		g.ResponseWriter.Header().Set("Content-Type", http.DetectContentType(b))
	}
	g.beginBody()
	return g.ensureGz().Write(b)
}

// Flush pushes the gzip stream and the underlying transport so streaming
// endpoints (update progress, TLS settings) deliver progress as it is
// produced, not only at the end.
func (g *gzipResponseWriter) Flush() {
	if g.bypass || !g.forwarded {
		return
	}
	// Do NOT beginBody/ensureGz here: a Flush before any body write
	// must not commit headers at all — net/http's Flush() before
	// WriteHeader implicitly sends 200 OK WITHOUT Content-Encoding:
	// gzip and discards the deferred g.status, after which the first
	// Write streams raw gzip bytes into an uncompressed response.
	// Only an already-started gzip stream gets flushed.
	// History: docs/DECISIONS.md -> m-batch-20261214-minor-m3-gzip-contract,
	// m10-gzip-flush-guard.
	if g.gz != nil {
		g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Close finishes the response: a bodyless final status (recorded via
// WriteHeader, never written) is forwarded NOW without Content-Encoding
// (a 0-byte "gzip" stream is invalid); a status that already carried a
// body was forwarded at its first byte. Then the gzip trailer is written
// and the compressor returned to the pool. No-op for bodyless responses
// that never took a compressor; safe to call twice; the authGate defers
// exactly one Close per request.
func (g *gzipResponseWriter) Close() error {
	if g.status != 0 && !g.forwarded {
		g.forwarded = true
		g.ResponseWriter.Header().Del("Content-Encoding")
		g.ResponseWriter.Header().Del("Content-Length")
		g.ResponseWriter.WriteHeader(g.status)
	}
	if g.gz == nil {
		return nil
	}
	err := g.gz.Close()
	g.gz.Reset(io.Discard)
	gzipPool.Put(g.gz)
	g.gz = nil
	return err
}
