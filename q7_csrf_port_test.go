package main

// Q7: CSRF Origin vs Host default-port normalization.
//
// A browser sends Origin WITHOUT the default port (https://host.example),
// but a reverse proxy in front of pulsemon may forward Host with the
// explicit port (host.example:443). The gate's raw host comparison
// mismatched those and 403'd a legitimate same-origin request. The gate
// now strips :80 (http) / :443 (https) on BOTH sides before comparing
// (stripDefaultPort); the scheme arm is untouched, so cross-scheme and
// cross-origin requests are still refused, and NON-default ports are
// never stripped — the cross-port gate survives.
//
// Dispatched through the real authGate mux per house convention
// (csrf_test.go / admin_gate_test.go pattern): httptest server +
// bootstrapAdmin (leave setup mode, or the allowlist 403s everything and
// the expectations go ambiguous) + POST /api/auth/logout (allowlisted,
// reachable without a session) — the status code IS the gate's verdict.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFDefaultPortNormalization(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string // req.Host — what the proxy forwards
		xfp    string // X-Forwarded-Proto; "" = plain HTTP request
		want   int
	}{
		// (a) The fix: https Origin omits :443, proxy forwards Host:443.
		{"https origin no port vs Host:443", "https://host.example", "host.example:443", "https", http.StatusOK},
		// (b) Scheme mismatch still refused: http Origin against an https
		// request — hosts match, so ONLY the scheme arm can block it.
		{"scheme mismatch http origin vs https request", "http://host.example", "host.example", "https", http.StatusForbidden},
		// (c) Genuine cross-origin is still refused.
		{"cross-origin evil.example", "https://evil.example", "host.example", "https", http.StatusForbidden},
		// (d) Positive control: exact same-origin match, unchanged behavior.
		{"same-origin exact match", "https://host.example", "host.example", "https", http.StatusOK},
		// (e) The :80 side of the fix on a plain http request.
		{"http origin no port vs Host:80", "http://host.example", "host.example:80", "", http.StatusOK},
		// (f) Non-default ports are NEVER stripped: the cross-port gate
		// survives normalization (a strip-any-port regression goes red).
		{"non-default port 8443 not stripped", "https://host.example", "host.example:8443", "https", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			srv := NewServer(db, NewProbeWorker(db))
			if tc.xfp == "https" {
				// Trust the loopback peer so requestScheme honors
				// X-Forwarded-Proto — the TLS-terminating-proxy path
				// (same setup as TestOriginGateProxyPreservedHost).
				srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
			}
			httpSrv := httptest.NewServer(srv.authGate())
			defer httpSrv.Close()

			bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

			req, _ := http.NewRequest(http.MethodPost,
				httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("Origin %q + Host %q (XFP %q): got %d, want %d",
					tc.origin, tc.host, tc.xfp, resp.StatusCode, tc.want)
			}
		})
	}
}
