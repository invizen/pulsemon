package main

// M7: stripDefaultPort must keep IPv6 brackets (review M7).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFDefaultPortNormalizationIPv6(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string // req.Host — what the proxy forwards
		xfp    string // X-Forwarded-Proto; "" = plain HTTP request
		want   int
	}{
		// M7: bracketed IPv6 — the strip must keep the brackets on BOTH
		// spellings so the two sides compare equal.
		{"v6 https origin no port vs Host:443", "https://[2001:db8::1]", "[2001:db8::1]:443", "https", http.StatusOK},
		{"v6 https origin :443 vs Host no port", "https://[2001:db8::1]:443", "[2001:db8::1]", "https", http.StatusOK},
		{"v6 http origin no port vs Host:80", "http://[2001:db8::1]", "[2001:db8::1]:80", "", http.StatusOK},
		{"v6 exact match no port", "https://[2001:db8::1]", "[2001:db8::1]", "https", http.StatusOK},
		{"v6 non-default port not stripped", "https://[2001:db8::1]", "[2001:db8::1]:8443", "https", http.StatusForbidden},
		{"v6 cross-origin still refused", "https://[2001:db8::2]", "[2001:db8::1]:443", "https", http.StatusForbidden},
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

func TestStripDefaultPortIPv6Brackets(t *testing.T) {
	for _, c := range []struct{ in, scheme, want string }{
		{"[2001:db8::1]:443", "https", "[2001:db8::1]"},
		{"[2001:db8::1]:80", "http", "[2001:db8::1]"},
		{"[2001:db8::1]", "https", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "https", "[2001:db8::1]:8443"},
		{"[2001:db8::1]:443", "http", "[2001:db8::1]:443"},
		{"host.example:443", "https", "host.example"},
	} {
		if got := stripDefaultPort(c.in, c.scheme); got != c.want {
			t.Errorf("stripDefaultPort(%q,%q)=%q want %q", c.in, c.scheme, got, c.want)
		}
	}
}
