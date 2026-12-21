package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCSRFHeadersAllowedRejectsDuplicateAndMalformedValues(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	tests := []struct {
		name    string
		sfs     []string
		origins []string
		host    string
		want    bool
	}{
		{name: "no headers", want: true},
		{name: "same origin", sfs: []string{"same-origin"}, origins: []string{"http://example.com"}, want: true},
		{name: "none", sfs: []string{"none"}, want: true},
		{name: "same site refused", sfs: []string{"same-site"}, want: false},
		{name: "duplicate fetch site", sfs: []string{"same-origin", "cross-origin"}, want: false},
		{name: "duplicate origin", origins: []string{"http://example.com", "http://example.com"}, want: false},
		{name: "empty origin line ignored", origins: []string{"", "http://example.com"}, want: true},
		{name: "userinfo", origins: []string{"http://user@example.com"}, want: false},
		{name: "path", origins: []string{"http://example.com/"}, want: false},
		{name: "query", origins: []string{"http://example.com/?x=1"}, want: false},
		{name: "force query", origins: []string{"http://example.com?"}, want: false},
		{name: "fragment", origins: []string{"http://example.com/#x"}, want: false},
		{name: "comma list", origins: []string{"http://example.com,http://evil.example"}, want: false},
		{name: "null", origins: []string{"null"}, want: false},
		{name: "default port", origins: []string{"http://example.com:80"}, want: true},
		{name: "cross port", origins: []string{"http://example.com:8080"}, want: false},
		{name: "cross scheme", origins: []string{"https://example.com"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.com/api/auth/disable", nil)
			req.Host = "example.com"
			if tt.host != "" {
				req.Host = tt.host
			}
			for _, value := range tt.sfs {
				req.Header.Add("Sec-Fetch-Site", value)
			}
			for _, value := range tt.origins {
				req.Header.Add("Origin", value)
			}
			if got := srv.csrfHeadersAllowed(req); got != tt.want {
				t.Fatalf("csrfHeadersAllowed = %v, want %v (SFS=%q Origin=%q)", got, tt.want, tt.sfs, tt.origins)
			}
		})
	}
}
