package main

import (
	"strings"
	"testing"
)

func TestWindowsDefaultRouteParseSelectsLowestMetric(t *testing.T) {
	cases := []struct {
		name string
		rows string
		want string
	}{
		{
			name: "lowest metric wins across NICs",
			rows: "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 100\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "invalid metric is skipped",
			rows: "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 invalid\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "zero gateway is skipped",
			rows: "0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0 0\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "persistent three-column row is ignored",
			rows: "0.0.0.0 0.0.0.0 10.0.0.1\n" +
				"0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 25\n",
			want: "192.168.1.1",
		},
		{
			name: "non-default route is ignored",
			rows: "10.0.0.0 255.0.0.0 10.0.0.1 10.0.0.2 1\n" +
				"0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 25\n",
			want: "192.168.1.1",
		},
		{name: "no default route", rows: "", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWindowsDefaultRoute([]byte(tc.rows))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("parseWindowsDefaultRoute returned %v, want errNoDefaultRoute", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWindowsDefaultRoute: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("gateway = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestWindowsRouteExecutablePathUsesSystemRoot(t *testing.T) {
	src := readSource(t, "canary_windows.go")
	if !strings.Contains(src, `filepath.Join(systemRoot, "System32", "route.exe")`) {
		t.Fatal("route.exe must be resolved from SystemRoot\\System32")
	}
	if !strings.Contains(src, "exec.CommandContext(cctx, routeExe,") {
		t.Fatal("route.exe must be invoked by its resolved absolute path")
	}
	if strings.Contains(src, `exec.CommandContext(cctx, "route.exe"`) {
		t.Fatal("route.exe must not be resolved through PATH")
	}
}

func TestWindowsRouteExecutableRefusesMissingSystemRoot(t *testing.T) {
	src := readSource(t, "canary_windows.go")
	if !strings.Contains(src, "if systemRoot == \"\"") || !strings.Contains(src, "SystemRoot is not set") {
		t.Fatal("an unset SystemRoot must fail closed instead of falling back to a relative route.exe")
	}
}
