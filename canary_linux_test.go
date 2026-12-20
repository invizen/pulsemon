// canary_linux_test.go — pins for the Linux default-route parser.
// GOOS=linux only (the parse function lives in canary_linux.go); the
// Windows leg never compiles here and is pinned at source level in
// canary_test.go instead.
package main

import (
	"testing"
)

const routeHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"

// TestLinuxDefaultRouteParseFilters: the parser must select ONLY the
// true default route — zero Destination AND zero Mask, RTF_GATEWAY set,
// lowest Metric — and reject everything else.
func TestLinuxDefaultRouteParseFilters(t *testing.T) {
	cases := []struct {
		name string
		rows string
		want string // "" = errNoDefaultRoute
	}{
		{"valid default", "eth0\t00000000\t0101A8C0\t00000003\t0\t0\t100\t00000000\t0\t0\t0\n", "192.168.1.1"},
		{"zero dest but non-zero mask is not default", "eth0\t00000000\t0101A8C0\t00000003\t0\t0\t100\tFFFFFFFF\t0\t0\t0\n", ""},
		{"no RTF_GATEWAY bit", "eth0\t00000000\t0101A8C0\t00000001\t0\t0\t100\t00000000\t0\t0\t0\n", ""},
		{"on-link default, zero gateway", "eth0\t00000000\t00000000\t00000003\t0\t0\t100\t00000000\t0\t0\t0\n", ""},
		{"lowest metric wins", "eth0\t00000000\t0101A8C0\t00000003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t00000000\t0202A8C0\t00000003\t0\t0\t50\t00000000\t0\t0\t0\n", "192.168.2.2"},
		{"header only", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLinuxDefaultRoute([]byte(routeHeader + tc.rows))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("parseLinuxDefaultRoute returned %v, want errNoDefaultRoute", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLinuxDefaultRoute: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("gateway = %v, want %s", got, tc.want)
			}
		})
	}
}
