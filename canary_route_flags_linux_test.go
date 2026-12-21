package main

import "testing"

const n3RouteHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"

func TestLinuxDefaultRouteRequiresRTFUp(t *testing.T) {
	tests := []struct {
		name  string
		flags string
		want  string
	}{
		{"up and gateway", "00000003", "192.168.1.1"},
		{"gateway without up", "00000002", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(n3RouteHeader + "eth0\t00000000\t0101A8C0\t" + tc.flags + "\t0\t0\t100\t00000000\t0\t0\t0\n")
			got, err := parseLinuxDefaultRoute(data)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("parseLinuxDefaultRoute accepted a route without RTF_UP: %v", got)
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
