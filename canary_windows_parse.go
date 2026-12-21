package main

import (
	"net"
	"strconv"
	"strings"
)

// parseWindowsDefaultRoute selects the lowest-metric default gateway from
// route print's IPv4 output. Rows without an interface/metric column,
// including persistent-route entries, are ignored.
// History: docs/DECISIONS.md -> m14-windows-route-metric-and-path.
func parseWindowsDefaultRoute(data []byte) (net.IP, error) {
	var best net.IP
	bestMetric := ^uint64(0)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		metric, err := strconv.ParseUint(f[4], 10, 64)
		if err != nil {
			continue
		}
		ip := net.ParseIP(f[2])
		if ip == nil || ip.To4() == nil || ip.Equal(net.IPv4zero) {
			continue
		}
		if best != nil && metric >= bestMetric {
			continue
		}
		best, bestMetric = ip.To4(), metric
	}
	if best == nil {
		return nil, errNoDefaultRoute
	}
	return best, nil
}
