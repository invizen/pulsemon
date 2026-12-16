// canary_linux.go — default-gateway derivation for the gateway canary.
// The Linux leg of canary.go's deriveGatewayIP seam (ping_linux.go's
// pattern: shared logic in the unsuffixed file, transport in suffixed ones).
package main

import (
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
)

// deriveGatewayIP parses /proc/net/route for the default route
// (Destination 00000000, lowest Metric) and returns its gateway. The
// Gateway field is little-endian hex: 0101A8C0 = 192.168.1.1.
func deriveGatewayIP() (net.IP, error) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}
	var best net.IP
	bestMetric := ^uint64(0)
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" {
			continue
		}
		metric, merr := strconv.ParseUint(f[6], 10, 64)
		if merr != nil {
			continue
		}
		if metric >= bestMetric {
			continue
		}
		b, herr := hex.DecodeString(f[2])
		if herr != nil || len(b) != 4 {
			continue
		}
		ip := net.IPv4(b[3], b[2], b[1], b[0])
		if ip.Equal(net.IPv4zero) {
			continue // on-link default, no gateway
		}
		best, bestMetric = ip, metric
	}
	if best == nil {
		return nil, errNoDefaultRoute
	}
	return best, nil
}
