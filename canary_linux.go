// canary_linux.go — default-gateway derivation for the gateway canary.
// The Linux leg of canary.go's deriveGatewayIP seam (ping_linux.go's
// pattern: shared logic in the unsuffixed file, transport in suffixed ones).
package main

import (
	"context"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
)

// deriveGatewayIP parses /proc/net/route for the default route (lowest
// Metric) and returns its gateway. ctx is accepted for seam symmetry with
// the Windows leg; the file read needs no bound.
func deriveGatewayIP(ctx context.Context) (net.IP, error) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}
	return parseLinuxDefaultRoute(data)
}

// parseLinuxDefaultRoute selects the default route from a /proc/net/route
// table: Destination AND Mask both 00000000 (a zero destination with a
// non-zero mask is not the default route), RTF_UP (0x1) AND RTF_GATEWAY
// (0x2) set (down and on-link rows are not gateway routes), lowest Metric
// wins. The Gateway field is little-endian hex: 0101A8C0 = 192.168.1.1.
// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT.
// History: docs/DECISIONS.md -> m2-platform-route-derivation,
// docs/DECISIONS.md → n3-protocol-parsing-edges.
func parseLinuxDefaultRoute(data []byte) (net.IP, error) {
	var best net.IP
	bestMetric := ^uint64(0)
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, ferr := strconv.ParseUint(f[3], 16, 32)
		if ferr != nil || flags&0x3 != 0x3 { // RTF_UP | RTF_GATEWAY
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
