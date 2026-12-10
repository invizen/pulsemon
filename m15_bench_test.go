package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// BenchmarkResolveICMPCacheHitParallel measures the read-heavy DNS cache hit
// path (dnsResolver.mu). m15: RWMutex lets concurrent hits share the lock.
func BenchmarkResolveICMPCacheHitParallel(b *testing.B) {
	d := newDNSResolver()
	ip := net.ParseIP("10.1.2.3").To4()
	const target = "m15-bench.invalid"
	d.mu.Lock()
	d.cache[target] = dnsCacheEntry{ip: ip, expires: time.Now().Add(time.Hour)}
	d.mu.Unlock()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := d.resolveICMP(ctx, target); err != nil {
				b.Fatal(err)
			}
		}
	})
}
