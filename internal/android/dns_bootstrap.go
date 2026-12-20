package android

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	dnsPropCacheTTL = 2 * time.Second
	dnsPropTimeout  = 1500 * time.Millisecond
)

var defaultDNSFallbacks = []string{"1.1.1.1:53", "8.8.8.8:53"}

// AndroidDNSResolver resolves active Android DNS servers via `getprop net.dns1` / `net.dns2`
// with a short 2s cache and public fallback servers. Required for static CGO_ENABLED=0
// Go binaries on Android because `/etc/resolv.conf` does not exist.
type AndroidDNSResolver struct {
	runner CmdRunner
	dialer *net.Dialer
	nowFn  func() time.Time

	mu       sync.Mutex
	cached   []string
	cachedAt time.Time
}

// NeedsAndroidDNSBootstrap reports whether `/etc/resolv.conf` is absent (typical on Android).
func NeedsAndroidDNSBootstrap() bool {
	_, err := os.Stat("/etc/resolv.conf")
	return errors.Is(err, os.ErrNotExist)
}

// NewAndroidDNSResolver constructs an AndroidDNSResolver without mutating net.DefaultResolver.
func NewAndroidDNSResolver(runner CmdRunner) *AndroidDNSResolver {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &AndroidDNSResolver{
		runner: runner,
		dialer: &net.Dialer{Timeout: 3 * time.Second},
		nowFn:  time.Now,
	}
}

// InstallAndroidDNSResolver configures Go's pure-Go net.DefaultResolver to dynamically
// dial Android's active DNS servers from getprop net.dns1 / net.dns2 (with fallback to
// 1.1.1.1:53 and 8.8.8.8:53).
func InstallAndroidDNSResolver(runner CmdRunner) *AndroidDNSResolver {
	r := NewAndroidDNSResolver(runner)
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = r.Dial
	return r
}

// ResolveServers returns active DNS host:port targets from `getprop net.dns1` / `net.dns2`,
// cached for 2 seconds, falling back to 1.1.1.1:53 and 8.8.8.8:53 when none are reported.
func (r *AndroidDNSResolver) ResolveServers(ctx context.Context) []string {
	now := r.nowFn()
	r.mu.Lock()
	if len(r.cached) > 0 && now.Sub(r.cachedAt) < dnsPropCacheTTL {
		out := append([]string(nil), r.cached...)
		r.mu.Unlock()
		return out
	}
	r.mu.Unlock()

	var servers []string
	seen := map[string]bool{}
	for _, prop := range []string{"net.dns1", "net.dns2"} {
		pctx, cancel := context.WithTimeout(ctx, dnsPropTimeout)
		out, err := r.runner.Run(pctx, "getprop", prop)
		cancel()
		if err != nil {
			continue
		}
		if hp, ok := parseDNSPropAddress(string(out)); ok && !seen[hp] {
			seen[hp] = true
			servers = append(servers, hp)
		}
	}
	if len(servers) == 0 {
		servers = append([]string(nil), defaultDNSFallbacks...)
	}

	r.mu.Lock()
	r.cached = append([]string(nil), servers...)
	r.cachedAt = now
	r.mu.Unlock()
	return servers
}

func parseDNSPropAddress(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Some devices append zone identifiers (e.g. fe80::1%wlan0) or port; handle bare IP first.
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() {
			return "", false
		}
		return net.JoinHostPort(addr.String(), "53"), true
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if addr, perr := netip.ParseAddr(host); perr == nil && !addr.IsUnspecified() && port != "" {
			return net.JoinHostPort(addr.String(), port), true
		}
	}
	return "", false
}

// Dial connects to the active Android DNS servers in priority order, falling back to
// 1.1.1.1:53 and 8.8.8.8:53 if dialing the property-configured DNS servers fails.
func (r *AndroidDNSResolver) Dial(ctx context.Context, network, _ string) (net.Conn, error) {
	servers := r.ResolveServers(ctx)
	tried := make(map[string]bool, len(servers)+len(defaultDNSFallbacks))

	var lastErr error
	for _, srv := range servers {
		tried[srv] = true
		conn, err := r.dialer.DialContext(ctx, network, srv)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	for _, fb := range defaultDNSFallbacks {
		if tried[fb] {
			continue
		}
		conn, err := r.dialer.DialContext(ctx, network, fb)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS servers available")
	}
	return nil, lastErr
}
