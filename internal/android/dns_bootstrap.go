package android

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	dnsPropCacheTTL       = 5 * time.Second
	dnsPropTimeout        = 1500 * time.Millisecond
	dnsDumpsysConnTimeout = 2500 * time.Millisecond
)

var (
	defaultDNSFallbacks = []string{"1.1.1.1:53", "8.8.8.8:53"}

	reActiveDefaultNet = regexp.MustCompile(`(?i)Active default network:\s*(\d+)`)
	reNetworkAgentID   = regexp.MustCompile(`(?i)\bnetwork\{(\d+)\}`)
	reDNSAddresses     = regexp.MustCompile(`(?i)DnsAddresses:\s*\[([^\]]*)\]`)
)

// AndroidDNSResolver resolves active Android DNS servers via `getprop net.dns1` / `net.dns2`
// (Android <= 14) and `dumpsys connectivity` (Android 15–17), with a 5s cache and public
// fallback servers. Required for static CGO_ENABLED=0 Go binaries on Android because
// `/etc/resolv.conf` does not exist.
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
// dial Android's active DNS servers (getprop net.dns1/2 -> dumpsys connectivity ->
// 1.1.1.1:53 / 8.8.8.8:53 fallback).
func InstallAndroidDNSResolver(runner CmdRunner) *AndroidDNSResolver {
	r := NewAndroidDNSResolver(runner)
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = r.Dial
	return r
}

// ResolveServers returns active DNS host:port targets cached for 5 seconds.
// Resolution order:
//  1. `getprop net.dns1` / `getprop net.dns2`
//  2. `dumpsys connectivity` (CONNECTED VPN network preferred, then Active default network, then any CONNECTED network)
//  3. Fallback: `1.1.1.1:53`, `8.8.8.8:53`
func (r *AndroidDNSResolver) ResolveServers(ctx context.Context) []string {
	now := r.nowFn()
	r.mu.Lock()
	if len(r.cached) > 0 && now.Sub(r.cachedAt) < dnsPropCacheTTL {
		out := append([]string(nil), r.cached...)
		r.mu.Unlock()
		return out
	}
	r.mu.Unlock()

	servers := readAndroidDNSServers(ctx, r.runner)

	r.mu.Lock()
	r.cached = append([]string(nil), servers...)
	r.cachedAt = now
	r.mu.Unlock()
	return servers
}

func readAndroidDNSServers(ctx context.Context, runner CmdRunner) []string {
	// 1. Fast path: legacy Android net.dns1 / net.dns2 properties.
	var servers []string
	seen := map[string]bool{}
	for _, prop := range []string{"net.dns1", "net.dns2"} {
		pctx, cancel := context.WithTimeout(ctx, dnsPropTimeout)
		out, err := runner.Run(pctx, "getprop", prop)
		cancel()
		if err != nil {
			continue
		}
		if hp, ok := parseDNSPropAddress(string(out)); ok && !seen[hp] {
			seen[hp] = true
			servers = append(servers, hp)
		}
	}
	if len(servers) > 0 {
		return servers
	}

	// 2. Android 15–17 path: parse active network DnsAddresses from `dumpsys connectivity`.
	dctx, cancel := context.WithTimeout(ctx, dnsDumpsysConnTimeout)
	out, err := runner.Run(dctx, "dumpsys", "connectivity")
	cancel()
	if err == nil && len(out) > 0 {
		if parsed := ParseDumpsysConnectivityDNS(string(out)); len(parsed) > 0 {
			return parsed
		}
	}

	// 3. Final fallback.
	return append([]string(nil), defaultDNSFallbacks...)
}

// ParseDumpsysConnectivityDNS extracts active DNS servers (`host:53`) from Android's
// `dumpsys connectivity` output, preferring an active CONNECTED VPN network over the
// default physical network (Wi-Fi/LTE), and falling back to any CONNECTED network.
func ParseDumpsysConnectivityDNS(dump string) []string {
	activeNetID := ""
	if m := reActiveDefaultNet.FindStringSubmatch(dump); len(m) == 2 {
		activeNetID = m[1]
	}

	blocks := splitNetworkAgentBlocks(dump)
	var vpnDNS, defaultDNS, otherDNS []string

	for _, blk := range blocks {
		if !isBlockConnected(blk) {
			continue
		}
		addrs := extractDNSFromBlock(blk)
		if len(addrs) == 0 {
			continue
		}
		netID := ""
		if m := reNetworkAgentID.FindStringSubmatch(blk); len(m) == 2 {
			netID = m[1]
		}
		switch {
		case isBlockVPN(blk):
			vpnDNS = appendUniqueDNS(vpnDNS, addrs)
		case activeNetID != "" && netID == activeNetID:
			defaultDNS = appendUniqueDNS(defaultDNS, addrs)
		default:
			otherDNS = appendUniqueDNS(otherDNS, addrs)
		}
	}

	switch {
	case len(vpnDNS) > 0:
		return vpnDNS
	case len(defaultDNS) > 0:
		return defaultDNS
	case len(otherDNS) > 0:
		return otherDNS
	}

	// Fallback if dump only had standalone DnsAddresses lines without NetworkAgentInfo headers.
	return extractDNSFromBlock(dump)
}

func splitNetworkAgentBlocks(dump string) []string {
	const marker = "NetworkAgentInfo{"
	var blocks []string
	rest := dump
	for {
		idx := strings.Index(rest, marker)
		if idx < 0 {
			break
		}
		rest = rest[idx:]
		next := strings.Index(rest[len(marker):], marker)
		if next < 0 {
			blocks = append(blocks, rest)
			break
		}
		blocks = append(blocks, rest[:len(marker)+next])
		rest = rest[len(marker)+next:]
	}
	return blocks
}

func isBlockConnected(blk string) bool {
	upper := strings.ToUpper(blk)
	if strings.Contains(upper, "DISCONNECTED") || strings.Contains(upper, "SUSPENDED") {
		// Only treat as connected if an explicit CONNECTED/CONNECTED state is present.
		return strings.Contains(upper, "CONNECTED/CONNECTED")
	}
	return strings.Contains(upper, "CONNECTED")
}

func isBlockVPN(blk string) bool {
	upper := strings.ToUpper(blk)
	return strings.Contains(upper, "TRANSPORT_VPN") ||
		strings.Contains(upper, "TRANSPORTS: VPN") ||
		strings.Contains(upper, "TRANSPORTS: [VPN") ||
		strings.Contains(upper, "TYPE: VPN") ||
		strings.Contains(upper, "NI{VPN")
}

func extractDNSFromBlock(blk string) []string {
	matches := reDNSAddresses.FindAllStringSubmatch(blk, -1)
	var out []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tokens := strings.FieldsFunc(m[1], func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		})
		for _, tok := range tokens {
			tok = strings.TrimPrefix(strings.TrimSpace(tok), "/")
			if hp, ok := parseDNSPropAddress(tok); ok {
				out = appendUniqueDNS(out, []string{hp})
			}
		}
	}
	return out
}

func appendUniqueDNS(dst, src []string) []string {
	seen := make(map[string]bool, len(dst)+len(src))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func parseDNSPropAddress(raw string) (string, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "/")
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return "", false
		}
		return net.JoinHostPort(addr.String(), "53"), true
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if addr, perr := netip.ParseAddr(host); perr == nil && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && port != "" {
			return net.JoinHostPort(addr.String(), port), true
		}
	}
	return "", false
}

// Dial connects to the active Android DNS servers in priority order, falling back to
// 1.1.1.1:53 and 8.8.8.8:53 if dialing the discovered DNS servers fails.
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
