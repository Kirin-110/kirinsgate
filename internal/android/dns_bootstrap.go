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
	"sync/atomic"
	"time"
)

const (
	dnsPropCacheTTL       = 20 * time.Second
	dnsPropTimeout        = 1500 * time.Millisecond
	dnsDumpsysConnTimeout = 2500 * time.Millisecond
)

var (
	defaultDNSFallbacks = []string{"1.1.1.1:53", "8.8.8.8:53"}

	installedDNSResolver atomic.Pointer[AndroidDNSResolver]

	reActiveDefaultNet = regexp.MustCompile(`(?i)Active default network:\s*(\d+)`)
	reNetworkAgentID   = regexp.MustCompile(`(?i)\bnetwork\{(\d+)\}`)
	reDNSAddresses     = regexp.MustCompile(`(?i)DnsAddresses:\s*\[([^\]]*)\]`)
	reNIBlock          = regexp.MustCompile(`(?i)\bni\{([^}]*)\}`)
	reWordConnected    = regexp.MustCompile(`(?i)\bCONNECTED\b`)
	reWordDisconnected = regexp.MustCompile(`(?i)\b(?:DISCONNECTED|SUSPENDED)\b`)
	reTransports       = regexp.MustCompile(`(?i)Transports:\s*([^\]]+?)(?:\s+Capabilities:|\]|\n|$)`)
	reWordVPN          = regexp.MustCompile(`(?i)\bVPN\b`)
	reInterfaceTun     = regexp.MustCompile(`(?i)InterfaceName:\s*tun\d*\b`)
)

// AndroidDNSResolver resolves active Android DNS servers via `getprop net.dns1` / `net.dns2`
// (Android <= 14) and `dumpsys connectivity` (Android 15–17), with a 20s serialized cache
// and public fallback servers. Required for static CGO_ENABLED=0 Go binaries on Android
// because `/etc/resolv.conf` does not exist.
type AndroidDNSResolver struct {
	runner CmdRunner
	dialer *net.Dialer
	nowFn  func() time.Time

	refreshMu sync.Mutex // serializes cache refreshes (prevents dumpsys thundering herd)
	mu        sync.Mutex
	cached    []string
	cachedAt  time.Time
	attempt   atomic.Uint64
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
	installedDNSResolver.Store(r)
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = r.Dial
	return r
}

// InvalidateAndroidDNSCache clears the cached DNS server list of the installed
// AndroidDNSResolver so the next lookup immediately re-reads active network DNS
// (called on netlink / EvNetChanged events).
func InvalidateAndroidDNSCache() {
	if r := installedDNSResolver.Load(); r != nil {
		r.Invalidate()
	}
}

// Invalidate clears this resolver's cached DNS server list.
func (r *AndroidDNSResolver) Invalidate() {
	r.mu.Lock()
	r.cached = nil
	r.cachedAt = time.Time{}
	r.mu.Unlock()
}

// ResolveServers returns active DNS host:port targets cached for 20 seconds.
// Concurrent callers share a single refresh via double-checked locking so parallel
// PublicIP goroutines never spawn concurrent `dumpsys connectivity` subprocesses.
//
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

	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	// Double-check after acquiring refreshMu in case another goroutine already refreshed.
	now = r.nowFn()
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
	r.cachedAt = r.nowFn()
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
// Active default physical network (Wi-Fi/LTE), and never letting `NOT_SUSPENDED`
// capabilities or background/disconnected cellular networks override active VPN/default DNS.
func ParseDumpsysConnectivityDNS(dump string) []string {
	activeNetID := ""
	if m := reActiveDefaultNet.FindStringSubmatch(dump); len(m) == 2 {
		activeNetID = m[1]
	}

	blocks := splitNetworkAgentBlocks(dump)
	if len(blocks) == 0 {
		// Minimal snippet without NetworkAgentInfo headers.
		return extractDNSFromBlock(dump)
	}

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
	default:
		return nil
	}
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

// isBlockConnected checks the network connection state strictly inside `ni{...}` when present
// (or with word-boundary checks ignoring `NOT_SUSPENDED` capabilities), preventing Android 16's
// `NOT_CONGESTED&NOT_SUSPENDED&NOT_VCN_MANAGED` capability string from rejecting live networks.
func isBlockConnected(blk string) bool {
	if m := reNIBlock.FindStringSubmatch(blk); len(m) == 2 {
		ni := m[1]
		if reWordDisconnected.MatchString(ni) {
			return false
		}
		return reWordConnected.MatchString(ni)
	}
	cleaned := strings.ReplaceAll(strings.ToUpper(blk), "NOT_SUSPENDED", "")
	if reWordDisconnected.MatchString(cleaned) {
		return false
	}
	return reWordConnected.MatchString(cleaned)
}

func isBlockVPN(blk string) bool {
	upper := strings.ToUpper(blk)
	if strings.Contains(upper, "TRANSPORT_VPN") || strings.Contains(upper, "TYPE: VPN") {
		return true
	}
	if reInterfaceTun.MatchString(blk) {
		return true
	}
	if m := reNIBlock.FindStringSubmatch(blk); len(m) == 2 && reWordVPN.MatchString(m[1]) {
		return true
	}
	if m := reTransports.FindStringSubmatch(blk); len(m) == 2 && reWordVPN.MatchString(m[1]) {
		return true
	}
	return false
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

// pickUDPTarget chooses the DNS server for a UDP Dial call.
// Because UDP DialContext always succeeds immediately even for an unreachable server,
// Go's pure-Go stub resolver retries by rotating through its default addresses
// ("127.0.0.1:53" -> "[::1]:53") across attempts. Mapping those retries to different
// servers (and public fallbacks if all discovered servers fail) prevents sticking on
// a dead servers[0] while keeping attempt 1 on the real active DNS for accurate DNS leak checks.
func (r *AndroidDNSResolver) pickUDPTarget(servers []string, address string) string {
	if len(servers) == 0 {
		servers = defaultDNSFallbacks
	}
	n := r.attempt.Add(1) - 1
	isRetrySlot := strings.HasPrefix(address, "[::1]") || strings.HasPrefix(address, "::1")

	if len(servers) > 1 {
		if isRetrySlot {
			return servers[int((n+1)%uint64(len(servers)))]
		}
		return servers[int(n%uint64(len(servers)))]
	}
	if isRetrySlot {
		// Primary single DNS timed out on slot 1 -> fail over to public fallback on slot 2.
		for _, fb := range defaultDNSFallbacks {
			if fb != servers[0] {
				return fb
			}
		}
	}
	return servers[0]
}

// Dial connects to the active Android DNS servers, rotating UDP retries across
// discovered servers (and fallbacks) so a blackholed servers[0] cannot stall lookups.
func (r *AndroidDNSResolver) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	servers := r.ResolveServers(ctx)

	if strings.HasPrefix(network, "udp") {
		target := r.pickUDPTarget(servers, address)
		if conn, err := r.dialer.DialContext(ctx, network, target); err == nil {
			return conn, nil
		}
		// If dialing target errored synchronously (e.g. IPv6 unsupported), fall through to try others.
	}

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
