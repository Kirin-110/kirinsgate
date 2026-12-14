package netwatch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
)

// A local network is recognised by its router's MAC address: it needs no
// permissions (unlike the Wi-Fi name on recent macOS) and is the same at home
// whether you're on Wi-Fi or a cable.

// normMAC accepts "50:ff:20:1:2:3" (macOS arp drops leading zeros) and "50-FF-20-01-02-03".
func normMAC(s string) string {
	parts := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(s)), func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return ""
	}
	zero := true
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		if len(p) != 2 || strings.Trim(p, "0123456789abcdef") != "" {
			return ""
		}
		if p != "00" {
			zero = false
		}
		parts[i] = p
	}
	if zero {
		return "" // 00:00:00:00:00:00 means "incomplete"
	}
	return strings.Join(parts, ":")
}

// NetworkID returns the router MAC of the physical network, or "" if unknown.
func NetworkID() string { return normMAC(gatewayMAC()) }

// DNSResolver finds the public address of the DNS server that resolves for us.
func DNSResolver(ctx context.Context) string {
	return DNSResolverHost(ctx, "whoami.akamai.net")
}

// DNSResolverHost queries a custom DNS whoami host (e.g. ns1.example.org) and
// returns the outbound public IPv4 of the recursive resolver. For custom hosts
// a random nonce label is prepended to prevent recursive resolver caching.
func DNSResolverHost(ctx context.Context, host string) string {
	host = strings.Trim(strings.TrimSpace(host), ".")
	if host == "" {
		host = "whoami.akamai.net"
	}
	queryHost := host
	if host != "whoami.akamai.net" {
		var b [4]byte
		_, _ = rand.Read(b[:])
		queryHost = hex.EncodeToString(b[:]) + "." + host
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, queryHost)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback() {
			return a
		}
	}
	return ""
}
