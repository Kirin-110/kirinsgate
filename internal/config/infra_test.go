package config

import (
	"slices"
	"testing"
)

func TestInfraCustomSubdomains(t *testing.T) {
	raw := `
infra:
  domain: "clean-example.org"
  subdomains:
    api: "gate"
    ip: "echo4"
    ip6: "echo6"
    dns: "ns-check"
    stun: "rtc"
`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if got := c.Infra.EffectiveCloudURL(); got != "https://gate.clean-example.org/api" {
		t.Fatalf("CloudURL = %q", got)
	}
	if got := c.Infra.EffectiveUpdateURL(); got != "https://gate.clean-example.org/api/latest" {
		t.Fatalf("UpdateURL = %q", got)
	}
	if got := c.Infra.EffectiveDNSHost(); got != "ns-check.clean-example.org" {
		t.Fatalf("DNSHost = %q", got)
	}
	if !slices.Contains(c.EffectiveIPServices(), "https://echo4.clean-example.org") {
		t.Fatalf("IPServices missing custom subdomain: %v", c.EffectiveIPServices())
	}
	if !slices.Contains(c.EffectiveIPv6Services(), "https://echo6.clean-example.org") {
		t.Fatalf("IPv6Services missing custom subdomain: %v", c.EffectiveIPv6Services())
	}
	stuns := c.Infra.EffectiveSTUNServers()
	if len(stuns) < 2 || stuns[0] != "stun:rtc.clean-example.org:3478" {
		t.Fatalf("STUNServers = %v", stuns)
	}
}

func TestInfraExplicitOverrides(t *testing.T) {
	raw := `
infra:
  domain: "clean-example.org"
  cloud_url: "https://custom.other.net/kg"
  dns_check_host: "custom-dns.other.net"
  stun_servers: ["custom-stun.other.net:3478"]
`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if got := c.Infra.EffectiveCloudURL(); got != "https://custom.other.net/kg" {
		t.Fatalf("CloudURL override = %q", got)
	}
	if got := c.Infra.EffectiveDNSHost(); got != "custom-dns.other.net" {
		t.Fatalf("DNSHost override = %q", got)
	}
	if got := c.Infra.EffectiveSTUNServers(); len(got) != 1 || got[0] != "stun:custom-stun.other.net:3478" {
		t.Fatalf("STUNServers override = %v", got)
	}
}
