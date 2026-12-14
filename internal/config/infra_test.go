package config

import (
	"slices"
	"testing"
)

func TestInfraTwoSubdomainsCustomPort(t *testing.T) {
	raw := `
infra:
  domain: "clean-example.org"
  https_port: 8443
  stun_port: 3478
  subdomains:
    app: "sync"
    dns: "ns1"
`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if got := c.Infra.EffectiveCloudURL(); got != "https://sync.clean-example.org:8443/api" {
		t.Fatalf("CloudURL = %q", got)
	}
	if got := c.Infra.EffectiveUpdateURL(); got != "https://sync.clean-example.org:8443/api/latest" {
		t.Fatalf("UpdateURL = %q", got)
	}
	if got := c.Infra.EffectiveDNSHost(); got != "ns1.clean-example.org" {
		t.Fatalf("DNSHost = %q", got)
	}
	if !slices.Contains(c.EffectiveIPServices(), "https://sync.clean-example.org:8443/ip") {
		t.Fatalf("IPServices missing custom /ip endpoint: %v", c.EffectiveIPServices())
	}
	if !slices.Contains(c.EffectiveIPv6Services(), "https://sync.clean-example.org:8443/ip") {
		t.Fatalf("IPv6Services missing custom /ip endpoint: %v", c.EffectiveIPv6Services())
	}
	stuns := c.Infra.EffectiveSTUNServers()
	if len(stuns) < 2 || stuns[0] != "stun:sync.clean-example.org:3478" {
		t.Fatalf("STUNServers = %v", stuns)
	}
}

func TestInfraExplicitOverrides(t *testing.T) {
	raw := `
infra:
  domain: "clean-example.org"
  https_port: 8443
  cloud_url: "https://custom.other.net:2053/kg"
  dns_check_host: "custom-dns.other.net"
  stun_servers: ["custom-stun.other.net:3478"]
`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if got := c.Infra.EffectiveCloudURL(); got != "https://custom.other.net:2053/kg" {
		t.Fatalf("CloudURL override = %q", got)
	}
	if got := c.Infra.EffectiveDNSHost(); got != "custom-dns.other.net" {
		t.Fatalf("DNSHost override = %q", got)
	}
	if got := c.Infra.EffectiveSTUNServers(); len(got) != 1 || got[0] != "stun:custom-stun.other.net:3478" {
		t.Fatalf("STUNServers override = %v", got)
	}
}
