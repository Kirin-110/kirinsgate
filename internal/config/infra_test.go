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

func TestTelemetryCanaryBuildDefaultsAndRoundTrip(t *testing.T) {
	// Public defaults must be off/empty.
	pub := Default()
	if pub.Telemetry || pub.Canary || pub.Infra.TelemetryToken != "" {
		t.Fatalf("public defaults must disable telemetry/canary: %+v", pub)
	}

	origT, origC, origTok := BuildTelemetryDefault, BuildCanaryDefault, BuildTelemetryToken
	t.Cleanup(func() {
		BuildTelemetryDefault, BuildCanaryDefault, BuildTelemetryToken = origT, origC, origTok
	})

	for _, v := range []string{"true", "1", "on", " TRUE "} {
		BuildTelemetryDefault = v
		BuildCanaryDefault = v
		BuildTelemetryToken = "test-shared-token"
		c := Default()
		if !c.Telemetry || !c.Canary || c.Infra.TelemetryToken != "test-shared-token" {
			t.Fatalf("build default %q failed: telemetry=%v canary=%v tok=%q", v, c.Telemetry, c.Canary, c.Infra.TelemetryToken)
		}
	}

	// Existing config.yaml without telemetry/canary keys inherits build defaults;
	// explicit false overrides them cleanly.
	inherited, err := Parse([]byte("apps: [claude]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !inherited.Telemetry || !inherited.Canary || inherited.Infra.TelemetryToken != "test-shared-token" {
		t.Fatalf("missing keys should inherit build defaults: %+v", inherited)
	}
	explicitOff, err := Parse([]byte("telemetry: false\ncanary: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if explicitOff.Telemetry || explicitOff.Canary {
		t.Fatalf("explicit false must override build defaults: %+v", explicitOff)
	}

	// Clone and Render->Parse round-trip preserve telemetry, canary, and telemetry_token.
	cp := inherited.Clone()
	if !cp.Telemetry || !cp.Canary || cp.Infra.TelemetryToken != "test-shared-token" {
		t.Fatalf("Clone lost fields: %+v", cp)
	}
	rendered := Render(cp)
	parsed, err := Parse([]byte(rendered))
	if err != nil {
		t.Fatalf("Parse(Render): %v\n%s", err, rendered)
	}
	if !parsed.Telemetry || !parsed.Canary || parsed.Infra.TelemetryToken != "test-shared-token" {
		t.Fatalf("round-trip lost fields: %+v", parsed)
	}
}
