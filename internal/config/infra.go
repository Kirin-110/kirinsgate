package config

import (
	"fmt"
	"strconv"
	"strings"
)

// Build-time defaults injectable via -ldflags:
//   -X github.com/Kirin-110/kirinsgate/internal/config.BuildDomain=example.org
//   -X github.com/Kirin-110/kirinsgate/internal/config.BuildSubApp=sync
//   -X github.com/Kirin-110/kirinsgate/internal/config.BuildSubDNS=ns1
//   -X github.com/Kirin-110/kirinsgate/internal/config.BuildHTTPSPort=8443
// Empty BuildDomain by default so public builds never phone home to any private server.
var (
	BuildDomain       = ""
	BuildSubApp       = "sync"
	BuildSubDNS       = "ns1"
	BuildHTTPSPort    = ""
	BuildSTUNPort     = ""
	BuildCloudURL         = ""
	BuildUpdateURL        = ""
	BuildUpdatePubKey     = ""
	BuildGitHubRepo       = "Kirin-110/kirinsgate"
	BuildTelemetryDefault = ""
	BuildCanaryDefault    = ""
	BuildTelemetryToken   = ""
)

// Subdomains defines the 2 customizable subdomains used by a self-hosted Kirins;Gate deployment:
//   - App: single host serving /api (cloud/bot), /panel (web remote), /ip (IPv4/IPv6 echo), and STUN
//   - DNS: delegated host running kg-dns authoritative whoami responder (UDP/53)
type Subdomains struct {
	App string `yaml:"app" json:"app"`
	DNS string `yaml:"dns" json:"dns"`
}

// Infra configures self-hosted internet infrastructure. Setting Domain derives all endpoints
// across 2 subdomains (App + DNS); HTTPSPort lets you host without touching ports 80/443.
// Any explicit URL/host field overrides the derived value.
type Infra struct {
	Domain       string     `yaml:"domain" json:"domain"`
	Subdomains   Subdomains `yaml:"subdomains" json:"subdomains"`
	HTTPSPort    int        `yaml:"https_port" json:"https_port"`
	STUNPort     int        `yaml:"stun_port" json:"stun_port"`
	CloudURL     string     `yaml:"cloud_url" json:"cloud_url"`
	UpdateURL    string     `yaml:"update_url" json:"update_url"`
	UpdatePubKey string     `yaml:"update_pubkey" json:"update_pubkey"`
	DNSCheckHost   string     `yaml:"dns_check_host" json:"dns_check_host"`
	TelemetryToken string     `yaml:"telemetry_token" json:"telemetry_token"`
	GeoServices    []string   `yaml:"geo_services" json:"geo_services"`
	STUNServers    []string   `yaml:"stun_servers" json:"stun_servers"`
}

func parseBoolDefault(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "on":
		return true
	default:
		return false
	}
}

func parsePort(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func DefaultInfra() Infra {
	return Infra{
		Domain: strings.TrimSpace(BuildDomain),
		Subdomains: Subdomains{
			App: defaultIfEmpty(BuildSubApp, "sync"),
			DNS: defaultIfEmpty(BuildSubDNS, "ns1"),
		},
		HTTPSPort:    parsePort(BuildHTTPSPort),
		STUNPort:     parsePort(BuildSTUNPort),
		CloudURL:       strings.TrimSpace(BuildCloudURL),
		UpdateURL:      strings.TrimSpace(BuildUpdateURL),
		UpdatePubKey:   strings.TrimSpace(BuildUpdatePubKey),
		TelemetryToken: strings.TrimSpace(BuildTelemetryToken),
	}
}

func defaultIfEmpty(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

func cleanHost(sub, domain string) string {
	sub = strings.Trim(strings.TrimSpace(sub), ".")
	domain = strings.Trim(strings.TrimSpace(domain), "./")
	domain = strings.TrimPrefix(strings.TrimPrefix(domain, "https://"), "http://")
	if domain == "" {
		return ""
	}
	if sub == "" {
		return domain
	}
	return sub + "." + domain
}

// AppHost returns the resolved main subdomain FQDN (<app>.<domain>), or "".
func (in Infra) AppHost() string {
	return cleanHost(defaultIfEmpty(in.Subdomains.App, "sync"), in.Domain)
}

// AppOrigin returns https://<app>.<domain> (or https://<app>.<domain>:<port> when HTTPSPort is non-443).
func (in Infra) AppOrigin() string {
	h := in.AppHost()
	if h == "" {
		return ""
	}
	if in.HTTPSPort > 0 && in.HTTPSPort != 443 && in.HTTPSPort <= 65535 {
		return fmt.Sprintf("https://%s:%d", h, in.HTTPSPort)
	}
	return "https://" + h
}

// EffectiveCloudURL returns the active cloud API base URL, or "" if no cloud server is configured.
func (in Infra) EffectiveCloudURL() string {
	if u := strings.TrimRight(strings.TrimSpace(in.CloudURL), "/"); u != "" {
		return u
	}
	if orig := in.AppOrigin(); orig != "" {
		return orig + "/api"
	}
	return ""
}

// EffectiveUpdateURL returns the release metadata endpoint (may be "" -> GitHub Releases fallback).
func (in Infra) EffectiveUpdateURL() string {
	if u := strings.TrimSpace(in.UpdateURL); u != "" {
		return u
	}
	if cu := in.EffectiveCloudURL(); cu != "" {
		return cu + "/latest"
	}
	return ""
}

// EffectiveDNSHost returns the hostname queried to detect the outbound recursive DNS resolver IP.
func (in Infra) EffectiveDNSHost() string {
	if h := strings.TrimSpace(in.DNSCheckHost); h != "" {
		return h
	}
	if h := cleanHost(defaultIfEmpty(in.Subdomains.DNS, "ns1"), in.Domain); h != "" {
		return h
	}
	return "whoami.akamai.net"
}

// EffectiveSTUNServers returns STUN URIs exposed to the browser extension for WebRTC leak checks.
func (in Infra) EffectiveSTUNServers() []string {
	var out []string
	if len(in.STUNServers) > 0 {
		for _, s := range in.STUNServers {
			s = strings.TrimSpace(s)
			if s != "" {
				if !strings.HasPrefix(s, "stun:") {
					s = "stun:" + s
				}
				out = append(out, s)
			}
		}
		return out
	}
	if h := in.AppHost(); h != "" {
		port := in.STUNPort
		if port <= 0 || port > 65535 {
			port = 3478
		}
		out = append(out, fmt.Sprintf("stun:%s:%d", h, port))
	}
	out = append(out, "stun:stun.l.google.com:19302")
	return out
}

// EffectiveGeoServices returns GeoIP country lookup URL templates (with %s placeholder).
func (in Infra) EffectiveGeoServices() []string {
	defaults := []string{
		"https://ipinfo.io/%s/country",
		"https://ipapi.co/%s/country/",
		"https://api.country.is/%s",
	}
	if len(in.GeoServices) > 0 {
		return append([]string(nil), in.GeoServices...)
	}
	if cu := in.EffectiveCloudURL(); cu != "" {
		return append([]string{cu + "/geo/%s"}, defaults...)
	}
	return defaults
}

// EffectiveIPServices prepends https://<app>.<domain>[:<port>]/ip to ip_services.
func (c *Config) EffectiveIPServices() []string {
	out := append([]string(nil), c.IPServices...)
	if orig := c.Infra.AppOrigin(); orig != "" {
		u := orig + "/ip"
		if !containsStr(out, u) {
			out = append([]string{u}, out...)
		}
	}
	return out
}

// EffectiveIPv6Services prepends https://<app>.<domain>[:<port>]/ip to ipv6_services.
func (c *Config) EffectiveIPv6Services() []string {
	out := append([]string(nil), c.IPv6Services...)
	if orig := c.Infra.AppOrigin(); orig != "" {
		u := orig + "/ip"
		if !containsStr(out, u) {
			out = append([]string{u}, out...)
		}
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if strings.TrimRight(x, "/") == strings.TrimRight(s, "/") {
			return true
		}
	}
	return false
}

func (in Infra) Clone() Infra {
	cp := in
	cp.GeoServices = append([]string(nil), in.GeoServices...)
	cp.STUNServers = append([]string(nil), in.STUNServers...)
	return cp
}
