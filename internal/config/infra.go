package config

import "strings"

// Build-time defaults injectable via -ldflags "-X github.com/Kirin-110/kirinsgate/internal/config.BuildDomain=example.org ...".
// Empty by default so public builds never phone home to any hardcoded private domain.
var (
	BuildDomain       = ""
	BuildSubAPI       = "api"
	BuildSubIP        = "ip"
	BuildSubIPv6      = ""
	BuildSubDNS       = "dns"
	BuildSubSTUN      = "stun"
	BuildCloudURL     = ""
	BuildUpdateURL    = ""
	BuildUpdatePubKey = ""
	BuildGitHubRepo   = "Kirin-110/kirinsgate"
)

// Subdomains lets each self-hoster pick arbitrary subdomain names (avoiding keywords like vpn/bypass).
type Subdomains struct {
	API  string `yaml:"api" json:"api"`
	IP   string `yaml:"ip" json:"ip"`
	IPv6 string `yaml:"ip6" json:"ip6"`
	DNS  string `yaml:"dns" json:"dns"`
	STUN string `yaml:"stun" json:"stun"`
}

// Infra configures self-hosted internet infrastructure. Setting Domain derives all endpoints
// using Subdomains; any explicit URL/host field overrides the derived value.
type Infra struct {
	Domain       string     `yaml:"domain" json:"domain"`
	Subdomains   Subdomains `yaml:"subdomains" json:"subdomains"`
	CloudURL     string     `yaml:"cloud_url" json:"cloud_url"`
	UpdateURL    string     `yaml:"update_url" json:"update_url"`
	UpdatePubKey string     `yaml:"update_pubkey" json:"update_pubkey"`
	DNSCheckHost string     `yaml:"dns_check_host" json:"dns_check_host"`
	GeoServices  []string   `yaml:"geo_services" json:"geo_services"`
	STUNServers  []string   `yaml:"stun_servers" json:"stun_servers"`
}

func DefaultInfra() Infra {
	return Infra{
		Domain: strings.TrimSpace(BuildDomain),
		Subdomains: Subdomains{
			API:  defaultIfEmpty(BuildSubAPI, "api"),
			IP:   defaultIfEmpty(BuildSubIP, "ip"),
			IPv6: strings.TrimSpace(BuildSubIPv6),
			DNS:  defaultIfEmpty(BuildSubDNS, "dns"),
			STUN: defaultIfEmpty(BuildSubSTUN, "stun"),
		},
		CloudURL:     strings.TrimSpace(BuildCloudURL),
		UpdateURL:    strings.TrimSpace(BuildUpdateURL),
		UpdatePubKey: strings.TrimSpace(BuildUpdatePubKey),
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

// EffectiveCloudURL returns the active cloud API base URL, or "" if no cloud server is configured.
func (in Infra) EffectiveCloudURL() string {
	if u := strings.TrimRight(strings.TrimSpace(in.CloudURL), "/"); u != "" {
		return u
	}
	if h := cleanHost(defaultIfEmpty(in.Subdomains.API, "api"), in.Domain); h != "" {
		return "https://" + h + "/api"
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
	if h := cleanHost(defaultIfEmpty(in.Subdomains.DNS, "dns"), in.Domain); h != "" {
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
	if h := cleanHost(defaultIfEmpty(in.Subdomains.STUN, "stun"), in.Domain); h != "" {
		out = append(out, "stun:"+h+":3478")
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

// EffectiveIPServices prepends the user's self-hosted IP endpoint (if Infra.Domain is set) to services.
func (c *Config) EffectiveIPServices() []string {
	out := append([]string(nil), c.IPServices...)
	if h := cleanHost(defaultIfEmpty(c.Infra.Subdomains.IP, "ip"), c.Infra.Domain); h != "" {
		u := "https://" + h
		if !containsStr(out, u) {
			out = append([]string{u}, out...)
		}
	}
	return out
}

// EffectiveIPv6Services prepends the user's self-hosted IPv6 endpoint (if Infra.Domain is set) to ipv6_services.
func (c *Config) EffectiveIPv6Services() []string {
	out := append([]string(nil), c.IPv6Services...)
	sub := strings.TrimSpace(c.Infra.Subdomains.IPv6)
	if sub == "" {
		sub = defaultIfEmpty(c.Infra.Subdomains.IP, "ip")
	}
	if h := cleanHost(sub, c.Infra.Domain); h != "" {
		u := "https://" + h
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
