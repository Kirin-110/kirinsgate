// Package config reads and writes Kirins;Gate's config.yaml.
//
// The file is meant to be edited by hand, so it is always written back from a
// commented template (see render.go) instead of a bare yaml.Marshal.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that reads and writes as "20s", "1m30s".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string {
	sec := int64(time.Duration(d) / time.Second)
	if sec >= 60 && sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(strings.TrimSpace(n.Value))
	if err != nil {
		return fmt.Errorf("line %d: %q - not a duration (example: 20s, 2m)", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// CustomApp is an app that is not in the built-in presets.
type CustomApp struct {
	Name  string   `yaml:"name"`
	Match []string `yaml:"match"`
}

// TrustedNetwork is a local network (identified by its router) where apps may run as they are.
type TrustedNetwork struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
}

type Allow struct {
	IPs       []string `yaml:"ips" json:"ips"`
	Countries []string `yaml:"countries" json:"countries"`
}

type Config struct {
	Apps       []string    `yaml:"apps"`
	CustomApps []CustomApp `yaml:"custom_apps"`
	Allow      Allow       `yaml:"allow"`
	// AppRules gives an app its own allow-list instead of the shared one.
	// The key is a preset id (cursor) or a custom app's name.
	AppRules        map[string]Allow `yaml:"app_rules"`
	RuleProfiles    map[string]Allow `yaml:"rule_profiles"`
	ActiveProfile   string           `yaml:"active_profile"`
	Favorites       []string         `yaml:"favorites"`
	TrustedNetworks []TrustedNetwork `yaml:"trusted_networks"`

	FreezeOnNetworkChange bool     `yaml:"freeze_on_network_change"`
	FreezeOnSleep         bool     `yaml:"freeze_on_sleep"`
	BlockWhenOffline      bool     `yaml:"block_when_offline"`
	CloseApps             bool     `yaml:"close_apps"`
	Grace                 Duration `yaml:"grace"`
	CloseTimeout          Duration `yaml:"close_timeout"`
	CheckInterval         Duration `yaml:"check_interval"`

	IPServices          []string `yaml:"ip_services"`
	MinAgree            int      `yaml:"min_agree"`
	CheckIPv6           bool     `yaml:"check_ipv6"`
	DNSCheck            string   `yaml:"dns_check"`
	DNSBlockedCountries []string `yaml:"dns_blocked_countries"`
	HomeCountry         string   `yaml:"home_country"`
	FlushDNSOnChange    bool     `yaml:"flush_dns_on_change"`
	CheckAIRoutes       bool     `yaml:"check_ai_routes"`
	CheckTimezone       bool     `yaml:"check_timezone"`
	IPv6Services        []string `yaml:"ipv6_services"`

	MenuBar        string `yaml:"menubar"`
	Theme          string `yaml:"theme"`
	UpdateCheck    bool   `yaml:"update_check"`
	AutoUpdate     bool   `yaml:"auto_update"`
	AutoUpdateHour int    `yaml:"auto_update_hour"`
	UsagePing      string `yaml:"usage_ping"` // off by default in open-source fork
	Language       string `yaml:"language"`
	Notifications  bool   `yaml:"notifications"`

	RemoteControl     bool  `yaml:"remote_control"`
	IPReputationWatch bool  `yaml:"ip_reputation_watch"`
	Telemetry         bool  `yaml:"telemetry"`
	Canary            bool  `yaml:"canary"`
	Infra             Infra `yaml:"infra"`
}

var DefaultIPServices = []string{
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://v4.ident.me",
	"https://checkip.amazonaws.com",
	"https://ipinfo.io/ip",
}

var DefaultIPv6Services = []string{
	"https://api6.ipify.org",
	"https://ipv6.icanhazip.com",
	"https://v6.ident.me",
}

// DefaultDNSBlockedCountries is the default list of resolver countries treated
// as a DNS leak in hybrid modes ("warn", "block") unless explicitly allowed.
var DefaultDNSBlockedCountries = []string{"RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU", "VE"}

func Default() *Config {
	return &Config{
		Apps:                  []string{"claude"},
		FreezeOnNetworkChange: true,
		FreezeOnSleep:         true,
		BlockWhenOffline:      true,
		CloseApps:             true,
		Grace:                 Duration(20 * time.Second),
		CloseTimeout:          Duration(5 * time.Second),
		CheckInterval:         Duration(5 * time.Second),
		IPServices:            append([]string(nil), DefaultIPServices...),
		MinAgree:              2,
		CheckIPv6:             true,
		DNSCheck:              "warn",
		DNSBlockedCountries:   append([]string(nil), DefaultDNSBlockedCountries...),
		HomeCountry:           "",
		FlushDNSOnChange:      true,
		CheckAIRoutes:         true,
		CheckTimezone:         true,
		IPv6Services:          append([]string(nil), DefaultIPv6Services...),
		MenuBar:               "ip",
		Theme:                 "system",
		UpdateCheck:           true,
		AutoUpdate:            false,
		AutoUpdateHour:        -1,
		UsagePing:             "off",
		Language:              "auto",
		Notifications:         true,
		RemoteControl:         true,
		IPReputationWatch:     false,
		Telemetry:             parseBoolDefault(BuildTelemetryDefault),
		Canary:                parseBoolDefault(BuildCanaryDefault),
		Infra:                 DefaultInfra(),
	}
}

// Parse reads YAML on top of the defaults, so a missing key keeps its default.
func Parse(data []byte) (*Config, error) {
	c := Default()
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

// NormalizeCountryCode returns an uppercase 2-letter ASCII ISO country code,
// or "" if the input is not a valid 2-letter code.
func NormalizeCountryCode(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		return ""
	}
	for i := 0; i < 2; i++ {
		if cc[i] < 'A' || cc[i] > 'Z' {
			return ""
		}
	}
	return cc
}

// NormalizeCountryList uppercases, validates (2 ASCII letters), and deduplicates
// country codes while preserving order.
func NormalizeCountryList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		cc := NormalizeCountryCode(raw)
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		out = append(out, cc)
	}
	return out
}

func normalizeAllow(prefix string, a *Allow) error {
	for i, cc := range a.Countries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if len(cc) != 2 {
			return fmt.Errorf("%s.countries: %q - expected 2-letter country code (NL, DE)", prefix, cc)
		}
		a.Countries[i] = cc
	}
	for _, s := range a.IPs {
		if _, err := ParseIPOrNet(s); err != nil {
			return fmt.Errorf("%s.ips: %w", prefix, err)
		}
	}
	return nil
}

func (c *Config) normalize() error {
	if err := normalizeAllow("allow", &c.Allow); err != nil {
		return err
	}
	for i, a := range c.Apps {
		c.Apps[i] = strings.ToLower(strings.TrimSpace(a))
	}
	for i, f := range c.Favorites {
		c.Favorites[i] = strings.ToLower(strings.TrimSpace(f))
	}
	for _, a := range c.CustomApps {
		if strings.TrimSpace(a.Name) == "" || len(a.Match) == 0 {
			return errors.New("custom_apps: each app needs name and match")
		}
	}
	if c.Grace < 0 || c.CloseTimeout < 0 {
		return errors.New("grace and close_timeout cannot be negative")
	}
	if c.CheckInterval.D() < 3*time.Second {
		c.CheckInterval = Duration(3 * time.Second)
	}
	if len(c.IPServices) == 0 {
		c.IPServices = append([]string(nil), DefaultIPServices...)
	}
	if len(c.IPv6Services) == 0 {
		c.IPv6Services = append([]string(nil), DefaultIPv6Services...)
	}
	if c.MinAgree < 1 {
		c.MinAgree = 1
	}
	switch c.DNSCheck {
	case "warn", "block", "strict", "off":
	default:
		c.DNSCheck = "warn"
	}
	c.DNSBlockedCountries = NormalizeCountryList(c.DNSBlockedCountries)
	c.HomeCountry = NormalizeCountryCode(c.HomeCountry)
	rules := map[string]Allow{}
	for k, a := range c.AppRules {
		if err := normalizeAllow("app_rules."+k, &a); err != nil {
			return err
		}
		rules[strings.ToLower(strings.TrimSpace(k))] = a
	}
	c.AppRules = rules

	profiles := map[string]Allow{}
	for k, a := range c.RuleProfiles {
		name := strings.TrimSpace(k)
		if name == "" {
			continue
		}
		if err := normalizeAllow("rule_profiles."+name, &a); err != nil {
			return err
		}
		profiles[name] = a
	}
	c.RuleProfiles = profiles
	if c.ActiveProfile != "" {
		if _, ok := c.RuleProfiles[c.ActiveProfile]; !ok {
			c.ActiveProfile = ""
		}
	}

	switch c.MenuBar {
	case "ip", "country", "icon":
	default:
		c.MenuBar = "ip"
	}
	switch c.Theme {
	case "system", "light", "dark":
	default:
		c.Theme = "system"
	}
	if c.AutoUpdateHour < -1 || c.AutoUpdateHour > 23 {
		c.AutoUpdateHour = -1
	}
	switch c.UsagePing {
	case "ask", "on", "off":
	default:
		c.UsagePing = "off"
	}
	switch c.Language {
	case "auto", "ru", "en":
	default:
		c.Language = "auto"
	}
	// Preserve default 2-subdomain labels when omitted.
	if c.Infra.Subdomains.App == "" {
		c.Infra.Subdomains.App = defaultIfEmpty(BuildSubApp, "sync")
	}
	if c.Infra.Subdomains.DNS == "" {
		c.Infra.Subdomains.DNS = defaultIfEmpty(BuildSubDNS, "ns1")
	}
	return nil
}

// EffectiveAllow returns the active rule profile's allow list if selected, otherwise c.Allow.
func (c *Config) EffectiveAllow() Allow {
	if c.ActiveProfile != "" {
		if p, ok := c.RuleProfiles[c.ActiveProfile]; ok {
			return p
		}
	}
	return c.Allow
}

// Trusted returns the trusted network with this id, if any.
func (c *Config) Trusted(id string) (TrustedNetwork, bool) {
	for _, n := range c.TrustedNetworks {
		if id != "" && n.ID == id {
			return n, true
		}
	}
	return TrustedNetwork{}, false
}

// Need is how many IP services must agree; never more than there are services.
func (c *Config) Need() int { return min(c.MinAgree, len(c.EffectiveIPServices())) }

// Need6 is the same for IPv6.
func (c *Config) Need6() int { return min(c.MinAgree, len(c.EffectiveIPv6Services())) }

// Clone returns a deep copy, so the guard and the menu never share slices.
func (c *Config) Clone() *Config {
	n := *c
	n.Apps = append([]string(nil), c.Apps...)
	n.Favorites = append([]string(nil), c.Favorites...)
	n.CustomApps = append([]CustomApp(nil), c.CustomApps...)
	n.Allow.IPs = append([]string(nil), c.Allow.IPs...)
	n.Allow.Countries = append([]string(nil), c.Allow.Countries...)
	n.IPServices = append([]string(nil), c.IPServices...)
	n.IPv6Services = append([]string(nil), c.IPv6Services...)
	if c.DNSBlockedCountries != nil {
		n.DNSBlockedCountries = append([]string{}, c.DNSBlockedCountries...)
	}
	n.TrustedNetworks = append([]TrustedNetwork(nil), c.TrustedNetworks...)
	n.AppRules = make(map[string]Allow, len(c.AppRules))
	for k, a := range c.AppRules {
		n.AppRules[k] = Allow{IPs: append([]string(nil), a.IPs...), Countries: append([]string(nil), a.Countries...)}
	}
	n.RuleProfiles = make(map[string]Allow, len(c.RuleProfiles))
	for k, a := range c.RuleProfiles {
		n.RuleProfiles[k] = Allow{IPs: append([]string(nil), a.IPs...), Countries: append([]string(nil), a.Countries...)}
	}
	n.Infra = c.Infra.Clone()
	return &n
}

// Load reads the file, creating it with defaults on first run.
// created reports whether the file did not exist before.
func Load(path string) (c *Config, created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c = Default()
		return c, true, Save(path, c)
	}
	if err != nil {
		return nil, false, err
	}
	c, err = Parse(data)
	return c, false, err
}

// Save writes atomically: a half-written config must never be read back.
func Save(path string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(Render(c)), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
