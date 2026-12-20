package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRenderParseRoundTrip(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		CommentLang = lang
		c := Default()
		c.Apps = []string{"claude", "cursor"}
		c.CustomApps = []CustomApp{{Name: "My App", Match: []string{"/MyApp.app/", "myapp.exe"}}}
		c.Allow.IPs = []string{"64.137.54.87", "10.0.0.0/8"}
		c.Allow.Countries = []string{"NL", "DE"}
		c.Grace = Duration(90 * time.Second)
		c.MenuBar = "country"
		c.AppRules = map[string]Allow{"cursor": {Countries: []string{"DE", "US"}}, "my app": {IPs: []string{"1.2.3.4"}}}
		c.TrustedNetworks = []TrustedNetwork{{Name: "Дом", ID: "aa:bb:cc:dd:ee:ff"}}
		c.DNSCheck = "block"
		got, err := Parse([]byte(Render(c)))
		if err != nil {
			t.Fatalf("%s: %v\n%s", lang, err, Render(c))
		}
		if Render(got) != Render(c) {
			t.Fatalf("%s: round trip differs:\n%s\n---\n%s", lang, Render(c), Render(got))
		}
		if got.Grace.D() != 90*time.Second || got.CustomApps[0].Match[1] != "myapp.exe" {
			t.Fatalf("%s: values lost: %+v", lang, got)
		}
	}
}

func TestDurationString(t *testing.T) {
	for d, want := range map[time.Duration]string{20 * time.Second: "20s", 90 * time.Second: "90s", 2 * time.Minute: "2m", 0: "0s"} {
		if got := Duration(d).String(); got != want {
			t.Errorf("%v -> %q, want %q", d, got, want)
		}
	}
}

func TestParseValidation(t *testing.T) {
	bad := []string{
		"allow:\n  countries: [Netherlands]",
		"allow:\n  ips: [\"not-an-ip\"]",
		"grace: soon",
		"custom_apps:\n  - name: X",
	}
	for _, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted bad config %q", s)
		}
	}
	c, err := Parse([]byte("allow:\n  countries: [nl]\ncheck_interval: 1s\nlanguage: fr\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Allow.Countries[0] != "NL" || c.CheckInterval.D() != 3*time.Second || c.Language != "auto" {
		t.Fatalf("not normalized: %+v", c)
	}
	if !c.FreezeOnNetworkChange || c.Grace.D() != 20*time.Second {
		t.Fatal("missing keys must keep defaults")
	}
}

func TestLoadCreatesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c, created, err := Load(p)
	if err != nil || !created || c.Apps[0] != "claude" {
		t.Fatalf("first load: %v %v %+v", err, created, c)
	}
	_, created, err = Load(p)
	if err != nil || created {
		t.Fatalf("second load: %v %v", err, created)
	}
}

func TestAllowMatches(t *testing.T) {
	a := Allow{IPs: []string{"64.137.54.87", "10.1.0.0/16"}, Countries: []string{"NL"}}
	cases := []struct {
		ip, cc string
		want   bool
	}{
		{"64.137.54.87", "", true},
		{"64.137.54.88", "", false},
		{"10.1.200.3", "RU", true},
		{"10.2.0.1", "RU", false},
		{"185.1.1.1", "NL", true},
		{"185.1.1.1", "nl", true},
		{"185.1.1.1", "", false},
		{"garbage", "NL", false},
	}
	for _, c := range cases {
		if got := a.Matches(c.ip, c.cc); got != c.want {
			t.Errorf("Matches(%q,%q) = %v", c.ip, c.cc, got)
		}
	}
	if !(Allow{}).IsEmpty() || a.IsEmpty() {
		t.Fatal("IsEmpty")
	}
	if a.AddIP("64.137.54.87") || !a.AddIP("1.1.1.1") || a.AddCountry("nl") || !a.AddCountry("de") {
		t.Fatal("Add dedup")
	}
}

func TestAddIPv6AsNetwork(t *testing.T) {
	var a Allow
	if !a.AddIP("2a02:2698:1:2:aaaa::1") || a.IPs[0] != "2a02:2698:1:2::/64" {
		t.Fatalf("%v", a.IPs)
	}
	if a.AddIP("2a02:2698:1:2:bbbb::2") {
		t.Fatal("same /64 added twice")
	}
	if !a.Matches("2a02:2698:1:2:cccc::3", "") {
		t.Fatal("/64 doesn't match")
	}
	a.IPs = []string{"10.0.0.0/8"}
	if a.AddIP("10.1.2.3") {
		t.Fatal("address inside an allowed subnet added again")
	}
}

func TestHybridDNSConfigDefaultsRenderAndClone(t *testing.T) {
	// Old config.yaml without dns_blocked_countries or home_country gets default blocked list.
	oldYAML := "apps:\n  - claude\ndns_check: strict\n"
	c, err := Parse([]byte(oldYAML))
	if err != nil {
		t.Fatalf("parse old yaml: %v", err)
	}
	if c.DNSCheck != "strict" {
		t.Fatalf("dns_check = %q, want strict", c.DNSCheck)
	}
	if len(c.DNSBlockedCountries) != len(DefaultDNSBlockedCountries) || c.DNSBlockedCountries[0] != "RU" {
		t.Fatalf("expected DefaultDNSBlockedCountries on missing key, got %v", c.DNSBlockedCountries)
	}
	if c.HomeCountry != "" {
		t.Fatalf("expected empty default home_country, got %q", c.HomeCountry)
	}

	// Explicit empty list must stay empty (not refilled with defaults).
	emptyYAML := "dns_blocked_countries: []\nhome_country: \"  kz \"\n"
	cEmpty, err := Parse([]byte(emptyYAML))
	if err != nil {
		t.Fatalf("parse empty list: %v", err)
	}
	if len(cEmpty.DNSBlockedCountries) != 0 {
		t.Fatalf("explicit empty dns_blocked_countries should remain empty, got %v", cEmpty.DNSBlockedCountries)
	}
	if cEmpty.HomeCountry != "KZ" {
		t.Fatalf("home_country = %q, want KZ", cEmpty.HomeCountry)
	}

	// Normalization deduplicates, uppercases, and drops invalid entries.
	normYAML := "dns_blocked_countries: [ru, RU, \" by \", invalid, 12, cn]\nhome_country: invalid\ndns_check: bogus\n"
	cNorm, err := Parse([]byte(normYAML))
	if err != nil {
		t.Fatalf("parse norm: %v", err)
	}
	if len(cNorm.DNSBlockedCountries) != 3 || cNorm.DNSBlockedCountries[0] != "RU" || cNorm.DNSBlockedCountries[1] != "BY" || cNorm.DNSBlockedCountries[2] != "CN" {
		t.Fatalf("unexpected normalized dns_blocked_countries: %v", cNorm.DNSBlockedCountries)
	}
	if cNorm.HomeCountry != "" {
		t.Fatalf("invalid home_country must reset to empty, got %q", cNorm.HomeCountry)
	}
	if cNorm.DNSCheck != "warn" {
		t.Fatalf("invalid dns_check must fallback to warn, got %q", cNorm.DNSCheck)
	}

	// Clone deep-copies DNSBlockedCountries.
	cloned := cNorm.Clone()
	cloned.DNSBlockedCountries[0] = "XX"
	if cNorm.DNSBlockedCountries[0] != "RU" {
		t.Fatal("Clone shared DNSBlockedCountries slice")
	}

	// Round-trip Render/Parse in RU and EN.
	for _, lang := range []string{"ru", "en"} {
		CommentLang = lang
		cNorm.DNSCheck = "strict"
		cNorm.HomeCountry = "RU"
		rendered := Render(cNorm)
		got, err := Parse([]byte(rendered))
		if err != nil {
			t.Fatalf("%s round-trip parse: %v", lang, err)
		}
		if got.DNSCheck != "strict" || got.HomeCountry != "RU" || len(got.DNSBlockedCountries) != 3 {
			t.Fatalf("%s round-trip lost DNS fields: %+v", lang, got)
		}
		if Render(got) != rendered {
			t.Fatalf("%s round-trip render mismatch", lang)
		}
	}
}
