package app

import (
	"context"
	"net/url"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/tzcheck"
)

// LeakReport is a one-off deep check from the panel: every IP service on its
// own, IPv6, DNS resolver, proxy bypass, AI service routes, timezone match,
// and optional self-hosted IP reputation.
type LeakReport struct {
	At         time.Time                `json:"at"`
	Proxy      string                   `json:"proxy"`
	CLIProxy   string                   `json:"cli_proxy,omitempty"`
	V4         []LeakIP                 `json:"v4"`
	Direct     []LeakIP                 `json:"direct"`
	V6         []LeakIP                 `json:"v6"`
	V6Off      bool                     `json:"v6off"`
	DNS        *LeakIP                  `json:"dns"`
	AIRoutes   []netwatch.AIRouteResult `json:"ai_routes,omitempty"`
	Timezone   *tzcheck.Status          `json:"timezone,omitempty"`
	Reputation *IPReputation            `json:"reputation,omitempty"`
}

// LeakIP is one address with its country and whether the shared rules allow it.
type LeakIP struct {
	Service string `json:"service,omitempty"`
	IP      string `json:"ip"`
	Country string `json:"country"`
	Allowed bool   `json:"allowed"`
	Error   bool   `json:"error,omitempty"`
}

// CheckLeaks runs the whole diagnostic check; it takes a few seconds.
func CheckLeaks(ctx context.Context, cfg *config.Config) LeakReport {
	geo := netwatch.NewGeo()
	geo.SetServices(cfg.Infra.EffectiveGeoServices())
	const timeout = 8 * time.Second
	allow := cfg.EffectiveAllow()
	r := LeakReport{At: time.Now()}
	if p := netwatch.SystemProxy(); p != nil {
		r.Proxy = hostOf(p)
	}
	if cp := netwatch.ClaudeCodeProxy(); cp != nil {
		r.CLIProxy = hostOf(cp)
	}
	mark := func(as []netwatch.Answer) []LeakIP {
		out := make([]LeakIP, 0, len(as))
		for _, a := range as {
			l := LeakIP{Service: a.Service, IP: a.IP, Error: a.Error}
			if !a.Error {
				l.Country = geo.Country(ctx, a.IP, timeout)
				l.Allowed = allow.Matches(a.IP, l.Country)
			}
			out = append(out, l)
		}
		return out
	}
	v4Services := cfg.EffectiveIPServices()
	r.V4 = mark(netwatch.EachService(ctx, v4Services, timeout, false, false))
	if r.Proxy != "" {
		r.Direct = mark(netwatch.EachService(ctx, v4Services[:min(2, len(v4Services))], timeout, false, true))
	}
	if cfg.CheckIPv6 {
		r.V6 = mark(netwatch.EachService(ctx, cfg.EffectiveIPv6Services(), timeout, true, false))
	} else {
		r.V6Off = true
	}
	if ip := netwatch.DNSResolverHost(ctx, cfg.Infra.EffectiveDNSHost()); ip != "" {
		c := geo.Country(ctx, ip, timeout)
		r.DNS = &LeakIP{IP: ip, Country: c}
	}
	if cfg.CheckAIRoutes {
		r.AIRoutes = netwatch.CheckAIRoutes(ctx, geo, allow.Matches, timeout)
	}
	firstIP, firstCC := "", ""
	for _, x := range r.V4 {
		if !x.Error && x.IP != "" {
			firstIP, firstCC = x.IP, x.Country
			break
		}
	}
	if cfg.CheckTimezone && firstCC != "" {
		tz := tzcheck.Check(firstCC)
		r.Timezone = &tz
	}
	if firstIP != "" && cfg.Infra.EffectiveCloudURL() != "" {
		SetCloudURL(cfg.Infra.EffectiveCloudURL())
		if rep, err := CheckIPReputation(ctx, firstIP); err == nil {
			r.Reputation = rep
		}
	}
	return r
}

func hostOf(u *url.URL) string { return u.Host }
