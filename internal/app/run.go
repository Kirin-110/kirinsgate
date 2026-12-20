package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/power"
	"github.com/Kirin-110/kirinsgate/internal/procs"
	"github.com/Kirin-110/kirinsgate/internal/tzcheck"
)

const (
	tick               = 500 * time.Millisecond
	cfgPoll            = 2 * time.Second
	defaultHTTPTimeout = 4 * time.Second
)

var (
	probeTimeoutMu sync.RWMutex
	probeTimeout   = defaultHTTPTimeout
)

// SetProbeTimeout overrides the per-probe HTTP/DNS/Geo timeout (default 4s).
// Used on Android mobile networks where VPN RTT can exceed 2s; pass <= 0 to restore default.
func SetProbeTimeout(d time.Duration) {
	probeTimeoutMu.Lock()
	if d <= 0 {
		probeTimeout = defaultHTTPTimeout
	} else {
		probeTimeout = d
	}
	probeTimeoutMu.Unlock()
}

// ProbeTimeout returns the active per-probe HTTP/DNS/Geo timeout (default 4s).
func ProbeTimeout() time.Duration {
	probeTimeoutMu.RLock()
	d := probeTimeout
	probeTimeoutMu.RUnlock()
	return d
}

// Runner owns the guard and feeds it time, IP checks, sleep events, DNS flushes and config edits.
type Runner struct {
	G             *guard.Guard
	Telemetry     *Telemetry
	Canary        *CanaryManager
	results       chan guard.ProbeResult
	geo           *netwatch.Geo
	ctx           context.Context
	modMu         sync.Mutex
	cfgMod        time.Time
	tzMu          sync.Mutex
	lastTZKey     string
	OnConfigError func(error)
}

func NewRunner(ctx context.Context, cfg *config.Config) *Runner {
	return NewRunnerWithProcs(ctx, cfg, procs.New())
}

func NewRunnerWithProcs(ctx context.Context, cfg *config.Config, ctrl procs.Controller) *Runner {
	SetCloudURL(cfg.Infra.EffectiveCloudURL())
	geo := netwatch.NewGeo()
	geo.SetServices(cfg.Infra.EffectiveGeoServices())
	r := &Runner{results: make(chan guard.ProbeResult, 4), geo: geo, ctx: ctx}
	if st, err := os.Stat(ConfigPath()); err == nil {
		r.cfgMod = st.ModTime()
	}
	r.G = guard.New(cfg, guard.Deps{
		Fingerprint: netwatch.Fingerprint,
		StartProbe:  r.probe,
		Procs:       ctrl,
		SaveConfig:  r.save,
		OnProcError: r.onProcError,
		Logf:        Logf,
		Self:        os.Getpid(),
	})
	return r
}

// EnableDaemonServices activates optional diagnostic telemetry and the quiet hybrid canary
// for the main background daemon (not used for short-lived `kirinsgate run -- cmd`).
func (r *Runner) EnableDaemonServices(version string) {
	snap := r.G.Snapshot(time.Now())
	r.Telemetry = NewTelemetry(version)
	r.Telemetry.Configure(snap.Config)
	r.Canary = NewCanaryManager(r.ctx, r.G, r.geo, r.Telemetry)
	r.Canary.SyncConfig(snap.Config)
	r.G.AddObserver(r.observeGuard)

	if errText, held, ok := ConsumeWatchdogCrash(); ok {
		reason := fmt.Sprintf("daemon restarted by watchdog (held=%d): %s", held, errText)
		r.Telemetry.Record(snap.Config, &snap, "critical", "watchdog_restart", reason, snap.Country, 0)
	}
}

func (r *Runner) onProcError(op, appName string, err error) {
	if r.Telemetry == nil || err == nil {
		return
	}
	ev := "freeze_failed"
	if op == "resume" {
		ev = "unfreeze_failed"
	}
	reason := fmt.Sprintf("%s %s failed: %v", op, appName, err)
	// Dispatch asynchronously so we never re-enter Guard.mu while enforce/resume holds it.
	go func() {
		snap := r.G.Snapshot(time.Now())
		r.Telemetry.Record(snap.Config, &snap, "critical", ev, reason, snap.Country, 0)
	}()
}

func guardReasonName(reason guard.Reason) string {
	switch reason {
	case guard.NetChanged:
		return "network_changed"
	case guard.IPNotAllowed:
		return "ip_not_allowed"
	case guard.Offline:
		return "offline"
	case guard.IPv6Leak:
		return "ipv6_leak"
	case guard.Unconfirmed:
		return "unconfirmed_ip"
	case guard.DNSLeak:
		return "dns_leak"
	default:
		return "unknown"
	}
}

func dnsLeakTelemetry(snap guard.Snapshot, e guard.Event) (reason, country string) {
	dnsCC := e.DNSCountry
	if dnsCC == "" {
		dnsCC = snap.DNSCountry
	}
	if dnsCC == "" && e.Kind == guard.EvDNSLeak {
		dnsCC = e.Country
	}
	exitCC := snap.Country
	if exitCC == "" && e.Kind != guard.EvDNSLeak {
		exitCC = e.Country
	}
	country = dnsCC
	if country == "" {
		country = exitCC
	}
	switch {
	case dnsCC != "" && exitCC != "":
		reason = fmt.Sprintf("DNS resolver country mismatch: dns=%s exit=%s", dnsCC, exitCC)
	case dnsCC != "":
		reason = fmt.Sprintf("DNS resolver country mismatch: dns=%s", dnsCC)
	case exitCC != "":
		reason = fmt.Sprintf("DNS resolver country mismatch: exit=%s", exitCC)
	default:
		reason = "DNS resolver country mismatch"
	}
	return reason, country
}

func (r *Runner) observeGuard(snap guard.Snapshot, evs []guard.Event) {
	if r.Telemetry != nil {
		r.Telemetry.Configure(snap.Config)
	}
	if r.Canary != nil {
		r.Canary.SyncConfig(snap.Config)
		r.Canary.OnGuardChange(snap, evs)
	}
	if r.Telemetry == nil {
		return
	}
	for _, e := range evs {
		switch e.Kind {
		case guard.EvFrozen:
			switch e.Reason {
			case guard.IPv6Leak:
				r.Telemetry.Record(snap.Config, &snap, "warn", "ipv6_leak", "public IPv6 not allowed", e.Country6, 0)
			case guard.DNSLeak:
				reason, cc := dnsLeakTelemetry(snap, e)
				r.Telemetry.Record(snap.Config, &snap, "warn", "dns_leak", reason, cc, 0)
			default:
				r.Telemetry.Record(snap.Config, &snap, "warn", "guard_freeze", "apps frozen: "+guardReasonName(e.Reason), e.Country, 0)
			}
		case guard.EvBlocked:
			r.Telemetry.Record(snap.Config, &snap, "warn", "guard_block", "grace expired, apps closed: "+guardReasonName(e.Reason), e.Country, 0)
		case guard.EvDNSLeak:
			reason, cc := dnsLeakTelemetry(snap, e)
			r.Telemetry.Record(snap.Config, &snap, "warn", "dns_leak", reason, cc, 0)
		case guard.EvOnline:
			r.Telemetry.FlushNow()
		}
	}
	// Check timezone mismatch once per (country, zone) while OK.
	if snap.Config.CheckTimezone && snap.Status == guard.OK && !snap.Paused() && snap.Network == "" && snap.Country != "" {
		tz := tzcheck.Check(snap.Country)
		if tz.Mismatch {
			key := tz.Zone + "|" + tz.IPCountry
			r.tzMu.Lock()
			changed := key != r.lastTZKey
			if changed {
				r.lastTZKey = key
			}
			r.tzMu.Unlock()
			if changed {
				r.Telemetry.Record(snap.Config, &snap, "info", "tz_mismatch",
					fmt.Sprintf("system zone %s (%s) differs from IP country %s", tz.Zone, tz.ZoneCountry, tz.IPCountry),
					snap.Country, 0)
			}
		}
	}
	if snap.Status == guard.OK && !snap.Offline {
		r.Telemetry.MaybeSendDailySummary(snap.Config, snap)
	}
}

func (r *Runner) probe(c *config.Config) {
	go func() {
		timeout := ProbeTimeout()
		SetCloudURL(c.Infra.EffectiveCloudURL())
		r.geo.SetServices(c.Infra.EffectiveGeoServices())
		var res guard.ProbeResult
		res.HasProxy = netwatch.SystemProxy() != nil
		var v6 netwatch.IPResult
		var err6 error = netwatch.ErrOffline
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			var v4 netwatch.IPResult
			v4, res.Err = netwatch.PublicIP(r.ctx, c.EffectiveIPServices(), timeout, false, c.Need())
			res.IP, res.Votes, res.Others = v4.IP, v4.Votes, v4.Others
		}()
		if c.CheckIPv6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6, err6 = netwatch.PublicIP(r.ctx, c.EffectiveIPv6Services(), timeout, true, 1)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.NetID = netwatch.NetworkID()
			if c.DNSCheck != "off" {
				ctx, cancel := context.WithTimeout(r.ctx, timeout)
				res.DNS = netwatch.DNSResolverHost(ctx, c.Infra.EffectiveDNSHost())
				cancel()
			}
		}()
		wg.Wait()
		if res.Err == nil {
			res.Country = r.geo.Country(r.ctx, res.IP, timeout)
			if len(res.Others) > 0 {
				res.OtherCountries = make(map[string]string, len(res.Others))
				for _, oip := range res.Others {
					res.OtherCountries[oip] = r.geo.Country(r.ctx, oip, timeout)
				}
			}
		}
		if res.DNS != "" {
			res.DNSCountry = r.geo.Country(r.ctx, res.DNS, timeout)
		}
		if err6 == nil {
			res.IP6 = v6.IP
			res.Country6 = r.geo.Country(r.ctx, v6.IP, timeout)
		}
		select {
		case r.results <- res:
		case <-r.ctx.Done():
		}
	}()
}

func (r *Runner) flushDNS(c *config.Config) {
	if !c.FlushDNSOnChange {
		return
	}
	go func() {
		netwatch.FlushDNS()
		select {
		case <-r.ctx.Done():
		case <-time.After(3 * time.Second):
			netwatch.FlushDNS()
		}
	}()
}

func (r *Runner) save(c *config.Config) error {
	r.modMu.Lock()
	defer r.modMu.Unlock()
	SetCloudURL(c.Infra.EffectiveCloudURL())
	r.geo.SetServices(c.Infra.EffectiveGeoServices())
	if r.Telemetry != nil {
		r.Telemetry.Configure(c)
	}
	if r.Canary != nil {
		r.Canary.SyncConfig(c)
	}
	err := config.Save(ConfigPath(), c)
	if st, e := os.Stat(ConfigPath()); e == nil {
		r.cfgMod = st.ModTime()
	}
	return err
}

func (r *Runner) reloadIfEdited(now time.Time) {
	r.modMu.Lock()
	st, err := os.Stat(ConfigPath())
	if err != nil || st.ModTime().Equal(r.cfgMod) {
		r.modMu.Unlock()
		return
	}
	r.cfgMod = st.ModTime()
	r.modMu.Unlock()
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		return
	}
	c, err := config.Parse(data)
	if err != nil {
		Logf("config.yaml: %v", err)
		if r.OnConfigError != nil {
			r.OnConfigError(err)
		}
		return
	}
	Logf("config.yaml reloaded")
	SetCloudURL(c.Infra.EffectiveCloudURL())
	r.geo.SetServices(c.Infra.EffectiveGeoServices())
	if r.Telemetry != nil {
		r.Telemetry.Configure(c)
	}
	if r.Canary != nil {
		r.Canary.SyncConfig(c)
	}
	r.G.SetConfig(now, c)
}

// Run blocks until ctx is cancelled, then un-freezes everything.
func (r *Runner) Run() {
	t := time.NewTicker(tick)
	defer t.Stop()
	cp := time.NewTicker(cfgPoll)
	defer cp.Stop()
	defer r.G.Shutdown()
	if r.Telemetry != nil {
		go r.Telemetry.Run(r.ctx)
	}
	if r.Canary != nil {
		go r.Canary.Run()
	}
	changes := netwatch.Changes(r.ctx)
	sleepEvents := power.WatchSleep(r.ctx)
	var lastFlush time.Time
	r.G.Step(time.Now())
	_ = os.Remove(filepath.Join(Dir(), "hold.json"))
	for {
		select {
		case <-r.ctx.Done():
			return
		case ev, ok := <-sleepEvents:
			if !ok {
				sleepEvents = nil
				continue
			}
			now := time.Now()
			if ev.Sleeping {
				Logf("system going to sleep: freezing protected apps")
				r.G.OnSleep(now)
			} else {
				Logf("system woke up: checking IP before resuming")
				r.G.OnWake(now)
				r.G.Step(now)
				lastFlush = now
				snap := r.G.Snapshot(now)
				r.flushDNS(snap.Config)
				if r.Canary != nil {
					r.Canary.TriggerProbe()
				}
				if r.Telemetry != nil {
					r.Telemetry.Record(snap.Config, &snap, "info", "sleep_wake", "system woke from sleep", snap.Country, 0)
				}
			}
		case <-changes:
			now := time.Now()
			r.G.Step(now)
			if r.Canary != nil {
				r.Canary.TriggerProbe()
			}
			if now.Sub(lastFlush) >= 2*time.Second {
				lastFlush = now
				r.flushDNS(r.G.Snapshot(now).Config)
			}
		case now := <-t.C:
			r.G.Step(now)
		case res := <-r.results:
			r.G.HandleProbe(time.Now(), res)
		case now := <-cp.C:
			r.reloadIfEdited(now)
		}
	}
}

// State is what `kirinsgate status` reads from state.json.
type State struct {
	Updated   time.Time `json:"updated"`
	Status    string    `json:"status"`
	Line      string    `json:"line"`
	IP        string    `json:"ip"`
	Country   string    `json:"country"`
	Allowed   bool      `json:"allowed"`
	Apps      []string  `json:"running_apps"`
	Frozen    int       `json:"frozen"`
	PID       int       `json:"pid"`
	Paused    bool      `json:"paused"`
	ConfigLoc string    `json:"config"`
}

func WriteState(s State) {
	s.Updated = time.Now()
	s.PID = os.Getpid()
	s.ConfigLoc = ConfigPath()
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := StatePath() + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, StatePath())
	}
}

func ReadState() (State, error) {
	var s State
	b, err := os.ReadFile(StatePath())
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}
