package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/power"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

const (
	tick        = 500 * time.Millisecond
	cfgPoll     = 2 * time.Second
	httpTimeout = 4 * time.Second
)

// Runner owns the guard and feeds it time, IP checks, sleep events, DNS flushes and config edits.
type Runner struct {
	G             *guard.Guard
	results       chan guard.ProbeResult
	geo           *netwatch.Geo
	ctx           context.Context
	modMu         sync.Mutex
	cfgMod        time.Time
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
		Self:        os.Getpid(),
	})
	return r
}

func (r *Runner) probe(c *config.Config) {
	go func() {
		SetCloudURL(c.Infra.EffectiveCloudURL())
		r.geo.SetServices(c.Infra.EffectiveGeoServices())
		var res guard.ProbeResult
		var v6 netwatch.IPResult
		var err6 error = netwatch.ErrOffline
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			var v4 netwatch.IPResult
			v4, res.Err = netwatch.PublicIP(r.ctx, c.EffectiveIPServices(), httpTimeout, false, c.Need())
			res.IP, res.Votes, res.Others = v4.IP, v4.Votes, v4.Others
		}()
		if c.CheckIPv6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6, err6 = netwatch.PublicIP(r.ctx, c.EffectiveIPv6Services(), httpTimeout, true, 1)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.NetID = netwatch.NetworkID()
			if c.DNSCheck != "off" {
				ctx, cancel := context.WithTimeout(r.ctx, httpTimeout)
				res.DNS = netwatch.DNSResolverHost(ctx, c.Infra.EffectiveDNSHost())
				cancel()
			}
		}()
		wg.Wait()
		if res.Err == nil {
			res.Country = r.geo.Country(r.ctx, res.IP, httpTimeout)
			if len(res.Others) > 0 {
				res.OtherCountries = make(map[string]string, len(res.Others))
				for _, oip := range res.Others {
					res.OtherCountries[oip] = r.geo.Country(r.ctx, oip, httpTimeout)
				}
			}
		}
		if res.DNS != "" {
			res.DNSCountry = r.geo.Country(r.ctx, res.DNS, httpTimeout)
		}
		if err6 == nil {
			res.IP6 = v6.IP
			res.Country6 = r.geo.Country(r.ctx, v6.IP, httpTimeout)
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
	r.G.SetConfig(now, c)
}

// Run blocks until ctx is cancelled, then un-freezes everything.
func (r *Runner) Run() {
	t := time.NewTicker(tick)
	defer t.Stop()
	cp := time.NewTicker(cfgPoll)
	defer cp.Stop()
	defer r.G.Shutdown()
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
				r.flushDNS(r.G.Snapshot(now).Config)
			}
		case <-changes:
			now := time.Now()
			r.G.Step(now)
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
