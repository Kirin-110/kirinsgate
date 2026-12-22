package guard

import (
	"errors"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

// fakeProcs records what the guard did to each process.
type fakeProcs struct {
	procs  []procs.Proc
	frozen map[int]bool
	closed map[int]bool
	killed map[int]bool
}

func newFakeProcs(ps ...procs.Proc) *fakeProcs {
	return &fakeProcs{procs: ps, frozen: map[int]bool{}, closed: map[int]bool{}, killed: map[int]bool{}}
}

func (f *fakeProcs) List() ([]procs.Proc, error) { return f.procs, nil }
func (f *fakeProcs) Freeze(p procs.Proc) error   { f.frozen[p.PID] = true; return nil }
func (f *fakeProcs) Resume(p procs.Proc) error   { f.frozen[p.PID] = false; return nil }
func (f *fakeProcs) Close(p procs.Proc) error {
	f.closed[p.PID] = true
	f.frozen[p.PID] = false
	return nil
}
func (f *fakeProcs) Kill(p procs.Proc) error { f.killed[p.PID] = true; return nil }
func (f *fakeProcs) remove(pid int) {
	for i, p := range f.procs {
		if p.PID == pid {
			f.procs = append(f.procs[:i], f.procs[i+1:]...)
			return
		}
	}
}

var claude = procs.Proc{PID: 100, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}
var other = procs.Proc{PID: 200, Name: "Safari", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}

type harness struct {
	t      *testing.T
	g      *Guard
	p      *fakeProcs
	now    time.Time
	fp     string
	probes int
	saved  *config.Config
	events []Event
}

func newHarness(t *testing.T, allow ...string) *harness {
	h := &harness{t: t, p: newFakeProcs(claude, other), now: time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC), fp: "en0=192.168.0.10,utun6=172.19.0.1"}
	cfg := config.Default()
	cfg.Allow.IPs = allow
	h.g = New(cfg, Deps{
		Fingerprint: func() string { return h.fp },
		StartProbe:  func(*config.Config) { h.probes++ },
		Procs:       h.p,
		SaveConfig:  func(c *config.Config) error { h.saved = c; return nil },
	})
	h.g.OnChange(func(_ Snapshot, evs []Event) { h.events = append(h.events, evs...) })
	return h
}

func (h *harness) step(d time.Duration) { h.now = h.now.Add(d); h.g.Step(h.now) }
func (h *harness) probe(ip, cc string) {
	h.g.HandleProbe(h.now, ProbeResult{IP: ip, Country: cc, Votes: 2})
}
func (h *harness) probeFull(r ProbeResult) { h.g.HandleProbe(h.now, r) }
func (h *harness) offline()                { h.g.HandleProbe(h.now, ProbeResult{Err: errors.New("offline")}) }
func (h *harness) status() Status          { return h.g.Snapshot(h.now).Status }

func (h *harness) want(s Status) {
	h.t.Helper()
	if got := h.status(); got != s {
		h.t.Fatalf("status = %v, want %v", got, s)
	}
}

func (h *harness) had(k EventKind) bool {
	for _, e := range h.events {
		if e.Kind == k {
			return true
		}
	}
	return false
}

func TestFirstRunAllowsCurrentIP(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	if !h.p.frozen[claude.PID] {
		t.Fatal("apps must stay frozen until the first check")
	}
	if h.p.frozen[other.PID] {
		t.Fatal("unrelated app frozen")
	}
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("claude still frozen after OK")
	}
	if h.saved == nil || len(h.saved.Allow.IPs) != 1 || h.saved.Allow.IPs[0] != "64.137.54.87" {
		t.Fatalf("first IP not saved to config: %+v", h.saved)
	}
	if !h.had(EvAutoAllowed) {
		t.Fatal("no EvAutoAllowed")
	}
}

func TestVPNDropAndReturnWithinGrace(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// VPN off: the tunnel interface disappears.
	h.fp = "en0=192.168.0.10"
	h.step(500 * time.Millisecond)
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude not frozen on network change")
	}
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)
	if !h.had(EvFrozen) {
		t.Fatal("no EvFrozen for a disallowed IP")
	}

	// VPN back 10 s later: same IP, apps continue.
	h.fp = "en0=192.168.0.10,utun6=172.19.0.1"
	h.step(10 * time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if h.p.frozen[claude.PID] || h.p.closed[claude.PID] {
		t.Fatal("claude must be resumed, not closed")
	}
	if !h.had(EvResumed) {
		t.Fatal("no EvResumed")
	}
}

func TestNetworkBlipWithSameIPIsSilent(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.events = nil
	h.fp = "en0=192.168.0.11,utun6=172.19.0.1"
	h.step(500 * time.Millisecond)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	for _, e := range h.events {
		if e.Notify {
			t.Fatalf("routine re-check must not notify, got %+v", e)
		}
	}
}

func TestGraceRunsOutThenBlockedThenAutoUnblock(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)

	h.step(21 * time.Second)
	h.want(Blocked)
	if !h.p.closed[claude.PID] {
		t.Fatal("claude not asked to close after grace")
	}
	// Still running after close_timeout: force.
	h.step(6 * time.Second)
	if !h.p.killed[claude.PID] {
		t.Fatal("claude not killed after close_timeout")
	}
	h.p.remove(claude.PID)
	h.step(500 * time.Millisecond)

	// Started again while blocked: killed at once.
	relaunched := procs.Proc{PID: 101, Name: "Claude", Path: claude.Path}
	h.p.procs = append(h.p.procs, relaunched)
	h.step(500 * time.Millisecond)
	if !h.p.killed[101] {
		t.Fatal("relaunch while blocked not killed")
	}
	if !h.had(EvKilledNew) {
		t.Fatal("no EvKilledNew")
	}
	h.p.remove(101)

	h.step(2 * time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if !h.had(EvUnblocked) {
		t.Fatal("no EvUnblocked")
	}
}

func TestCountryAllowList(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"NL"}
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	// The VPN rotated to another NL address: still fine.
	h.step(time.Second)
	h.probe("185.10.10.10", "NL")
	h.want(OK)
	h.step(time.Second)
	h.probe("185.10.10.11", "DE")
	h.want(Suspect)
	// Unknown country (lookup failed) is not allowed.
	h.step(time.Second)
	h.probe("185.10.10.12", "")
	h.want(Suspect)
}

func TestOffline(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	// First transient timeout in calm OK schedules an immediate retry without freezing.
	probesBefore := h.probes
	h.step(time.Second)
	h.offline()
	h.want(OK)
	if h.p.frozen[claude.PID] || h.had(EvOffline) {
		t.Fatal("first transient timeout in calm OK must not freeze or emit EvOffline")
	}
	h.step(500 * time.Millisecond)
	if h.probes != probesBefore+1 {
		t.Fatalf("expected immediate retry probe after transient timeout, probes=%d want %d", h.probes, probesBefore+1)
	}
	// Second consecutive offline probe freezes immediately.
	h.offline()
	h.want(Suspect)
	if !h.p.frozen[claude.PID] || !h.had(EvOffline) {
		t.Fatal("second consecutive offline probe must freeze and emit EvOffline")
	}
	if s := h.g.Snapshot(h.now); s.Reason != Offline || !s.Offline {
		t.Fatalf("snapshot %+v", s)
	}
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
}

func TestOfflineIgnoredWhenDisabled(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.g.cfg.BlockWhenOffline = false
	h.step(0)
	h.offline()
	h.want(OK)
}

func TestAllowCurrentIPFromMenu(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
	if !h.g.AllowCurrentIP(h.now) {
		t.Fatal("AllowCurrentIP returned false")
	}
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("still frozen")
	}
	if len(h.saved.Allow.IPs) != 2 {
		t.Fatalf("not saved: %v", h.saved.Allow.IPs)
	}
}

func TestAllowCountryFromMenu(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.AllowCurrentCountry(h.now)
	h.want(OK)
	if h.saved.Allow.Countries[0] != "DE" {
		t.Fatal("country not saved")
	}
}

func TestPause(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
	h.g.Pause(h.now, 15*time.Minute)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("frozen during pause")
	}
	// Network changes during the pause do nothing.
	h.fp = "en0=10.0.0.2"
	h.step(time.Second)
	h.probe("5.5.5.5", "DE")
	h.want(OK)
	// Pause ends: protection is back.
	h.step(15 * time.Minute)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
}

func TestShutdownResumes(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.Shutdown()
	if h.p.frozen[claude.PID] {
		t.Fatal("left frozen on shutdown")
	}
}

func TestToggleApp(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.ToggleApp(h.now, "claude")
	if h.p.frozen[claude.PID] {
		t.Fatal("app removed from protection must be resumed")
	}
	h.g.ToggleApp(h.now, "claude")
	if !h.p.frozen[claude.PID] {
		t.Fatal("app added back must be frozen while suspect")
	}
}

func TestProbeScheduling(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	if h.probes != 1 {
		t.Fatalf("probes = %d", h.probes)
	}
	h.step(time.Second)
	if h.probes != 1 {
		t.Fatal("second probe started while the first is running")
	}
	h.probe("64.137.54.87", "NL")
	h.step(3 * time.Second)
	if h.probes != 1 {
		t.Fatal("probe before check_interval")
	}
	h.step(3 * time.Second)
	if h.probes != 2 {
		t.Fatalf("no probe after check_interval, probes = %d", h.probes)
	}
	h.probe("64.137.54.87", "NL")
	h.fp = "changed"
	h.step(500 * time.Millisecond)
	if h.probes != 3 {
		t.Fatal("network change must trigger an immediate probe")
	}
}

func TestConfigEditResumesWithNotice(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	c := h.g.cfg.Clone()
	c.Allow.Countries = []string{"DE"}
	h.events = nil
	h.g.SetConfig(h.now, c)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("still frozen")
	}
	if !h.had(EvResumed) {
		t.Fatal("allowing via config.yaml must say the app is running again")
	}
}

func TestIPv6Leak(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"NL"}
	h.step(0)
	// The VPN tunnels IPv4 only; IPv6 goes out directly from Russia.
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a02:2698:1:2::5", Country6: "RU"})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != IPv6Leak || s.Allowed() {
		t.Fatalf("reason = %v, allowed = %v", s.Reason, s.Allowed())
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("not frozen on IPv6 leak")
	}
	// IPv6 through the VPN too: fine.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1::7", Country6: "NL"})
	h.want(OK)
	// IPv6 check off: the leak is ignored.
	h.g.cfg.CheckIPv6 = false
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a02:2698:1:2::5", Country6: "RU"})
	h.want(OK)
}

func TestFirstRunAllowsIPv6Network(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1:2:aaaa:bbbb:cccc:dddd", Country6: "NL"})
	h.want(OK)
	if got := h.saved.Allow.IPs; len(got) != 2 || got[1] != "2a0e:1c80:1:2::/64" {
		t.Fatalf("allowed = %v", got)
	}
	// A new privacy address in the same /64 is still allowed.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1:2:1111:2222:3333:4444"})
	h.want(OK)
}

func TestUnconfirmedIP(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	// Only one service answered: not enough to unfreeze.
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(Suspect)
	if h.g.Snapshot(h.now).Reason != Unconfirmed {
		t.Fatal("want Unconfirmed")
	}
	// Two agree, but a third saw another address: looks like a leak.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Others: []string{"95.24.1.1"}})
	h.want(Suspect)
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	// With a single self-hosted service, one answer is enough.
	h.g.cfg.IPServices = []string{"https://ip.example.com"}
	h.step(10 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(OK)
}

var cursor = procs.Proc{PID: 300, Name: "Cursor", Path: "/Applications/Cursor.app/Contents/MacOS/Cursor"}

func TestPerAppRules(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.p.procs = append(h.p.procs, cursor)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "cursor"}
	c.AppRules = map[string]config.Allow{"cursor": {Countries: []string{"DE"}}}
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(Suspect) // Cursor's own rule doesn't allow NL
	if h.p.frozen[claude.PID] || !h.p.frozen[cursor.PID] {
		t.Fatalf("claude frozen=%v cursor frozen=%v", h.p.frozen[claude.PID], h.p.frozen[cursor.PID])
	}
	// The VPN moves to Germany: Cursor's rule fits, the shared one doesn't.
	h.step(time.Second)
	h.probe("85.10.1.1", "DE")
	if !h.p.frozen[claude.PID] || h.p.frozen[cursor.PID] {
		t.Fatal("rules not applied per app")
	}
	s := h.g.Snapshot(h.now)
	if len(s.Groups) != 2 || s.Groups[1].Key != "cursor" || s.Groups[1].Status != OK || s.Groups[0].Status != Suspect {
		t.Fatalf("groups %+v", s.Groups)
	}
	// Removing the rule puts Cursor back under the shared list; nothing stays frozen by accident.
	c = h.g.cfg.Clone()
	delete(c.AppRules, "cursor")
	h.g.SetConfig(h.now, c)
	if s := h.g.Snapshot(h.now); len(s.Groups) != 1 {
		t.Fatalf("groups after removing the rule: %d", len(s.Groups))
	}
	if !h.p.frozen[cursor.PID] {
		t.Fatal("cursor must now follow the shared (frozen) state")
	}
}

func TestTrustedNetwork(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	// At home, no VPN: Russian IP, but the router is trusted.
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2, NetID: "aa:bb:cc:dd:ee:ff"})
	h.want(Suspect)
	if !h.g.TrustCurrentNetwork(h.now, "Дом") {
		t.Fatal("TrustCurrentNetwork")
	}
	h.want(OK)
	if h.saved.TrustedNetworks[0].Name != "Дом" || h.g.Snapshot(h.now).Network != "Дом" {
		t.Fatal("not saved")
	}
	// Leaving home: another router, same Russian IP - protection is back.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2, NetID: "11:22:33:44:55:66"})
	h.want(Suspect)
}

func TestDNSLeak(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	leak := ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "95.24.0.53", DNSCountry: "RU"}
	h.probeFull(leak)
	h.want(OK) // warn by default: notify, don't freeze
	if !h.had(EvDNSLeak) || !h.g.Snapshot(h.now).DNSLeak {
		t.Fatal("no DNS leak warning")
	}
	var leakEv Event
	for _, ev := range h.events {
		if ev.Kind == EvDNSLeak {
			leakEv = ev
			break
		}
	}
	if leakEv.DNS != "95.24.0.53" || leakEv.DNSCountry != "RU" || leakEv.IP != "95.24.0.53" || leakEv.Country != "RU" {
		t.Fatalf("EvDNSLeak missing DNS/country fields: %+v", leakEv)
	}
	h.events = nil
	h.step(5 * time.Second)
	h.probeFull(leak)
	if h.had(EvDNSLeak) {
		t.Fatal("warned twice for the same network")
	}
	h.g.cfg.DNSCheck = "block"
	h.step(5 * time.Second)
	h.probeFull(leak)
	h.want(Suspect)
	if h.g.Snapshot(h.now).Reason != DNSLeak {
		t.Fatal("want DNSLeak")
	}
	// DNS through the VPN: fine.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "1.1.1.1", DNSCountry: "NL"})
	h.want(OK)
}

func TestCounters(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.step(time.Second)
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	c := h.g.Snapshot(h.now).Counters
	if c.Freezes != 1 || c.Saves != 1 || c.FrozenSeconds < 1.5 {
		t.Fatalf("%+v", c)
	}
}

func TestRemovingRuleResumesWithNotice(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.p.procs = append(h.p.procs, cursor)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "cursor"}
	c.AppRules = map[string]config.Allow{"cursor": {Countries: []string{"DE"}}}
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.137.54.87", "NL")
	if !h.p.frozen[cursor.PID] {
		t.Fatal("cursor should be frozen by its rule")
	}
	h.events = nil
	c = h.g.cfg.Clone()
	delete(c.AppRules, "cursor")
	h.g.SetConfig(h.now, c)
	if h.p.frozen[cursor.PID] || !h.had(EvResumed) {
		t.Fatalf("cursor frozen=%v, resumed event=%v", h.p.frozen[cursor.PID], h.had(EvResumed))
	}
}

// A frozen app quit and its PID went to a new copy of the app: the new one is frozen too.
func TestReusedPIDIsFrozenAgain(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.fp = "en0=192.168.0.10"
	h.step(500 * time.Millisecond)
	h.probe("95.24.1.1", "RU")
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude not frozen")
	}
	h.p.remove(claude.PID)
	h.p.frozen[claude.PID] = false
	fresh := claude
	fresh.Start = 7
	h.p.procs = append(h.p.procs, fresh)
	h.step(500 * time.Millisecond)
	if !h.p.frozen[claude.PID] {
		t.Fatal("new process with a reused PID was left running")
	}
}

func TestAdoptHeldResumesOnAllowedIP(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	// Simulate fail-closed supervisor holding claude across a daemon crash.
	h.p.frozen[claude.PID] = true
	h.g.AdoptHeld([]procs.Proc{claude})

	// First probe returns disallowed -> claude stays frozen without error.
	h.step(0)
	h.probe("95.24.1.1", "RU")
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude should remain frozen while IP is disallowed")
	}

	// Allowed IP returns -> adopted process must be resumed cleanly.
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	if h.p.frozen[claude.PID] {
		t.Fatal("adopted process was not resumed after allowed IP returned")
	}
}

func TestHybridDNSLeakModesAndDeduplication(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"LV"}
	h.g.cfg.HomeCountry = "KZ"
	h.step(0)

	// 1. Hybrid warn mode: Cloudflare Anycast DNS in LT/PL on LV VPN is NOT a leak.
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.188.75", DNSCountry: "LT"})
	h.want(OK)
	if h.g.Snapshot(h.now).DNSLeak || h.had(EvDNSLeak) {
		t.Fatal("hybrid warn mode must not flag Anycast LT DNS on LV VPN as leak")
	}

	// 2. Hybrid warn mode: DNS in HomeCountry (KZ, not in DefaultDNSBlockedCountries) IS a leak.
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "198.51.100.53", DNSCountry: "KZ"})
	h.want(OK)
	if !h.g.Snapshot(h.now).DNSLeak || !h.had(EvDNSLeak) {
		t.Fatal("hybrid warn mode must flag HomeCountry DNS as leak")
	}

	// 3. Explicit allow.Countries overrides DNSBlockedCountries and HomeCountry.
	c := h.g.cfg.Clone()
	c.Allow.Countries = []string{"LV", "KZ"}
	h.g.SetConfig(h.now, c)
	if h.g.Snapshot(h.now).DNSLeak {
		t.Fatal("explicitly allowed DNS country must not be flagged as leak")
	}

	// 4. Hybrid block mode freezes on blocked country (RU), but NOT on Anycast PL.
	c = h.g.cfg.Clone()
	c.Allow.Countries = []string{"LV"}
	c.DNSCheck = "block"
	h.g.SetConfig(h.now, c)
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.10.1", DNSCountry: "PL"})
	h.want(OK)
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "95.24.0.53", DNSCountry: "RU"})
	h.want(Suspect)
	if h.g.Snapshot(h.now).Reason != DNSLeak {
		t.Fatalf("expected DNSLeak reason in block mode, got %v", h.g.Snapshot(h.now).Reason)
	}

	// 5. Off mode never flags DNS leak.
	c = h.g.cfg.Clone()
	c.DNSCheck = "off"
	h.g.SetConfig(h.now, c)
	h.want(OK)
	if h.g.Snapshot(h.now).DNSLeak {
		t.Fatal("off mode must not flag DNSLeak")
	}

	// 6. Strict mode flags LT != LV and deduplicates Anycast LT <-> PL <-> LT on the same exit IP!
	c = h.g.cfg.Clone()
	c.DNSCheck = "strict"
	h.g.SetConfig(h.now, c)
	h.events = nil

	countDNSLeaks := func() int {
		n := 0
		for _, e := range h.events {
			if e.Kind == EvDNSLeak {
				n++
			}
		}
		return n
	}

	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.188.75", DNSCountry: "LT"})
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.190.10", DNSCountry: "PL"})
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.188.75", DNSCountry: "LT"})
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.190.10", DNSCountry: "PL"})
	if n := countDNSLeaks(); n != 1 {
		t.Fatalf("expected 1 EvDNSLeak during LT<->PL anycast bounce, got %d", n)
	}

	// Once DNS genuinely clears (LV) and leaks again later, EvDNSLeak fires again.
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "91.197.3.53", DNSCountry: "LV"})
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.188.75", DNSCountry: "LT"})
	if n := countDNSLeaks(); n != 2 {
		t.Fatalf("expected EvDNSLeak to fire again after leak cleared, got %d", n)
	}

	// Switching to a different exit IP also re-enables warning for the new IP.
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.99", Country: "LV", Votes: 2, DNS: "172.69.190.10", DNSCountry: "PL"})
	if n := countDNSLeaks(); n != 3 {
		t.Fatalf("expected EvDNSLeak for new exit IP, got %d", n)
	}
}

func TestAutoDetectHomeCountry(t *testing.T) {
	var logs []string
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"DE"}
	h.g.d.Logf = func(format string, args ...any) {
		logs = append(logs, format)
	}
	h.step(0)

	// 1. Switching VPN DE -> LV over system proxy must NOT set HomeCountry to LV!
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "91.197.3.53", DNSCountry: "LV", HasProxy: true})
	if h.g.Snapshot(h.now).Config.HomeCountry != "" {
		t.Fatalf("VPN switch with proxy must not auto-detect HomeCountry, got %q", h.g.Snapshot(h.now).Config.HomeCountry)
	}

	// 2. Switching TUN VPN DE -> LV with Anycast LT DNS (no proxy) must NOT set HomeCountry to LV!
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2, DNS: "172.69.188.75", DNSCountry: "LT", HasProxy: false})
	if h.g.Snapshot(h.now).Config.HomeCountry != "" {
		t.Fatalf("TUN VPN switch with Anycast DNS must not auto-detect HomeCountry, got %q", h.g.Snapshot(h.now).Config.HomeCountry)
	}

	// 3. Direct ISP connection in KZ (IP=KZ, DNS=KZ, HasProxy=false) auto-detects HomeCountry=KZ!
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{IP: "198.51.100.10", Country: "KZ", Votes: 2, DNS: "198.51.100.53", DNSCountry: "KZ", HasProxy: false})
	if got := h.g.Snapshot(h.now).Config.HomeCountry; got != "KZ" {
		t.Fatalf("expected auto-detected HomeCountry=KZ, got %q", got)
	}
	if h.saved == nil || h.saved.HomeCountry != "KZ" {
		t.Fatalf("auto-detected HomeCountry was not saved: %+v", h.saved)
	}
	if len(logs) == 0 {
		t.Fatal("expected log message on HomeCountry auto-detection")
	}

	// 4. Subsequent direct probe from another country does NOT overwrite existing HomeCountry.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2, DNS: "95.24.0.53", DNSCountry: "RU", HasProxy: false})
	if got := h.g.Snapshot(h.now).Config.HomeCountry; got != "KZ" {
		t.Fatalf("existing HomeCountry must not be overwritten, got %q", got)
	}
}

func TestTransientTimeoutRetryAndRecovery(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	h.events = nil

	// 1. Single ErrOffline in calm OK -> absorbed, immediate retry on next step, recovery without freeze.
	probes := h.probes
	h.step(5 * time.Second)
	h.offline()
	h.want(OK)
	if h.p.frozen[claude.PID] || h.had(EvOffline) || h.had(EvFrozen) {
		t.Fatalf("single transient ErrOffline must not freeze or emit offline/frozen, events=%+v", h.events)
	}
	h.step(500 * time.Millisecond)
	if h.probes <= probes {
		t.Fatal("expected immediate retry probe within 500ms")
	}
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// Because recovery reset transientMiss, a later single Votes < Need (allowed IP, no Others) is also absorbed once.
	probes = h.probes
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(OK)
	if h.p.frozen[claude.PID] || h.had(EvFrozen) {
		t.Fatal("single transient Votes<Need with allowed IP and no Others must not freeze")
	}
	h.step(500 * time.Millisecond)
	if h.probes <= probes {
		t.Fatal("expected immediate retry probe after transient Votes<Need")
	}
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// 2. Two consecutive Votes < Need -> freezes on the 2nd with Unconfirmed.
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(OK)
	h.step(500 * time.Millisecond)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(Suspect)
	if !h.p.frozen[claude.PID] || h.g.Snapshot(h.now).Reason != Unconfirmed {
		t.Fatalf("second consecutive Votes<Need must freeze with Unconfirmed, frozen=%v reason=%v",
			h.p.frozen[claude.PID], h.g.Snapshot(h.now).Reason)
	}
}

func TestTransientRetryStrictSafetyInvariants(t *testing.T) {
	// 1. Disallowed IP (even with Votes=1) freezes IMMEDIATELY on 1st probe (0 retries).
	t.Run("disallowed IP freezes immediately", func(t *testing.T) {
		h := newHarness(t, "64.137.54.87")
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 1})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] || h.g.Snapshot(h.now).Reason != IPNotAllowed {
			t.Fatalf("disallowed IP must freeze immediately, frozen=%v reason=%v",
				h.p.frozen[claude.PID], h.g.Snapshot(h.now).Reason)
		}
	})

	// 2. Conflicting Others (even with Votes=1) freezes IMMEDIATELY on 1st probe.
	t.Run("conflicting Others freezes immediately", func(t *testing.T) {
		h := newHarness(t, "64.137.54.87")
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1, Others: []string{"95.24.1.1"}})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] || h.g.Snapshot(h.now).Reason != Unconfirmed {
			t.Fatalf("conflicting Others must freeze immediately, frozen=%v reason=%v",
				h.p.frozen[claude.PID], h.g.Snapshot(h.now).Reason)
		}
	})

	// 3. IPv6 leak freezes IMMEDIATELY on 1st probe (even when IPv4 has Votes=1 or ErrOffline).
	t.Run("ipv6 leak freezes immediately", func(t *testing.T) {
		h := newHarness(t)
		h.g.cfg.Allow.Countries = []string{"NL"}
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1, IP6: "2a02:2698:1:2::5", Country6: "RU"})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] {
			t.Fatal("IPv6 leak with Votes=1 must freeze immediately")
		}
		// Recover to OK, then test IPv6 leak alongside ErrOffline.
		h.step(time.Second)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{Err: errors.New("offline"), IP6: "2a02:2698:1:2::5", Country6: "RU"})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] {
			t.Fatal("IPv6 leak alongside ErrOffline must freeze immediately")
		}
	})

	// 4. Blocking DNS leak freezes IMMEDIATELY on 1st probe (even with Votes=1 or ErrOffline).
	t.Run("blocking DNS leak freezes immediately", func(t *testing.T) {
		h := newHarness(t)
		h.g.cfg.Allow.Countries = []string{"NL"}
		h.g.cfg.DNSCheck = "block"
		h.step(0)
		h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "1.1.1.1", DNSCountry: "NL"})
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1, DNS: "95.24.0.53", DNSCountry: "RU"})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] {
			t.Fatal("blocking DNS leak with Votes=1 must freeze immediately")
		}
		h.step(time.Second)
		h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "1.1.1.1", DNSCountry: "NL"})
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{Err: errors.New("offline"), DNS: "95.24.0.53", DNSCountry: "RU"})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] {
			t.Fatal("blocking DNS leak alongside ErrOffline must freeze immediately")
		}
	})

	// 5. Network change (Fingerprint changed) freezes via NetChanged; subsequent timeout is NOT absorbed.
	t.Run("network change never absorbs timeout", func(t *testing.T) {
		h := newHarness(t, "64.137.54.87")
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.fp = "en0=192.168.0.10"
		h.step(500 * time.Millisecond)
		h.want(Suspect)
		if h.g.Snapshot(h.now).Reason != NetChanged {
			t.Fatalf("expected NetChanged, got %v", h.g.Snapshot(h.now).Reason)
		}
		h.offline()
		h.want(Suspect)
		if s := h.g.Snapshot(h.now); s.Reason != Offline || !s.Offline {
			t.Fatalf("timeout after NetChanged must become Offline immediately, got %+v", s)
		}
	})

	// 6. Per-app rules: if ANY group rejects r.IP, freeze immediately even with Votes=1.
	t.Run("per-app rule mismatch freezes immediately", func(t *testing.T) {
		h := newHarness(t)
		h.p.procs = append(h.p.procs, cursor)
		c := h.g.cfg.Clone()
		c.Allow.Countries = []string{"NL"}
		c.Apps = []string{"claude", "cursor"}
		c.AppRules = map[string]config.Allow{"cursor": {Countries: []string{"NL", "DE"}}}
		h.g.SetConfig(h.now, c)
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)
		h.step(5 * time.Second)
		h.probeFull(ProbeResult{IP: "85.10.1.1", Country: "DE", Votes: 1})
		h.want(Suspect)
		if !h.p.frozen[claude.PID] {
			t.Fatal("shared group must freeze immediately when DE is disallowed for it")
		}
	})

	// 7. Reset paths: OnSleep/OnWake, Pause/Unpause, SetConfig clear transientMiss.
	t.Run("state transitions reset transientMiss", func(t *testing.T) {
		h := newHarness(t, "64.137.54.87")
		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.want(OK)

		// Absorb one timeout -> transientMiss=1, then SetConfig resets it to 0.
		h.offline()
		if h.g.transientMiss != 1 {
			t.Fatalf("expected transientMiss=1, got %d", h.g.transientMiss)
		}
		h.g.SetConfig(h.now, h.g.cfg.Clone())
		if h.g.transientMiss != 0 {
			t.Fatalf("SetConfig must reset transientMiss, got %d", h.g.transientMiss)
		}

		// Absorb one -> Pause resets it.
		h.offline()
		if h.g.transientMiss != 1 {
			t.Fatalf("expected transientMiss=1, got %d", h.g.transientMiss)
		}
		h.g.Pause(h.now, 5*time.Minute)
		if h.g.transientMiss != 0 {
			t.Fatalf("Pause must reset transientMiss, got %d", h.g.transientMiss)
		}
		h.g.Unpause(h.now)
		if h.g.transientMiss != 0 {
			t.Fatalf("Unpause must keep transientMiss=0, got %d", h.g.transientMiss)
		}

		// Absorb one -> OnSleep & OnWake reset it.
		h.offline()
		if h.g.transientMiss != 1 {
			t.Fatalf("expected transientMiss=1, got %d", h.g.transientMiss)
		}
		h.g.OnSleep(h.now)
		if h.g.transientMiss != 0 {
			t.Fatalf("OnSleep must reset transientMiss, got %d", h.g.transientMiss)
		}
		h.g.OnWake(h.now)
		if h.g.transientMiss != 0 {
			t.Fatalf("OnWake must keep transientMiss=0, got %d", h.g.transientMiss)
		}
	})
}
