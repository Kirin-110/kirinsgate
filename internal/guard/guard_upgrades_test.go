package guard

import (
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

func TestCloseAppsFalseStaysFrozen(t *testing.T) {
	cfg := config.Default()
	cfg.CloseApps = false
	cfg.Grace = config.Duration(5 * time.Second)
	cfg.Allow.Countries = []string{"NL"}

	fake := newFakeProcs(procs.Proc{PID: 100, Name: "claude"})
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       fake,
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, ProbeResult{IP: "1.2.3.4", Country: "RU", Votes: 2})
	if g.Snapshot(now).Status != Suspect {
		t.Fatalf("expected Suspect, got %v", g.Snapshot(now).Status)
	}
	// Advance past grace: should stay Suspect (frozen), never close!
	later := now.Add(30 * time.Second)
	g.Step(later)
	if g.Snapshot(later).Status != Suspect {
		t.Fatalf("expected Suspect with CloseApps=false, got %v", g.Snapshot(later).Status)
	}
	if len(fake.closed) != 0 {
		t.Fatalf("expected 0 closed procs, got %v", fake.closed)
	}
	// Manual CloseAppsNow should close immediately.
	g.CloseAppsNow(later)
	if g.Snapshot(later).Status != Blocked {
		t.Fatalf("expected Blocked after CloseAppsNow, got %v", g.Snapshot(later).Status)
	}
}

func TestMultiIPSameAllowedCountryOK(t *testing.T) {
	cfg := config.Default()
	cfg.Allow.Countries = []string{"NL"}
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       newFakeProcs(),
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, ProbeResult{
		IP: "1.1.1.1", Country: "NL", Votes: 2,
		Others:         []string{"2.2.2.2"},
		OtherCountries: map[string]string{"2.2.2.2": "NL"},
	})
	if g.Snapshot(now).Status != OK {
		t.Fatalf("expected OK when all multi-egress IPs are in allowed country, got %v (reason=%v)",
			g.Snapshot(now).Status, g.Snapshot(now).Reason)
	}
	// If another IP is in a disallowed country, must freeze!
	g.HandleProbe(now.Add(time.Second), ProbeResult{
		IP: "1.1.1.1", Country: "NL", Votes: 2,
		Others:         []string{"3.3.3.3"},
		OtherCountries: map[string]string{"3.3.3.3": "RU"},
	})
	if g.Snapshot(now.Add(time.Second)).Status != Suspect {
		t.Fatalf("expected Suspect when other IP is disallowed")
	}
}

func TestSleepAndRuleProfiles(t *testing.T) {
	cfg := config.Default()
	cfg.Allow.Countries = []string{"NL"}
	cfg.RuleProfiles = map[string]config.Allow{
		"EU": {Countries: []string{"DE", "FR"}},
	}
	fake := newFakeProcs(procs.Proc{PID: 200, Name: "claude"})
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       fake,
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, ProbeResult{IP: "1.1.1.1", Country: "NL", Votes: 2})
	if g.Snapshot(now).Status != OK {
		t.Fatalf("expected OK")
	}
	// Sleep should freeze immediately.
	g.OnSleep(now.Add(time.Second))
	if g.Snapshot(now.Add(time.Second)).Status != Suspect {
		t.Fatalf("expected Suspect on sleep")
	}
	// Wake + fresh allowed probe resumes.
	g.OnWake(now.Add(2 * time.Second))
	g.HandleProbe(now.Add(3*time.Second), ProbeResult{IP: "1.1.1.1", Country: "NL", Votes: 2})
	if g.Snapshot(now.Add(3*time.Second)).Status != OK {
		t.Fatalf("expected OK after wake probe")
	}
	// Switching to EU profile (DE, FR) while on NL should freeze.
	if !g.SwitchProfile(now.Add(4*time.Second), "EU") {
		t.Fatal("SwitchProfile returned false")
	}
	if g.Snapshot(now.Add(4*time.Second)).Status != Suspect {
		t.Fatalf("expected Suspect after switching to EU profile while on NL")
	}
}
