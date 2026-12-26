package guard

import (
	"errors"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

func TestCanaryFreezeHoldAndResumeWithoutKilling(t *testing.T) {
	cfg := config.Default()
	cfg.CloseApps = true
	cfg.Grace = config.Duration(5 * time.Second)
	cfg.Allow.Countries = []string{"LV"}

	// Self PID=50, parent watchdog PID=40, protected app PID=100, canary PID=200 (child of self).
	fake := newFakeProcs(
		procs.Proc{PID: 40, PPID: 1, Start: 10, Name: "kirinsgate"},
		procs.Proc{PID: 50, PPID: 40, Start: 20, Name: "kirinsgate"},
		procs.Proc{PID: 100, PPID: 1, Start: 30, Name: "claude"},
		procs.Proc{PID: 200, PPID: 50, Start: 40, Name: "kirinsgate"},
	)
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       fake,
		Self:        50,
	})
	g.SetCanaryPID(200)

	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2})
	if snap := g.Snapshot(now); snap.Status != OK || snap.CanaryFrozen {
		t.Fatalf("expected OK and unfrozen canary, got status=%v canaryFrozen=%v", snap.Status, snap.CanaryFrozen)
	}
	if fake.frozen[50] || fake.frozen[40] {
		t.Fatal("self or watchdog was frozen")
	}

	// Bad IP -> Suspect: both claude (100) and canary (200) must freeze; self (50) & watchdog (40) untouched.
	t1 := now.Add(time.Second)
	g.HandleProbe(t1, ProbeResult{IP: "198.51.100.5", Country: "RU", Votes: 2})
	snap1 := g.Snapshot(t1)
	if snap1.Status != Suspect || !snap1.CanaryFrozen {
		t.Fatalf("expected Suspect and frozen canary, got status=%v canaryFrozen=%v", snap1.Status, snap1.CanaryFrozen)
	}
	if !fake.frozen[100] || !fake.frozen[200] {
		t.Fatalf("expected both app and canary frozen: %v", fake.frozen)
	}
	if fake.frozen[50] || fake.frozen[40] {
		t.Fatalf("self or watchdog frozen: %v", fake.frozen)
	}
	// Canary must NOT pollute Running/Frozen counts shown to the user.
	if len(snap1.Running) != 1 || snap1.Running[0].PID != 100 || snap1.Frozen != 1 {
		t.Fatalf("canary leaked into user snapshot: running=%v frozen=%d", snap1.Running, snap1.Frozen)
	}

	// Grace expires -> Blocked: claude (100) is closed, canary (200) STAYS frozen and is NOT closed/killed!
	t2 := t1.Add(10 * time.Second)
	g.Step(t2)
	if snap2 := g.Snapshot(t2); snap2.Status != Blocked || !snap2.CanaryFrozen {
		t.Fatalf("expected Blocked with canary still frozen, got status=%v canaryFrozen=%v", snap2.Status, snap2.CanaryFrozen)
	}
	if fake.closed[200] || fake.killed[200] {
		t.Fatalf("canary must NEVER be closed or killed: closed=%v killed=%v", fake.closed, fake.killed)
	}
	if !fake.closed[100] {
		t.Fatalf("expected protected app 100 to be closed")
	}
	if !fake.frozen[200] {
		t.Fatalf("canary 200 should still be frozen while Blocked")
	}

	// Allowed IP returns -> OK: canary must resume!
	t3 := t2.Add(time.Second)
	g.HandleProbe(t3, ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2})
	if snap3 := g.Snapshot(t3); snap3.Status != OK || snap3.CanaryFrozen {
		t.Fatalf("expected OK and resumed canary, got status=%v canaryFrozen=%v", snap3.Status, snap3.CanaryFrozen)
	}
	if fake.frozen[200] {
		t.Fatal("canary 200 remained frozen after returning to OK")
	}
}

func TestCanarySafetyRefusesSelfWatchdogAndPIDReuse(t *testing.T) {
	cfg := config.Default()
	cfg.Allow.Countries = []string{"LV"}

	fake := newFakeProcs(
		procs.Proc{PID: 40, PPID: 1, Start: 10, Name: "kirinsgate"},
		procs.Proc{PID: 50, PPID: 40, Start: 20, Name: "kirinsgate"},
		procs.Proc{PID: 200, PPID: 50, Start: 40, Name: "kirinsgate"},
	)
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       fake,
		Self:        50,
	})

	now := time.Now()
	// Attempt to register Self (50) -> must be ignored.
	g.SetCanaryPID(50)
	g.Step(now)
	if fake.frozen[50] {
		t.Fatal("Self PID was frozen!")
	}

	// Attempt to register Watchdog parent (40) -> must be ignored.
	g.SetCanaryPID(40)
	g.Step(now.Add(time.Second))
	if fake.frozen[40] {
		t.Fatal("Parent watchdog PID was frozen!")
	}

	// Register valid canary PID=200 (Start=40), bring to OK so Start is pinned, then reuse PID=200 with Start=999.
	g.SetCanaryPID(200)
	g.HandleProbe(now.Add(2*time.Second), ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2})
	g.Step(now.Add(3 * time.Second))
	// Replace PID 200 with a different process (new Start time).
	fake.procs[2] = procs.Proc{PID: 200, PPID: 1, Start: 999, Name: "unrelated"}
	g.HandleProbe(now.Add(4*time.Second), ProbeResult{IP: "198.51.100.5", Country: "RU", Votes: 2})
	if fake.frozen[200] {
		t.Fatal("reused PID 200 with different Start time was frozen!")
	}
}

type failingProcs struct {
	*fakeProcs
	failFreeze error
	failResume error
}

func (f *failingProcs) Freeze(p procs.Proc) error {
	if f.failFreeze != nil {
		return f.failFreeze
	}
	return f.fakeProcs.Freeze(p)
}

func (f *failingProcs) Resume(p procs.Proc) error {
	if f.failResume != nil {
		return f.failResume
	}
	return f.fakeProcs.Resume(p)
}

func TestGuardReportsProcErrors(t *testing.T) {
	cfg := config.Default()
	cfg.Allow.Countries = []string{"LV"}
	fp := &failingProcs{
		fakeProcs:  newFakeProcs(procs.Proc{PID: 100, Name: "claude"}),
		failFreeze: errors.New("access denied"),
	}
	var got []string
	g := New(cfg, Deps{
		Fingerprint: func() string { return "eth0=10.0.0.1" },
		StartProbe:  func(*config.Config) {},
		Procs:       fp,
		OnProcError: func(op, app string, err error) {
			got = append(got, op+":"+app)
		},
	})
	now := time.Now()
	g.Step(now)
	if len(got) == 0 || got[0] != "freeze:Claude Code" {
		t.Fatalf("expected freeze error callback, got %v", got)
	}
	// Allow freeze to succeed, then fail resume on recovery.
	fp.failFreeze = nil
	g.Step(now.Add(time.Second))
	fp.failResume = errors.New("resume failed")
	g.HandleProbe(now.Add(2*time.Second), ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2})
	if len(got) < 2 || got[len(got)-1] != "resume:Claude Code" {
		t.Fatalf("expected resume error callback, got %v", got)
	}
}
