package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

type noopProcs struct{}

func (noopProcs) List() ([]procs.Proc, error) { return nil, nil }
func (noopProcs) Freeze(procs.Proc) error     { return nil }
func (noopProcs) Resume(procs.Proc) error     { return nil }
func (noopProcs) Close(procs.Proc) error      { return nil }
func (noopProcs) Kill(procs.Proc) error       { return nil }

func TestHWIDStabilityAndSalting(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())

	raw := "test-machine-guid-12345"
	h1 := computeHWID(raw)
	h2 := computeHWID(raw)
	if len(h1) != 64 || h1 != h2 {
		t.Fatalf("expected stable 64-char hex HWID, got %q vs %q", h1, h2)
	}
	unsalted := sha256.Sum256([]byte(raw))
	if h1 == hex.EncodeToString(unsalted[:]) {
		t.Fatal("HWID must be salted with prefix, not bare sha256(raw)")
	}
	if strings.Contains(h1, raw) {
		t.Fatal("HWID must never contain raw machine ID")
	}

	// Empty raw machine ID falls back to persistent hwid-seed file in Dir().
	f1 := computeHWID("")
	f2 := computeHWID("")
	if len(f1) != 64 || f1 != f2 {
		t.Fatalf("fallback seed HWID not stable: %q vs %q", f1, f2)
	}
	if _, err := os.Stat(hwidSeedPath()); err != nil {
		t.Fatalf("expected hwid-seed file to be created: %v", err)
	}
	if got := HWID(); len(got) != 64 {
		t.Fatalf("HWID() length = %d, want 64", len(got))
	}
}

func TestTelemetryDisabledZeroActivity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KIRINSGATE_DIR", dir)

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Telemetry = false
	cfg.Infra.CloudURL = srv.URL

	tl := NewTelemetry("0.2.0")
	tl.httpClient = func(time.Duration) *http.Client { return srv.Client() }
	tl.Configure(cfg)

	if tl.Record(cfg, nil, "critical", "canary_ip_leak", "bad IP 198.51.100.1", "RU", 120) {
		t.Fatal("expected Record to return false when telemetry is disabled")
	}
	if err := tl.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce disabled: %v", err)
	}
	if hits != 0 {
		t.Fatalf("expected 0 HTTP requests when telemetry disabled, got %d", hits)
	}
	if _, err := os.Stat(TelemetryQueuePath()); !os.IsNotExist(err) {
		t.Fatalf("expected no queue file when telemetry disabled")
	}
}

func TestTelemetryMaskingRateLimitQueueAndRetry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KIRINSGATE_DIR", dir)

	// Write a fake log containing sensitive IPv4, IPv6, and MAC addresses.
	logFile := filepath.Join(dir, "kirinsgate.log")
	_ = os.WriteFile(logFile, []byte("2026-12-15 10:00:00 leaked 203.0.113.42 and 2a02:2698:1:2::9 mac aa:bb:cc:dd:ee:ff\n"), 0o644)

	var mu sync.Mutex
	failNext := true
	var gotToken string
	var gotBody string
	var gotEvents []TelemetryEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if failNext {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		gotToken = r.Header.Get("X-KirinsGate-Telemetry-Token")
		var body struct {
			Events []TelemetryEvent `json:"events"`
		}
		rawBytes := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(rawBytes)
		gotBody = string(rawBytes)
		_ = json.Unmarshal(rawBytes, &body)
		gotEvents = append(gotEvents, body.Events...)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Telemetry = true
	cfg.Apps = []string{"claude"}
	cfg.CustomApps = []config.CustomApp{{Name: "MyTool", Match: []string{"mytool"}}}
	cfg.Allow.Countries = []string{"LV"}
	cfg.Infra.CloudURL = srv.URL
	cfg.Infra.TelemetryToken = "secret-telemetry-tok"

	curTime := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	tl := NewTelemetry("0.2.0")
	tl.logPath = logFile
	tl.nowFn = func() time.Time { return curTime }
	tl.httpClient = func(time.Duration) *http.Client { return srv.Client() }
	tl.Configure(cfg)

	snap := guard.Snapshot{
		Status:   guard.Suspect,
		Country:  "RU",
		Counters: guard.Counters{Freezes: 3, Saves: 2, FrozenSeconds: 12.5},
		Config:   cfg,
	}

	// First critical event succeeds and is queued.
	if !tl.Record(cfg, &snap, "critical", "canary_ip_leak", "saw 203.0.113.42 from RU", "RU", 250) {
		t.Fatal("expected first critical event to be recorded")
	}
	// Duplicate critical within 60s must be rate-limited.
	curTime = curTime.Add(30 * time.Second)
	if tl.Record(cfg, &snap, "critical", "canary_ip_leak", "saw 203.0.113.42 from RU", "RU", 250) {
		t.Fatal("expected duplicate critical within 60s to be rate-limited")
	}
	// After 61s, allowed again.
	curTime = curTime.Add(35 * time.Second)
	if !tl.Record(cfg, &snap, "critical", "canary_ip_leak", "saw 203.0.113.42 from RU", "RU", 260) {
		t.Fatal("expected critical after 60s cooldown to be accepted")
	}
	// Warn event rate-limited for 5 minutes.
	if !tl.Record(cfg, &snap, "warn", "guard_freeze", "apps frozen: offline", "", 0) {
		t.Fatal("expected first warn event to be accepted")
	}
	curTime = curTime.Add(2 * time.Minute)
	if tl.Record(cfg, &snap, "warn", "guard_freeze", "apps frozen: offline", "", 0) {
		t.Fatal("expected duplicate warn within 5m to be rate-limited")
	}

	// First flush fails (503): queue must remain persisted on disk!
	if err := tl.FlushOnce(context.Background()); err == nil {
		t.Fatal("expected FlushOnce to fail while server returns 503")
	}
	if tl.QueueLen() != 3 {
		t.Fatalf("expected 3 events retained in queue, got %d", tl.QueueLen())
	}

	// Simulate restart: new Telemetry instance loads persisted queue and delivers once server recovers.
	mu.Lock()
	failNext = false
	mu.Unlock()

	tl2 := NewTelemetry("0.2.0")
	tl2.nowFn = func() time.Time { return curTime }
	tl2.httpClient = func(time.Duration) *http.Client { return srv.Client() }
	tl2.Configure(cfg)
	tl2.loadQueue()
	if tl2.QueueLen() != 3 {
		t.Fatalf("reloaded queue len = %d, want 3", tl2.QueueLen())
	}
	if err := tl2.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce after recovery failed: %v", err)
	}
	if tl2.QueueLen() != 0 {
		t.Fatalf("expected empty queue after delivery, got %d", tl2.QueueLen())
	}

	mu.Lock()
	defer mu.Unlock()
	if gotToken != "secret-telemetry-tok" {
		t.Fatalf("token header = %q, want secret-telemetry-tok", gotToken)
	}
	if len(gotEvents) != 3 {
		t.Fatalf("delivered %d events, want 3", len(gotEvents))
	}
	for _, sensitive := range []string{"203.0.113.42", "2a02:2698", "aa:bb:cc:dd:ee:ff"} {
		if strings.Contains(gotBody, sensitive) {
			t.Fatalf("sensitive address %q leaked in telemetry body: %s", sensitive, gotBody)
		}
	}
	ev0 := gotEvents[0]
	if len(ev0.HWID) != 64 || ev0.GuardState != "frozen" || ev0.ReactMS != 250 || ev0.Counters.Freezes != 3 {
		t.Fatalf("unexpected telemetry event fields: %+v", ev0)
	}
	if len(ev0.Apps) != 2 || ev0.Apps[0] != "claude" || ev0.Apps[1] != "MyTool" {
		t.Fatalf("unexpected apps: %v", ev0.Apps)
	}
}

func TestTelemetryQueueBoundAndTTL(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Telemetry = true
	cfg.Infra.CloudURL = "http://127.0.0.1:1"

	base := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	now := base
	tl := NewTelemetry("0.2.0")
	tl.nowFn = func() time.Time { return now }
	tl.Configure(cfg)

	// Record 1 critical event + 55 distinct warn events -> queue capped at 50 and critical is preserved.
	tl.Record(cfg, nil, "critical", "canary_ip_leak", "crit-0", "RU", 10)
	for i := 0; i < 55; i++ {
		tl.Record(cfg, nil, "warn", "guard_freeze", "warn-"+string(rune('a'+i%26))+string(rune('0'+i/26)), "", 0)
	}
	if tl.QueueLen() != telemetryMaxQueue {
		t.Fatalf("queue len = %d, want %d", tl.QueueLen(), telemetryMaxQueue)
	}
	hasCrit := false
	for _, ev := range tl.queue {
		if ev.Severity == "critical" {
			hasCrit = true
		}
	}
	if !hasCrit {
		t.Fatal("critical event should be preserved over older warn events when trimming queue")
	}

	// Advance past 24h TTL -> pruneLocked clears expired events.
	now = base.Add(25 * time.Hour)
	tl.mu.Lock()
	tl.pruneLocked(now)
	tl.mu.Unlock()
	if tl.QueueLen() != 0 {
		t.Fatalf("expected all >24h events pruned, got %d", tl.QueueLen())
	}
}

func TestWatchdogCrashMarker(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())
	RecordWatchdogCrash("exit status 2 on 203.0.113.9", 4)
	errText, held, ok := ConsumeWatchdogCrash()
	if !ok || held != 4 {
		t.Fatalf("unexpected crash marker: ok=%v held=%d err=%q", ok, held, errText)
	}
	if strings.Contains(errText, "203.0.113.9") {
		t.Fatalf("IP not masked in crash marker: %q", errText)
	}
	if _, _, ok2 := ConsumeWatchdogCrash(); ok2 {
		t.Fatal("crash marker should be consumed once")
	}
}

func TestCanaryEvaluatorFreezeMissAndResumeStuck(t *testing.T) {
	var ev canaryEvaluator
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	heldSnap := guard.Snapshot{
		Status: guard.Suspect,
		Groups: []guard.GroupState{{Key: "", Status: guard.Suspect}},
	}
	okSnap := guard.Snapshot{
		Status: guard.OK,
		Groups: []guard.GroupState{{Key: "", Status: guard.OK}},
	}

	ev.OnGuardState(t0, heldSnap, true)
	// Tick within 600ms grace -> ignored (could have been in pipe buffer).
	if f := ev.OnTick(t0.Add(400*time.Millisecond), t0.Add(400*time.Millisecond).UnixMilli(), 1); f != nil {
		t.Fatalf("unexpected finding before 600ms: %+v", f)
	}
	// First tick after 600ms -> not yet >= 2 ticks.
	if f := ev.OnTick(t0.Add(1000*time.Millisecond), t0.Add(1000*time.Millisecond).UnixMilli(), 2); f != nil {
		t.Fatalf("unexpected finding on 1st tick after 600ms: %+v", f)
	}
	// Second tick after 600ms -> critical canary_freeze_miss!
	f := ev.OnTick(t0.Add(2000*time.Millisecond), t0.Add(2000*time.Millisecond).UnixMilli(), 3)
	if f == nil || f.Event != "canary_freeze_miss" || f.Severity != "critical" {
		t.Fatalf("expected critical canary_freeze_miss, got %+v", f)
	}
	// Third tick in same hold -> already reported.
	if f2 := ev.OnTick(t0.Add(3000*time.Millisecond), t0.Add(3000*time.Millisecond).UnixMilli(), 4); f2 != nil {
		t.Fatalf("duplicate freeze_miss reported: %+v", f2)
	}

	// Unfreeze -> OK; if no tick arrives for >= 4.5s -> critical canary_resume_stuck + Restart.
	tResume := t0.Add(5 * time.Second)
	ev.OnGuardState(tResume, okSnap, false)
	if f := ev.CheckWatchdog(tResume.Add(3 * time.Second)); f != nil {
		t.Fatalf("unexpected resume_stuck too early: %+v", f)
	}
	f = ev.CheckWatchdog(tResume.Add(5 * time.Second))
	if f == nil || f.Event != "canary_resume_stuck" || f.Severity != "critical" || !f.Restart {
		t.Fatalf("expected critical canary_resume_stuck with Restart, got %+v", f)
	}

	// Normal resume cycle: tick arrives within 1s -> no resume_stuck.
	ev.OnGuardState(tResume.Add(6*time.Second), heldSnap, false)
	ev.OnGuardState(tResume.Add(8*time.Second), okSnap, false)
	if f := ev.OnTick(tResume.Add(9*time.Second), tResume.Add(9*time.Second).UnixMilli(), 5); f != nil {
		t.Fatalf("unexpected finding on normal resume tick: %+v", f)
	}
	if f := ev.CheckWatchdog(tResume.Add(15 * time.Second)); f != nil {
		t.Fatalf("expected no resume_stuck after tick arrived: %+v", f)
	}
}

func TestCanaryNoFalseFreezeMissOnUnfreezeRaceAndBufferedTicks(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())

	// 1. Ticks generated BEFORE holdStartedAt + canaryFreezeGrace that arrive late from pipe buffer must be ignored.
	var ev canaryEvaluator
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	heldSnap := guard.Snapshot{
		Status: guard.Suspect,
		Groups: []guard.GroupState{{Key: "", Status: guard.Suspect}},
	}
	ev.OnGuardState(t0, heldSnap, true)
	for seq := uint64(1); seq <= 3; seq++ {
		bufferedTS := t0.Add(time.Duration(seq*150) * time.Millisecond).UnixMilli() // <= 450ms < 600ms grace
		if f := ev.OnTick(t0.Add(2*time.Second), bufferedTS, seq); f != nil {
			t.Fatalf("buffered pre-grace tick %d triggered false freeze_miss: %+v", seq, f)
		}
	}

	// 2. Unfreeze race: guard.toOK() resumed canary and transitioned to OK before OnGuardChange ran.
	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.Telemetry = true
	cfg.Infra.CloudURL = "http://127.0.0.1:1"
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "fp1" },
		StartProbe:  func(*config.Config) {},
		Procs:       noopProcs{},
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	if g.Snapshot(now).Status != guard.OK {
		t.Fatalf("expected guard OK, got %v", g.Snapshot(now).Status)
	}

	tl := NewTelemetry("0.2.0")
	tl.Configure(cfg)
	cm := NewCanaryManager(context.Background(), g, nil, tl)
	// Simulate stale evaluator state where inHold is still true from before toOK() (OnGuardChange hasn't arrived yet).
	cm.mu.Lock()
	cm.enabled = true
	cm.eval.inHold = true
	cm.eval.holdStartedAt = now.Add(-5 * time.Second)
	cm.mu.Unlock()

	// Canary wakes up from resumeCanary() and emits 2 ticks immediately.
	cm.handleMsg(CanaryMsg{Type: "tick", TS: time.Now().UnixMilli(), Seq: 10})
	cm.handleMsg(CanaryMsg{Type: "tick", TS: time.Now().UnixMilli(), Seq: 11})

	cm.mu.Lock()
	stillInHold := cm.eval.inHold
	ticks := cm.eval.ticksDuringHold
	cm.mu.Unlock()
	if stillInHold || ticks != 0 {
		t.Fatalf("expected handleMsg to clear stale hold state when guard is OK: inHold=%v ticks=%d", stillInHold, ticks)
	}
	if tl.QueueLen() != 0 {
		t.Fatalf("false canary_freeze_miss recorded during unfreeze race: queue=%d", tl.QueueLen())
	}
}

func TestCanaryEvaluatorIPLeakDetectionAndNoFalsePositives(t *testing.T) {
	var ev canaryEvaluator
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.Allow.Countries = []string{"LV"}
	snapOK := guard.Snapshot{
		Status:     guard.OK,
		IP:         "91.197.3.10",
		Country:    "LV",
		AllowedNow: true,
		Config:     cfg,
	}

	geoCalls := 0
	geoLookup := func(ip string) string {
		geoCalls++
		switch ip {
		case "91.197.3.10", "91.197.3.20":
			return "LV"
		case "198.51.100.99":
			return "RU"
		default:
			return ""
		}
	}

	// 1. Same allowed IP as guard -> fast path, zero geo lookups, no alert.
	if f := ev.OnProbe(now, CanaryMsg{Type: "probe", IP: "91.197.3.10"}, snapOK, geoLookup); f != nil {
		t.Fatalf("unexpected finding for current allowed IP: %+v", f)
	}
	if geoCalls != 0 {
		t.Fatalf("expected 0 geo lookups on current allowed IP, got %d", geoCalls)
	}

	// 2. Switching to another LV VPN server -> geo looked up once, allowed, NO false positive!
	if f := ev.OnProbe(now.Add(time.Second), CanaryMsg{Type: "probe", IP: "91.197.3.20"}, snapOK, geoLookup); f != nil {
		t.Fatalf("false positive on allowed second LV server: %+v", f)
	}
	if geoCalls != 1 {
		t.Fatalf("expected 1 geo lookup for new LV IP, got %d", geoCalls)
	}
	// Repeating same second LV IP hits local cache -> still 1 geo call.
	if f := ev.OnProbe(now.Add(2*time.Second), CanaryMsg{Type: "probe", IP: "91.197.3.20"}, snapOK, geoLookup); f != nil {
		t.Fatalf("unexpected finding on cached LV IP: %+v", f)
	}
	if geoCalls != 1 {
		t.Fatalf("expected cached allowed IP to skip geo lookup, got %d", geoCalls)
	}

	// 3. Disallowed RU IP observed -> critical canary_ip_leak with country=RU and NO raw IP in reason!
	ev.OnGuardState(now.Add(3*time.Second), snapOK, true)
	f := ev.OnProbe(now.Add(3300*time.Millisecond), CanaryMsg{Type: "probe", IP: "198.51.100.99"}, snapOK, geoLookup)
	if f == nil || f.Event != "canary_ip_leak" || f.Severity != "critical" || f.Country != "RU" {
		t.Fatalf("expected critical canary_ip_leak for RU, got %+v", f)
	}
	if strings.Contains(f.Reason, "198.51.100.99") {
		t.Fatalf("raw IP leaked into canary finding reason: %q", f.Reason)
	}
	if f.ReactMS != 300 {
		t.Fatalf("expected react_ms=300, got %d", f.ReactMS)
	}

	// 4. Paused or trusted network -> no alert even for RU IP.
	pausedSnap := snapOK
	pausedSnap.PausedUntil = now.Add(time.Hour)
	if f := ev.OnProbe(now.Add(4*time.Second), CanaryMsg{Type: "probe", IP: "198.51.100.99"}, pausedSnap, geoLookup); f != nil {
		t.Fatalf("expected no alert while paused, got %+v", f)
	}
	trustedSnap := snapOK
	trustedSnap.Network = "Home"
	if f := ev.OnProbe(now.Add(4*time.Second), CanaryMsg{Type: "probe", IP: "198.51.100.99"}, trustedSnap, geoLookup); f != nil {
		t.Fatalf("expected no alert on trusted network, got %+v", f)
	}

	// 5. Geo lookup fails ("") under country-based rule -> warn probe_error (not false critical leak).
	fGeoFail := ev.OnProbe(now.Add(5*time.Second), CanaryMsg{Type: "probe", IP: "203.0.113.77"}, snapOK, geoLookup)
	if fGeoFail == nil || fGeoFail.Event != "probe_error" || fGeoFail.Severity != "warn" {
		t.Fatalf("expected warn probe_error on failed geo lookup, got %+v", fGeoFail)
	}

	// 6. IP-only allow rule (no countries) -> disallowed IP triggers critical canary_ip_leak without raw IP.
	cfgIPOnly := config.Default()
	cfgIPOnly.Allow.IPs = []string{"91.197.3.10"}
	snapIPOnly := guard.Snapshot{Status: guard.OK, IP: "91.197.3.10", AllowedNow: true, Config: cfgIPOnly}
	fIP := ev.OnProbe(now.Add(6*time.Second), CanaryMsg{Type: "probe", IP: "203.0.113.77"}, snapIPOnly, geoLookup)
	if fIP == nil || fIP.Event != "canary_ip_leak" || fIP.Severity != "critical" {
		t.Fatalf("expected critical canary_ip_leak on IP-only allow rule, got %+v", fIP)
	}
	if strings.Contains(fIP.Reason, "203.0.113.77") {
		t.Fatalf("raw IP leaked in IP-only finding: %q", fIP.Reason)
	}
}

func TestCanaryFetchIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("91.197.3.10\n"))
		case "/bad":
			_, _ = w.Write([]byte("<html>not an ip</html>"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	ip, err := canaryFetchIP(context.Background(), srv.URL+"/ok", 2*time.Second)
	if err != nil || ip != "91.197.3.10" {
		t.Fatalf("canaryFetchIP(/ok) = %q, %v", ip, err)
	}
	if _, err := canaryFetchIP(context.Background(), srv.URL+"/bad", 2*time.Second); err == nil {
		t.Fatal("expected error for non-IP response")
	}
	if _, err := canaryFetchIP(context.Background(), srv.URL+"/err", 2*time.Second); err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestObserveGuardDNSLeakTelemetry(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())

	cfg := config.Default()
	cfg.Telemetry = true
	cfg.CheckTimezone = false
	cfg.Infra.CloudURL = "http://127.0.0.1:1"

	tl := NewTelemetry("0.2.0")
	tl.Configure(cfg)
	r := &Runner{Telemetry: tl}

	dnsEvents := func() []TelemetryEvent {
		tl.mu.Lock()
		defer tl.mu.Unlock()
		var out []TelemetryEvent
		for _, ev := range tl.queue {
			if ev.Event == "dns_leak" {
				out = append(out, ev)
			}
		}
		return out
	}

	snap := guard.Snapshot{
		Status:     guard.OK,
		Country:    "LV",
		DNS:        "198.51.100.53",
		DNSCountry: "LT",
		DNSLeak:    true,
		Config:     cfg,
	}

	// 1. EvDNSLeak (warn mode) must populate country=LT and informative reason.
	r.observeGuard(snap, []guard.Event{{
		Kind:       guard.EvDNSLeak,
		IP:         "198.51.100.53",
		Country:    "LT",
		DNS:        "198.51.100.53",
		DNSCountry: "LT",
	}})
	got := dnsEvents()
	if len(got) != 1 {
		t.Fatalf("expected 1 queued dns_leak event, got %d (%+v)", len(got), got)
	}
	ev0 := got[0]
	if ev0.Event != "dns_leak" || ev0.Country != "LT" || ev0.Reason != "DNS resolver country mismatch: dns=LT exit=LV" {
		t.Fatalf("unexpected EvDNSLeak telemetry: %+v", ev0)
	}

	// 2. EvFrozen with Reason=DNSLeak (block mode) with different countries to bypass rate limit.
	snapBlock := snap
	snapBlock.Status = guard.Suspect
	snapBlock.Country = "NL"
	snapBlock.DNSCountry = "DE"
	r.observeGuard(snapBlock, []guard.Event{{
		Kind:       guard.EvFrozen,
		Reason:     guard.DNSLeak,
		Country:    "NL",
		DNSCountry: "DE",
	}})
	got = dnsEvents()
	if len(got) != 2 {
		t.Fatalf("expected 2 queued dns_leak events, got %d (%+v)", len(got), got)
	}
	ev1 := got[1]
	if ev1.Event != "dns_leak" || ev1.Country != "DE" || ev1.Reason != "DNS resolver country mismatch: dns=DE exit=NL" {
		t.Fatalf("unexpected EvFrozen/DNSLeak telemetry: %+v", ev1)
	}

	// 3. Fallback when DNSCountry is empty: use VPN exit country and never emit a dangling colon.
	reason, cc := dnsLeakTelemetry(guard.Snapshot{Country: "LV"}, guard.Event{Kind: guard.EvDNSLeak})
	if cc != "LV" || reason != "DNS resolver country mismatch: exit=LV" {
		t.Fatalf("fallback exit country failed: reason=%q cc=%q", reason, cc)
	}
	reason2, cc2 := dnsLeakTelemetry(guard.Snapshot{}, guard.Event{Kind: guard.EvDNSLeak})
	if cc2 != "" || reason2 != "DNS resolver country mismatch" || strings.HasSuffix(reason2, ":") {
		t.Fatalf("empty countries fallback failed: reason=%q cc=%q", reason2, cc2)
	}
}

func TestPlatformOSAndHWIDProviderHooks(t *testing.T) {
	t.Cleanup(func() {
		SetPlatformOS("")
		SetDeviceName("")
		SetHWIDProvider(nil)
	})

	SetPlatformOS("android")
	if got := PlatformOS(); got != "android" {
		t.Fatalf("PlatformOS() = %q, want android", got)
	}
	SetPlatformOS("")
	if got := PlatformOS(); got == "" || got == "android" {
		t.Fatalf("PlatformOS() after reset = %q, want runtime.GOOS", got)
	}

	SetDeviceName("TECNO LJ8")
	if got := deviceName(); got != "TECNO LJ8" {
		t.Fatalf("deviceName() = %q, want TECNO LJ8", got)
	}
	SetDeviceName("")
	if got := deviceName(); got == "" || got == "TECNO LJ8" {
		t.Fatalf("deviceName() after reset = %q, want os.Hostname", got)
	}

	t.Cleanup(func() { SetProbeTimeout(0) })
	if defaultHTTPTimeout != 8*time.Second {
		t.Fatalf("defaultHTTPTimeout = %v, want 8s", defaultHTTPTimeout)
	}
	if got := ProbeTimeout(); got != defaultHTTPTimeout {
		t.Fatalf("default ProbeTimeout() = %v, want %v", got, defaultHTTPTimeout)
	}
	SetProbeTimeout(12 * time.Second)
	if got := ProbeTimeout(); got != 12*time.Second {
		t.Fatalf("ProbeTimeout() = %v, want 12s", got)
	}
	SetProbeTimeout(0)
	if got := ProbeTimeout(); got != defaultHTTPTimeout {
		t.Fatalf("ProbeTimeout() after reset = %v, want %v", got, defaultHTTPTimeout)
	}

	SetHWIDProvider(func() string { return "android-serial:TEST1234" })
	if got := resolveRawMachineID(); got != "android-serial:TEST1234" {
		t.Fatalf("resolveRawMachineID() = %q, want android-serial:TEST1234", got)
	}
	h := computeHWID(resolveRawMachineID())
	if len(h) != 64 || strings.Contains(h, "TEST1234") {
		t.Fatalf("unexpected hashed HWID: %q", h)
	}
}
