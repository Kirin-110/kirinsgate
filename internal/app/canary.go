package app

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

const (
	canaryDefaultTickMS   = 1000
	canaryDefaultProbeSec = 25
	canaryFreezeGrace     = 600 * time.Millisecond
	canaryResumeTimeout   = 4500 * time.Millisecond
)

// CanaryMsg is one JSON-line message written by `kirinsgate --canary` to stdout.
// Raw IP values stay strictly local between the child process and its parent.
type CanaryMsg struct {
	Type    string `json:"type"`              // "tick" | "probe"
	TS      int64  `json:"ts"`                // unix milliseconds
	Seq     uint64 `json:"seq,omitempty"`     // monotonic tick counter
	IP      string `json:"ip,omitempty"`      // local-only raw IP from probe
	Err     string `json:"err,omitempty"`     // probe error string
	Trigger string `json:"trigger,omitempty"` // "periodic" | "manual"
}

// RunCanaryChild implements `kirinsgate --canary`.
// It emits lightweight 1s ticks and rare/triggered IP probes, exiting automatically
// on stdin EOF or if its parent PID disappears.
func RunCanaryChild(args []string) error {
	fs := flag.NewFlagSet("canary", flag.ContinueOnError)
	parentPID := fs.Int("parent-pid", 0, "parent process PID")
	ipURL := fs.String("ip-url", "", "IP echo URL")
	tickMS := fs.Int("tick-ms", canaryDefaultTickMS, "tick interval in milliseconds")
	probeSec := fs.Int("probe-sec", canaryDefaultProbeSec, "periodic IP probe interval in seconds (0 disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tickMS < 100 {
		*tickMS = 100
	}
	if *probeSec < 0 {
		*probeSec = 0
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var urlMu sync.RWMutex
	curURL := strings.TrimSpace(*ipURL)
	getURL := func() string {
		urlMu.RLock()
		defer urlMu.RUnlock()
		return curURL
	}
	setURL := func(u string) {
		urlMu.Lock()
		curURL = strings.TrimSpace(u)
		urlMu.Unlock()
	}

	var outMu sync.Mutex
	emit := func(m CanaryMsg) {
		b, err := json.Marshal(m)
		if err != nil {
			return
		}
		b = append(b, '\n')
		outMu.Lock()
		_, _ = os.Stdout.Write(b)
		outMu.Unlock()
	}

	probeReq := make(chan string, 1)
	triggerProbe := func(why string) {
		select {
		case probeReq <- why:
		default:
		}
	}

	// Read commands from parent stdin; EOF terminates the canary immediately.
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			switch {
			case line == "probe":
				triggerProbe("manual")
			case line == "quit":
				cancel()
				return
			case strings.HasPrefix(line, "ip-url "):
				setURL(strings.TrimSpace(strings.TrimPrefix(line, "ip-url ")))
			}
		}
		cancel()
	}()

	// Exit if parent process disappears (e.g. hard crash).
	if *parentPID > 1 {
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if !canaryParentAlive(*parentPID) {
						cancel()
						return
					}
				}
			}
		}()
	}

	// Sequential IP probe worker (uses netwatch.HTTPClient so Windows system proxy is respected).
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case trigger := <-probeReq:
				u := getURL()
				if u == "" {
					continue
				}
				ip, err := canaryFetchIP(ctx, u, ProbeTimeout())
				msg := CanaryMsg{
					Type:    "probe",
					TS:      time.Now().UnixMilli(),
					IP:      ip,
					Trigger: trigger,
				}
				if err != nil {
					msg.Err = err.Error()
				}
				emit(msg)
			}
		}
	}()

	tickTicker := time.NewTicker(time.Duration(*tickMS) * time.Millisecond)
	defer tickTicker.Stop()

	var probeC <-chan time.Time
	if *probeSec > 0 {
		pt := time.NewTicker(time.Duration(*probeSec) * time.Second)
		defer pt.Stop()
		probeC = pt.C
	}

	var seq uint64
	// Emit an initial tick so parent knows canary is alive right away.
	seq++
	emit(CanaryMsg{Type: "tick", TS: time.Now().UnixMilli(), Seq: seq})

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tickTicker.C:
			seq++
			emit(CanaryMsg{Type: "tick", TS: time.Now().UnixMilli(), Seq: seq})
		case <-probeC:
			triggerProbe("periodic")
		}
	}
}

func canaryFetchIP(ctx context.Context, u string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := netwatch.HTTPClient(timeout).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid ip response")
	}
	return addr.String(), nil
}

// ---- Parent-side canary evaluator (pure logic for unit testing) ----

// CanaryFinding describes an anomaly detected by the canary monitor.
// Raw IP addresses are strictly excluded from all fields.
type CanaryFinding struct {
	Severity string
	Event    string
	Reason   string
	Country  string
	ReactMS  int64
	Restart  bool
}

type canaryEvaluator struct {
	inHold               bool
	holdStartedAt        time.Time
	ticksDuringHold      int
	freezeMissReported   bool
	waitingResume        bool
	resumedAt            time.Time
	lastNetEventAt       time.Time
	lastAllowedIP        string
	lastAllowKey         string
	consecutiveProbeErrs int
}

func sharedGroupHeld(snap guard.Snapshot) bool {
	for _, gr := range snap.Groups {
		if gr.Key == "" {
			return gr.Status == guard.Suspect || gr.Status == guard.Blocked
		}
	}
	return snap.Status == guard.Suspect || snap.Status == guard.Blocked
}

func allowCacheKey(a config.Allow) string {
	return strings.Join(a.Countries, ",") + "|" + strings.Join(a.IPs, ",")
}

func (e *canaryEvaluator) OnGuardState(now time.Time, snap guard.Snapshot, netEvent bool) {
	if netEvent {
		e.lastNetEventAt = now
	}
	held := !snap.Paused() && sharedGroupHeld(snap)
	if held && !e.inHold {
		e.inHold = true
		e.holdStartedAt = now
		e.ticksDuringHold = 0
		e.freezeMissReported = false
		e.waitingResume = false
	} else if !held && e.inHold {
		e.inHold = false
		e.ticksDuringHold = 0
		e.freezeMissReported = false
		e.waitingResume = true
		e.resumedAt = now
	}
}

func (e *canaryEvaluator) OnTick(now time.Time, msgTS int64, _ uint64) *CanaryFinding {
	if e.waitingResume {
		e.waitingResume = false
	}
	if e.inHold && now.Sub(e.holdStartedAt) >= canaryFreezeGrace {
		if msgTS > 0 && time.UnixMilli(msgTS).Before(e.holdStartedAt.Add(canaryFreezeGrace)) {
			return nil
		}
		e.ticksDuringHold++
		if e.ticksDuringHold >= 2 && !e.freezeMissReported {
			e.freezeMissReported = true
			return &CanaryFinding{
				Severity: "critical",
				Event:    "canary_freeze_miss",
				Reason:   "canary continued ticking while guard held processes",
				ReactMS:  now.Sub(e.holdStartedAt).Milliseconds(),
			}
		}
	}
	return nil
}

func (e *canaryEvaluator) CheckWatchdog(now time.Time) *CanaryFinding {
	if e.waitingResume && now.Sub(e.resumedAt) >= canaryResumeTimeout {
		e.waitingResume = false
		return &CanaryFinding{
			Severity: "critical",
			Event:    "canary_resume_stuck",
			Reason:   "canary did not resume ticking after unfreeze",
			ReactMS:  now.Sub(e.resumedAt).Milliseconds(),
			Restart:  true,
		}
	}
	return nil
}

func (e *canaryEvaluator) OnProbe(now time.Time, msg CanaryMsg, snap guard.Snapshot, lookupCountry func(ip string) string) *CanaryFinding {
	if msg.Err != "" {
		if snap.Status == guard.OK && !snap.Offline && !snap.Paused() {
			e.consecutiveProbeErrs++
			if e.consecutiveProbeErrs == 3 {
				return &CanaryFinding{
					Severity: "warn",
					Event:    "probe_error",
					Reason:   "canary IP probe failed 3x while OK: " + Mask(msg.Err),
				}
			}
		}
		return nil
	}
	e.consecutiveProbeErrs = 0
	ip := strings.TrimSpace(msg.IP)
	if ip == "" || snap.Config == nil {
		return nil
	}
	if snap.Paused() || snap.Network != "" {
		return nil
	}
	allow := snap.Config.EffectiveAllow()
	if allow.IsEmpty() {
		return nil
	}
	key := allowCacheKey(allow)
	if key != e.lastAllowKey {
		e.lastAllowKey = key
		e.lastAllowedIP = ""
	}

	// Fast path: zero extra network calls when IP matches already-verified allowed IP.
	if ip == snap.IP && snap.AllowedNow {
		e.lastAllowedIP = ip
		return nil
	}
	if ip == e.lastAllowedIP {
		return nil
	}
	if allow.Matches(ip, "") {
		e.lastAllowedIP = ip
		return nil
	}

	// Slow path: IP changed (e.g. different VPN exit in same allowed country, or real leak).
	cc := ""
	if ip == snap.IP && snap.Country != "" {
		cc = snap.Country
	} else if lookupCountry != nil {
		cc = lookupCountry(ip)
	}
	if allow.Matches(ip, cc) {
		e.lastAllowedIP = ip
		return nil
	}
	if cc == "" && len(allow.Countries) > 0 {
		// Country lookup failed under country-based rules: report probe_error instead of false leak.
		return &CanaryFinding{
			Severity: "warn",
			Event:    "probe_error",
			Reason:   "canary could not resolve country for changed exit IP",
		}
	}

	var reactMS int64
	if !e.lastNetEventAt.IsZero() && now.Sub(e.lastNetEventAt) <= 30*time.Second {
		reactMS = now.Sub(e.lastNetEventAt).Milliseconds()
	}
	reason := "canary observed disallowed exit IP"
	if cc != "" {
		reason = "canary observed disallowed exit country " + strings.ToUpper(cc)
	}
	return &CanaryFinding{
		Severity: "critical",
		Event:    "canary_ip_leak",
		Reason:   reason,
		Country:  strings.ToUpper(cc),
		ReactMS:  reactMS,
	}
}

// ---- Parent-side canary lifecycle manager ----

func CanaryRecordPath() string { return filepath.Join(Dir(), "canary-pid.json") }

func canaryIPURL(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if orig := cfg.Infra.AppOrigin(); orig != "" {
		return orig + "/ip"
	}
	if svcs := cfg.EffectiveIPServices(); len(svcs) > 0 {
		return svcs[0]
	}
	return ""
}

// CanaryManager supervises the optional `kirinsgate --canary` child process.
type CanaryManager struct {
	ctx       context.Context
	g         *guard.Guard
	geo       *netwatch.Geo
	telemetry *Telemetry

	mu       sync.Mutex
	enabled  bool
	ipURL    string
	eval     canaryEvaluator
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	cancelCh chan struct{}
	running  bool
	restart  chan struct{}
}

func NewCanaryManager(ctx context.Context, g *guard.Guard, geo *netwatch.Geo, telemetry *Telemetry) *CanaryManager {
	return &CanaryManager{
		ctx:       ctx,
		g:         g,
		geo:       geo,
		telemetry: telemetry,
		restart:   make(chan struct{}, 1),
	}
}

// SyncConfig starts, stops, or updates the canary child based on cfg.Canary.
func (m *CanaryManager) SyncConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	wantURL := canaryIPURL(cfg)
	m.mu.Lock()
	prevEnabled := m.enabled
	prevURL := m.ipURL
	m.enabled = cfg.Canary
	m.ipURL = wantURL
	stdin := m.stdin
	m.mu.Unlock()

	if cfg.Canary && !prevEnabled {
		m.signalRestart()
	} else if !cfg.Canary && prevEnabled {
		m.stopChild()
	} else if cfg.Canary && wantURL != prevURL && stdin != nil && wantURL != "" {
		_, _ = io.WriteString(stdin, "ip-url "+wantURL+"\n")
	}
}

// OnGuardChange updates the freeze/resume evaluator from Guard snapshots.
func (m *CanaryManager) OnGuardChange(snap guard.Snapshot, evs []guard.Event) {
	now := time.Now()
	netEvent := false
	for _, e := range evs {
		if e.Kind == guard.EvNetChanged || e.Kind == guard.EvIPChanged {
			netEvent = true
			break
		}
	}
	m.mu.Lock()
	enabled := m.enabled
	if enabled {
		m.eval.OnGuardState(now, snap, netEvent)
	}
	m.mu.Unlock()
	if enabled && netEvent {
		m.TriggerProbe()
	}
}

// TriggerProbe asks the canary child to perform an immediate IP check.
// If the canary is already frozen, the command sits harmlessly in its stdin pipe until resumed.
func (m *CanaryManager) TriggerProbe() {
	m.mu.Lock()
	enabled := m.enabled
	stdin := m.stdin
	if enabled {
		m.eval.lastNetEventAt = time.Now()
	}
	m.mu.Unlock()
	if enabled && stdin != nil {
		_, _ = io.WriteString(stdin, "probe\n")
	}
}

func (m *CanaryManager) signalRestart() {
	select {
	case m.restart <- struct{}{}:
	default:
	}
}

// Run supervises the canary process until ctx is cancelled.
func (m *CanaryManager) Run() {
	// Clean up any orphaned frozen canary left by a previous crashed daemon.
	procs.ReleaseStaleCanary(CanaryRecordPath())

	wd := time.NewTicker(time.Second)
	defer wd.Stop()
	defer m.stopChild()

	for {
		m.mu.Lock()
		want := m.enabled
		running := m.running
		m.mu.Unlock()

		if want && !running {
			m.startChild()
		} else if !want && running {
			m.stopChild()
		}

		select {
		case <-m.ctx.Done():
			return
		case <-m.restart:
		case now := <-wd.C:
			m.mu.Lock()
			var finding *CanaryFinding
			if m.enabled && m.running {
				finding = m.eval.CheckWatchdog(now)
			}
			m.mu.Unlock()
			if finding != nil {
				m.handleFinding(finding)
			}
		}
	}
}

func (m *CanaryManager) startChild() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	m.mu.Lock()
	if !m.enabled || m.running {
		m.mu.Unlock()
		return
	}
	ipURL := m.ipURL
	m.mu.Unlock()

	args := []string{
		"--canary",
		"--parent-pid", strconv.Itoa(os.Getpid()),
		"--tick-ms", strconv.Itoa(canaryDefaultTickMS),
		"--probe-sec", strconv.Itoa(canaryDefaultProbeSec),
	}
	if ipURL != "" {
		args = append(args, "--ip-url", ipURL)
	}
	cmd := exec.Command(exe, args...)
	configureCanaryCmd(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		Logf("canary start failed: %v", err)
		return
	}

	pid := cmd.Process.Pid
	m.g.SetCanaryPID(pid)
	m.recordCanaryPID(pid)

	doneCh := make(chan struct{})
	m.mu.Lock()
	m.cmd = cmd
	m.stdin = stdin
	m.cancelCh = doneCh
	m.running = true
	m.eval = canaryEvaluator{}
	m.mu.Unlock()

	go m.readLoop(cmd, stdout, doneCh)
}

func (m *CanaryManager) recordCanaryPID(pid int) {
	all, err := procs.New().List()
	if err == nil {
		for _, p := range all {
			if p.PID == pid {
				procs.SaveCanaryRecord(CanaryRecordPath(), p)
				return
			}
		}
	}
	procs.SaveCanaryRecord(CanaryRecordPath(), procs.Proc{PID: pid})
}

func (m *CanaryManager) readLoop(cmd *exec.Cmd, stdout io.ReadCloser, doneCh chan struct{}) {
	defer close(doneCh)
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		var msg CanaryMsg
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			continue
		}
		m.handleMsg(msg)
	}
	_ = cmd.Wait()

	m.mu.Lock()
	same := m.cmd == cmd
	if same {
		m.cmd = nil
		m.stdin = nil
		m.running = false
	}
	stillEnabled := m.enabled
	m.mu.Unlock()

	if same {
		m.g.SetCanaryPID(0)
		procs.ClearCanaryRecord(CanaryRecordPath())
	}
	if same && stillEnabled && m.ctx.Err() == nil {
		// Brief backoff before respawning after unexpected exit.
		select {
		case <-m.ctx.Done():
		case <-time.After(3 * time.Second):
			m.signalRestart()
		}
	}
}

func (m *CanaryManager) handleMsg(msg CanaryMsg) {
	now := time.Now()
	switch msg.Type {
	case "tick":
		stillHeld := true
		if m.g != nil {
			snap := m.g.Snapshot(now)
			stillHeld = !snap.Paused() && sharedGroupHeld(snap)
		}
		m.mu.Lock()
		if !stillHeld && m.eval.inHold {
			m.eval.inHold = false
			m.eval.ticksDuringHold = 0
			m.eval.freezeMissReported = false
			m.eval.waitingResume = false
		}
		finding := m.eval.OnTick(now, msg.TS, msg.Seq)
		m.mu.Unlock()
		if finding != nil {
			m.handleFinding(finding)
		}
	case "probe":
		snap := m.g.Snapshot(now)
		lookup := func(ip string) string {
			if m.geo == nil {
				return ""
			}
			t := ProbeTimeout()
			cctx, cancel := context.WithTimeout(m.ctx, t)
			defer cancel()
			return m.geo.Country(cctx, ip, t)
		}
		m.mu.Lock()
		finding := m.eval.OnProbe(now, msg, snap, lookup)
		m.mu.Unlock()
		if finding != nil {
			m.handleFinding(finding)
		}
	}
}

func (m *CanaryManager) handleFinding(f *CanaryFinding) {
	if f == nil {
		return
	}
	Logf("canary [%s] %s: %s", f.Severity, f.Event, Mask(f.Reason))
	snap := m.g.Snapshot(time.Now())
	if m.telemetry != nil {
		m.telemetry.Record(snap.Config, &snap, f.Severity, f.Event, f.Reason, f.Country, f.ReactMS)
	}
	if f.Restart {
		m.stopChild()
		m.signalRestart()
	}
}

func (m *CanaryManager) stopChild() {
	m.g.SetCanaryPID(0) // resumes canary first if currently frozen
	m.mu.Lock()
	cmd := m.cmd
	stdin := m.stdin
	doneCh := m.cancelCh
	m.cmd = nil
	m.stdin = nil
	m.running = false
	m.mu.Unlock()

	if stdin != nil {
		_, _ = io.WriteString(stdin, "quit\n")
		_ = stdin.Close()
	}
	if cmd != nil && doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-doneCh
		}
	}
	procs.ClearCanaryRecord(CanaryRecordPath())
}
