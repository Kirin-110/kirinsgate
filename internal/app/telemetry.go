package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
)

const (
	telemetryMaxQueue       = 50
	telemetryTTL            = 24 * time.Hour
	telemetryCritCooldown   = 60 * time.Second
	telemetryNormalCooldown = 5 * time.Minute
	telemetryLogTailLines   = 12
)

// TelemetryCounters mirrors guard session counters for diagnostic reports.
type TelemetryCounters struct {
	Freezes       int     `json:"freezes"`
	Saves         int     `json:"saves"`
	Blocks        int     `json:"blocks"`
	Killed        int     `json:"killed"`
	FrozenSeconds float64 `json:"frozen_seconds"`
}

// TelemetryEvent is one privacy-preserving diagnostic event sent to the user's
// self-hosted cloud server (strictly zero raw IP addresses).
type TelemetryEvent struct {
	HWID              string            `json:"hwid"`
	Device            string            `json:"device"`
	OS                string            `json:"os"`
	Arch              string            `json:"arch"`
	Version           string            `json:"version"`
	Apps              []string          `json:"apps"`
	Severity          string            `json:"severity"` // "critical" | "warn" | "info"
	Event             string            `json:"event"`
	Reason            string            `json:"reason"`
	Country           string            `json:"country,omitempty"`
	ExpectedCountries []string          `json:"expected_countries,omitempty"`
	GuardState        string            `json:"guard_state,omitempty"`
	ReactMS           int64             `json:"react_ms,omitempty"`
	Counters          TelemetryCounters `json:"counters"`
	LogTail           []string          `json:"log_tail,omitempty"`
	TS                string            `json:"ts"`
}

// Telemetry manages rate-limited, offline-resilient diagnostic reporting.
// When disabled (cfg.Telemetry == false) or cloud URL is empty, it performs
// zero disk writes and zero network requests.
type Telemetry struct {
	mu         sync.Mutex
	version    string
	enabled    bool
	cloudURL   string
	token      string
	queue      []TelemetryEvent
	lastSent   map[string]time.Time
	queuePath  string
	dayPath    string
	logPath    string
	nowFn      func() time.Time
	httpClient func(time.Duration) *http.Client
	wake       chan struct{}
}

func TelemetryQueuePath() string { return filepath.Join(Dir(), "telemetry-queue.json") }
func telemetryDayPath() string   { return filepath.Join(Dir(), "telemetry-day") }
func WatchdogCrashPath() string  { return filepath.Join(Dir(), "watchdog-crash.json") }

// NewTelemetry creates a Telemetry reporter bound to the current app directory.
func NewTelemetry(version string) *Telemetry {
	return &Telemetry{
		version:    version,
		lastSent:   map[string]time.Time{},
		queuePath:  TelemetryQueuePath(),
		dayPath:    telemetryDayPath(),
		logPath:    LogPath(),
		nowFn:      time.Now,
		httpClient: netwatch.HTTPClient,
		wake:       make(chan struct{}, 1),
	}
}

// Configure updates runtime enablement, cloud endpoint and optional anti-spam token.
func (t *Telemetry) Configure(cfg *config.Config) {
	if cfg == nil {
		return
	}
	t.mu.Lock()
	t.enabled = cfg.Telemetry
	t.cloudURL = strings.TrimRight(strings.TrimSpace(cfg.Infra.EffectiveCloudURL()), "/")
	t.token = strings.TrimSpace(cfg.Infra.TelemetryToken)
	t.mu.Unlock()
}

// Enabled reports whether telemetry is both opted in and has a configured server URL.
func (t *Telemetry) Enabled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.enabled && t.cloudURL != ""
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "warn", "warning":
		return "warn"
	default:
		return "info"
	}
}

func protectedAppNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	out := make([]string, 0, len(cfg.Apps)+len(cfg.CustomApps))
	out = append(out, cfg.Apps...)
	for _, ca := range cfg.CustomApps {
		if name := strings.TrimSpace(ca.Name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func guardStateStr(snap *guard.Snapshot) string {
	if snap == nil {
		return ""
	}
	if snap.Paused() {
		return "paused"
	}
	names := [...]string{"starting", "ok", "frozen", "blocked"}
	if int(snap.Status) >= 0 && int(snap.Status) < len(names) {
		return names[snap.Status]
	}
	return ""
}

func cleanCountry(cc string) string {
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

func maskedLogTail(path string, n int) []string {
	raw := lastLines(path, n)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, len(raw))
	for i, line := range raw {
		masked := Mask(line)
		if len(masked) > 240 {
			masked = masked[:240]
		}
		out[i] = masked
	}
	return out
}

// Record sanitizes, rate-limits, and persistently queues a diagnostic event.
// Returns true if the event was accepted into the queue.
func (t *Telemetry) Record(cfg *config.Config, snap *guard.Snapshot, severity, event, reason, country string, reactMS int64) bool {
	if cfg != nil {
		t.Configure(cfg)
	}
	t.mu.Lock()
	if !t.enabled || t.cloudURL == "" {
		t.mu.Unlock()
		return false
	}
	now := t.nowFn()
	sev := normalizeSeverity(severity)
	evName := strings.TrimSpace(event)
	if evName == "" {
		t.mu.Unlock()
		return false
	}
	maskedReason := Mask(strings.TrimSpace(reason))
	if len(maskedReason) > 400 {
		maskedReason = maskedReason[:400]
	}

	// Client-side deduplication / rate limit per (event, reason).
	dedupKey := evName + "|" + maskedReason
	cooldown := telemetryNormalCooldown
	if sev == "critical" {
		cooldown = telemetryCritCooldown
	}
	if prev, ok := t.lastSent[dedupKey]; ok && now.Sub(prev) < cooldown {
		t.mu.Unlock()
		return false
	}
	t.lastSent[dedupKey] = now

	var expected []string
	if cfg != nil {
		expected = append([]string(nil), cfg.EffectiveAllow().Countries...)
	}
	var counters TelemetryCounters
	if snap != nil {
		counters = TelemetryCounters{
			Freezes:       snap.Counters.Freezes,
			Saves:         snap.Counters.Saves,
			Blocks:        snap.Counters.Blocks,
			Killed:        snap.Counters.Killed,
			FrozenSeconds: snap.Counters.FrozenSeconds,
		}
	}
	if reactMS < 0 {
		reactMS = 0
	}
	ev := TelemetryEvent{
		HWID:              HWID(),
		Device:            Mask(deviceName()),
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		Version:           t.version,
		Apps:              protectedAppNames(cfg),
		Severity:          sev,
		Event:             evName,
		Reason:            maskedReason,
		Country:           cleanCountry(country),
		ExpectedCountries: expected,
		GuardState:        guardStateStr(snap),
		ReactMS:           reactMS,
		Counters:          counters,
		LogTail:           maskedLogTail(t.logPath, telemetryLogTailLines),
		TS:                now.UTC().Format(time.RFC3339),
	}

	t.pruneLocked(now)
	t.appendBoundedLocked(ev)
	t.saveQueueLocked()
	t.mu.Unlock()

	t.FlushNow()
	return true
}

func (t *Telemetry) pruneLocked(now time.Time) {
	if len(t.queue) == 0 {
		return
	}
	cutoff := now.Add(-telemetryTTL)
	kept := t.queue[:0]
	for _, ev := range t.queue {
		ts, err := time.Parse(time.RFC3339, ev.TS)
		if err != nil || !ts.Before(cutoff) {
			kept = append(kept, ev)
		}
	}
	t.queue = kept
}

func (t *Telemetry) appendBoundedLocked(ev TelemetryEvent) {
	t.queue = append(t.queue, ev)
	for len(t.queue) > telemetryMaxQueue {
		// Drop the oldest non-critical event first; if all are critical, drop oldest.
		dropIdx := 0
		for i, item := range t.queue {
			if item.Severity != "critical" {
				dropIdx = i
				break
			}
		}
		t.queue = append(t.queue[:dropIdx], t.queue[dropIdx+1:]...)
	}
}

func (t *Telemetry) loadQueue() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.cloudURL == "" {
		return
	}
	b, err := os.ReadFile(t.queuePath)
	if err != nil {
		return
	}
	var items []TelemetryEvent
	if json.Unmarshal(b, &items) != nil || len(items) == 0 {
		return
	}
	t.queue = append(items, t.queue...)
	t.pruneLocked(t.nowFn())
	for len(t.queue) > telemetryMaxQueue {
		t.queue = t.queue[len(t.queue)-telemetryMaxQueue:]
	}
}

func (t *Telemetry) saveQueueLocked() {
	if t.queuePath == "" {
		return
	}
	if len(t.queue) == 0 {
		_ = os.Remove(t.queuePath)
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.queuePath), 0o755)
	b, err := json.Marshal(t.queue)
	if err != nil {
		return
	}
	tmp := t.queuePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, t.queuePath)
	}
}

// QueueLen returns the number of currently pending telemetry events (used in tests).
func (t *Telemetry) QueueLen() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.queue)
}

// FlushNow wakes the background sender loop to attempt immediate delivery.
func (t *Telemetry) FlushNow() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

var errTelemetryBadRequest = errors.New("telemetry rejected (400)")

// FlushOnce attempts to POST all queued events in a single batch.
func (t *Telemetry) FlushOnce(ctx context.Context) error {
	t.mu.Lock()
	if !t.enabled || t.cloudURL == "" {
		t.mu.Unlock()
		return nil
	}
	t.pruneLocked(t.nowFn())
	if len(t.queue) == 0 {
		t.saveQueueLocked()
		t.mu.Unlock()
		return nil
	}
	batch := append([]TelemetryEvent(nil), t.queue...)
	endpoint := t.cloudURL + "/telemetry"
	token := t.token
	clientFn := t.httpClient
	t.mu.Unlock()

	payload, err := json.Marshal(map[string]any{"events": batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-KirinsGate-Telemetry-Token", token)
	}
	resp, err := clientFn(15 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
		t.mu.Lock()
		n := len(batch)
		if n >= len(t.queue) {
			t.queue = nil
		} else {
			t.queue = append([]TelemetryEvent(nil), t.queue[n:]...)
		}
		t.saveQueueLocked()
		t.mu.Unlock()
		return nil
	case resp.StatusCode == http.StatusBadRequest:
		// Drop malformed batch so it cannot permanently block the queue.
		t.mu.Lock()
		n := len(batch)
		if n >= len(t.queue) {
			t.queue = nil
		} else {
			t.queue = append([]TelemetryEvent(nil), t.queue[n:]...)
		}
		t.saveQueueLocked()
		t.mu.Unlock()
		return errTelemetryBadRequest
	default:
		return fmt.Errorf("telemetry http %d", resp.StatusCode)
	}
}

// Run flushes queued telemetry events with exponential retry backoff until ctx ends.
func (t *Telemetry) Run(ctx context.Context) {
	t.loadQueue()
	if t.QueueLen() > 0 {
		t.FlushNow()
	}

	backoff := 15 * time.Second
	const maxBackoff = 2 * time.Minute
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()

	resetTimer := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		case <-timer.C:
		}
		if !t.Enabled() || t.QueueLen() == 0 {
			backoff = 15 * time.Second
			resetTimer(30 * time.Second)
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := t.FlushOnce(cctx)
		cancel()
		if err != nil {
			resetTimer(backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		} else {
			backoff = 15 * time.Second
			resetTimer(30 * time.Second)
		}
	}
}

// MaybeSendDailySummary queues one lightweight "daily_summary" event per UTC day
// when telemetry is enabled.
func (t *Telemetry) MaybeSendDailySummary(cfg *config.Config, snap guard.Snapshot) {
	if cfg != nil {
		t.Configure(cfg)
	}
	if !t.Enabled() {
		return
	}
	today := t.nowFn().UTC().Format("2006-01-02")
	if b, err := os.ReadFile(t.dayPath); err == nil && strings.TrimSpace(string(b)) == today {
		return
	}
	if t.Record(cfg, &snap, "info", "daily_summary", "daily diagnostic summary", snap.Country, 0) {
		_ = os.MkdirAll(filepath.Dir(t.dayPath), 0o755)
		_ = os.WriteFile(t.dayPath, []byte(today+"\n"), 0o644)
	}
}

// ---- Watchdog crash marker helpers ----

type watchdogCrashMarker struct {
	TS        string `json:"ts"`
	Err       string `json:"err"`
	HeldCount int    `json:"held"`
}

// RecordWatchdogCrash writes a small masked crash marker so the restarted daemon
// reports a critical `watchdog_restart` telemetry event once it starts up.
func RecordWatchdogCrash(errText string, heldCount int) {
	m := watchdogCrashMarker{
		TS:        time.Now().UTC().Format(time.RFC3339),
		Err:       Mask(strings.TrimSpace(errText)),
		HeldCount: heldCount,
	}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	p := WatchdogCrashPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

// ClearWatchdogCrash removes any pending watchdog crash marker without consuming it.
func ClearWatchdogCrash() {
	_ = os.Remove(WatchdogCrashPath())
}

// ConsumeWatchdogCrash reads and removes any pending watchdog crash marker.
func ConsumeWatchdogCrash() (errText string, heldCount int, ok bool) {
	p := WatchdogCrashPath()
	b, err := os.ReadFile(p)
	if err != nil {
		return "", 0, false
	}
	_ = os.Remove(p)
	var m watchdogCrashMarker
	if json.Unmarshal(b, &m) != nil {
		return "", 0, false
	}
	return m.Err, m.HeldCount, true
}

// EnqueueWatchdogTelemetry queues a watchdog_restart event directly to disk
// (used when the supervisor stops after repeated crashes and cannot restart a child).
func EnqueueWatchdogTelemetry(cfg *config.Config, version, errText string, heldCount int) {
	ClearWatchdogCrash()
	if cfg == nil || !cfg.Telemetry || cfg.Infra.EffectiveCloudURL() == "" {
		return
	}
	tl := NewTelemetry(version)
	tl.Configure(cfg)
	tl.loadQueue()
	reason := fmt.Sprintf("watchdog stopped after repeated crashes (held=%d): %s", heldCount, errText)
	if tl.Record(cfg, nil, "critical", "watchdog_restart", reason, "", 0) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = tl.FlushOnce(ctx)
		cancel()
	}
}
