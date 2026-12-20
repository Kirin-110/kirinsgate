package android

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
)

const (
	// DefaultIPCAddr is the loopback-only HTTP IPC address for the Android daemon.
	DefaultIPCAddr = "127.0.0.1:47835"

	panelInfoFilename      = "panel.json"
	hookEventMaxBytes      = 4096
	hookEventRateLimit     = 10
	hookEventRateWindow    = time.Minute
	hookEventDedupCooldown = 5 * time.Minute
)

// PanelInfo is persisted in <dataDir>/panel.json (mode 0600) so the Android Compose UI
// and CLI commands can authenticate against the local daemon.
type PanelInfo struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

// PanelInfoPath returns the path to panel.json inside dataDir.
func PanelInfoPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = app.Dir()
	}
	return filepath.Join(dataDir, panelInfoFilename)
}

// ReadPanelInfo reads panel.json from dataDir.
func ReadPanelInfo(dataDir string) (PanelInfo, error) {
	var p PanelInfo
	b, err := os.ReadFile(PanelInfoPath(dataDir))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

// CalibrateProbeResult captures a direct (without-VPN) IP/DNS/IPv6 probe for DNS calibration.
type CalibrateProbeResult struct {
	IP         string
	Country    string
	DNS        string
	DNSCountry string
	IPv6       string
	Err        error
}

// PackageState describes one protected Android package in GET /api/state.
type PackageState struct {
	Package   string `json:"package"`
	UID       int    `json:"uid"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Status    string `json:"status"`
	BlockedV4 bool   `json:"blocked_v4"`
	BlockedV6 bool   `json:"blocked_v6"`
}

// IPCServer exposes the Android root daemon's token-authenticated localhost HTTP API.
type IPCServer struct {
	G               *guard.Guard
	FW              *Firewall
	Procs           *Procs
	Telemetry       *app.Telemetry
	Stats           *app.Stats
	Version         string
	DataDir         string
	SharedPrefsPath string
	ListenAddr      string

	// Optional test override for calibrate_dns live probe.
	CalibrateProbe func(ctx context.Context, cfg *config.Config) CalibrateProbeResult

	mu             sync.RWMutex
	token          string
	addr           string
	flags          StealthFlags
	profile        *StealthProfile
	lastStealthKey string

	hookRateMu    sync.Mutex
	hookEventsAt  []time.Time
	hookDedupSeen map[string]time.Time
}

// Start binds strictly to 127.0.0.1, generates a 256-bit random token, writes panel.json
// with 0600 permissions, and serves until ctx is cancelled.
func (s *IPCServer) Start(ctx context.Context) error {
	if s.DataDir == "" {
		s.DataDir = app.Dir()
	}
	listenAddr := strings.TrimSpace(s.ListenAddr)
	if listenAddr == "" {
		listenAddr = DefaultIPCAddr
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("ipc listen address must bind strictly to 127.0.0.1, got %q", listenAddr)
	}

	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return err
	}

	tokBytes := make([]byte, 32) // 256-bit token
	if _, err := rand.Read(tokBytes); err != nil {
		_ = ln.Close()
		return err
	}
	tok := hex.EncodeToString(tokBytes)
	actualAddr := ln.Addr().String()

	s.mu.Lock()
	s.token = tok
	s.addr = actualAddr
	s.flags = LoadStealthFlags(s.DataDir)
	s.mu.Unlock()

	if err := os.MkdirAll(s.DataDir, 0o755); err != nil {
		_ = ln.Close()
		return err
	}
	infoBytes, _ := json.Marshal(PanelInfo{
		URL:   "http://" + actualAddr,
		Token: tok,
	})
	infoPath := PanelInfoPath(s.DataDir)
	if err := atomicWriteFile(infoPath, infoBytes, 0o600); err != nil {
		_ = ln.Close()
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/stealth-profile", s.handleStealthProfile)
	mux.HandleFunc("POST /api/hook-event", s.handleHookEvent)
	mux.HandleFunc("GET /api/state", s.handleState)
	mux.HandleFunc("POST /api/do", s.handleDo)

	srv := &http.Server{
		Handler:           s.middleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = os.Remove(infoPath)
		_ = srv.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound listener address (e.g. "127.0.0.1:47835").
func (s *IPCServer) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.addr
}

// Token returns the active 256-bit hex authentication token.
func (s *IPCServer) Token() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.token
}

// StealthProfile returns a copy of the latest synchronized StealthProfile, if any.
func (s *IPCServer) StealthProfile() *StealthProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.profile == nil {
		return nil
	}
	cp := *s.profile
	cp.ProtectedPackages = append([]string(nil), s.profile.ProtectedPackages...)
	return &cp
}

// UpdateStealthFromSnapshot builds and persists a fresh StealthProfile whenever the
// verified VPN exit country, stealth flags, or protected package list changes while OK.
func (s *IPCServer) UpdateStealthFromSnapshot(snap guard.Snapshot) {
	if snap.Status != guard.OK || snap.Paused() || snap.Country == "" || snap.Config == nil {
		return
	}
	cc := config.NormalizeCountryCode(snap.Country)
	if cc == "" {
		return
	}
	pkgs := PackagesForConfig(snap.Config)

	s.mu.Lock()
	flags := s.flags
	key := fmt.Sprintf("%s|%v|%s", cc, flags, strings.Join(pkgs, ","))
	if key == s.lastStealthKey && s.profile != nil {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	prof, ok := BuildStealthProfile(cc, flags, pkgs)
	if !ok {
		return
	}
	if err := WriteProfile(s.DataDir, s.SharedPrefsPath, prof); err != nil {
		app.Logf("stealth profile write failed: %v", err)
		return
	}

	s.mu.Lock()
	s.profile = &prof
	s.lastStealthKey = key
	s.mu.Unlock()
}

func (s *IPCServer) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		expectedAddr := s.addr
		expectedToken := s.token
		s.mu.RUnlock()

		if r.Host != expectedAddr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")

		if (r.Method == http.MethodGet && (r.URL.Path == "/api/health" || r.URL.Path == "/api/stealth-profile")) ||
			(r.Method == http.MethodPost && r.URL.Path == "/api/hook-event") {
			next.ServeHTTP(w, r)
			return
		}

		tok := extractBearerOrHeaderToken(r)
		if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(expectedToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func extractBearerOrHeaderToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
	}
	return strings.TrimSpace(r.Header.Get("X-KirinsGate-Token"))
}

func writeIPCJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *IPCServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": s.Version,
		"os":      "android",
	})
}

// handleStealthProfile serves the current read-only StealthProfile JSON on 127.0.0.1
// without requiring the admin token (Host header is strictly verified by middleware).
// Never exposes tokens, config, or raw IP addresses. Returns `{}` when no profile is ready yet.
func (s *IPCServer) handleStealthProfile(w http.ResponseWriter, _ *http.Request) {
	prof := s.StealthProfile()
	if prof == nil {
		writeIPCJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeIPCJSON(w, http.StatusOK, prof)
}

func guardStatusString(s guard.Snapshot) string {
	if s.Paused() {
		return "paused"
	}
	names := [...]string{"starting", "ok", "frozen", "blocked"}
	if int(s.Status) >= 0 && int(s.Status) < len(names) {
		return names[s.Status]
	}
	return "unknown"
}

func guardReasonString(r guard.Reason) string {
	switch r {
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
		return ""
	}
}

func (s *IPCServer) handleState(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	snap := s.G.Snapshot(now)
	cfg := snap.Config

	var v4Blocked, v6Blocked []int
	if s.FW != nil {
		v4Blocked, v6Blocked = s.FW.BlockedUIDs()
	} else {
		v4Blocked, v6Blocked = []int{}, []int{}
	}
	v4Set := make(map[int]bool, len(v4Blocked))
	for _, u := range v4Blocked {
		v4Set[u] = true
	}
	v6Set := make(map[int]bool, len(v6Blocked))
	for _, u := range v6Blocked {
		v6Set[u] = true
	}

	var pkgUIDs map[string]int
	if s.Procs != nil {
		pkgUIDs = s.Procs.Packages()
	}

	runningPkgs := map[string]bool{}
	for _, p := range snap.Running {
		if p.Name != "" {
			runningPkgs[strings.ToLower(p.Name)] = true
		}
		if p.Path != "" {
			runningPkgs[strings.ToLower(p.Path)] = true
		}
	}

	groupPkgs := GroupPackages(cfg)
	pkgStatus := map[string]string{}
	statusNames := [...]string{"starting", "ok", "frozen", "blocked"}
	for _, gr := range snap.Groups {
		st := "ok"
		if !snap.Paused() && int(gr.Status) >= 0 && int(gr.Status) < len(statusNames) {
			st = statusNames[gr.Status]
		} else if snap.Paused() {
			st = "paused"
		}
		for _, pkg := range groupPkgs[gr.Key] {
			pkgStatus[strings.ToLower(pkg)] = st
		}
	}

	protected := PackagesForConfig(cfg)
	pkgStates := make([]PackageState, 0, len(protected))
	for _, pkg := range protected {
		uid, canonical, installed := LookupPackageUID(pkgUIDs, pkg)
		displayPkg := pkg
		if canonical != "" {
			displayPkg = canonical
		}
		key := strings.ToLower(displayPkg)
		st := pkgStatus[key]
		if st == "" {
			st = guardStatusString(snap)
		}
		pkgStates = append(pkgStates, PackageState{
			Package:   displayPkg,
			UID:       uid,
			Installed: installed,
			Running:   runningPkgs[key],
			Status:    st,
			BlockedV4: installed && v4Set[uid],
			BlockedV6: installed && v6Set[uid],
		})
	}

	pausedUntil := ""
	if snap.Paused() {
		if snap.PausedUntil.Sub(now) > 24*time.Hour {
			pausedUntil = "forever"
		} else {
			pausedUntil = snap.PausedUntil.UTC().Format(time.RFC3339)
		}
	}

	// Sanitize infra: NEVER expose infra.telemetry_token over IPC.
	pubInfra := cfg.Infra.Clone()
	tokenSet := strings.TrimSpace(pubInfra.TelemetryToken) != ""
	pubInfra.TelemetryToken = ""

	s.mu.RLock()
	flags := s.flags
	var prof *StealthProfile
	if s.profile != nil {
		cp := *s.profile
		cp.ProtectedPackages = append([]string(nil), s.profile.ProtectedPackages...)
		prof = &cp
	}
	s.mu.RUnlock()

	statsObj := map[string]any{
		"session": snap.Counters,
	}
	if s.Stats != nil {
		statsObj["total"] = s.Stats.Total()
		statsObj["days"] = s.Stats.Last(14, now)
	}

	dnsBlocked := cfg.DNSBlockedCountries
	if dnsBlocked == nil {
		dnsBlocked = []string{}
	}

	writeIPCJSON(w, http.StatusOK, map[string]any{
		"os":              "android",
		"version":         s.Version,
		"status":          guardStatusString(snap),
		"reason":          guardReasonString(snap.Reason),
		"grace_left":      int(snap.GraceLeft.Seconds()),
		"paused":          snap.Paused(),
		"paused_until":    pausedUntil,
		"offline":         snap.Offline,
		"checking":        snap.Checking,
		"allowed_now":     snap.AllowedNow,
		"ip":              snap.IP,
		"country":         snap.Country,
		"ip6":             snap.IP6,
		"country6":        snap.Country6,
		"dns":             snap.DNS,
		"dns_country":     snap.DNSCountry,
		"dns_leak":        snap.DNSLeak,
		"net_id":          snap.NetID,
		"network":         snap.Network,
		"allow":           cfg.Allow,
		"apps":            nonNilSlice(cfg.Apps),
		"packages":        pkgStates,
		"firewall": map[string]any{
			"blocked_v4_uids": v4Blocked,
			"blocked_v6_uids": v6Blocked,
		},
		"stealth_profile": prof,
		"stealth_flags":   flags,
		"settings": map[string]any{
			"dns_check":                     cfg.DNSCheck,
			"dns_blocked_countries":         dnsBlocked,
			"home_country":                  cfg.HomeCountry,
			"default_dns_blocked_countries": config.DefaultDNSBlockedCountries,
			"check_ipv6":                    cfg.CheckIPv6,
			"close_apps":                    cfg.CloseApps,
			"freeze_on_network_change":      cfg.FreezeOnNetworkChange,
			"block_when_offline":            cfg.BlockWhenOffline,
			"grace":                         int(cfg.Grace.D().Seconds()),
			"check_interval":                int(cfg.CheckInterval.D().Seconds()),
			"telemetry":                     cfg.Telemetry,
			"canary":                        cfg.Canary,
		},
		"infra": map[string]any{
			"config":              pubInfra,
			"telemetry_token_set": tokenSet,
			"effective_cloud":     cfg.Infra.EffectiveCloudURL(),
			"effective_dns":       cfg.Infra.EffectiveDNSHost(),
		},
		"canary": map[string]any{
			"enabled": cfg.Canary,
			"frozen":  snap.CanaryFrozen,
		},
		"stats": statsObj,
	})
}

type doRequest struct {
	Op        string        `json:"op"`
	Minutes   int           `json:"minutes"`
	Value     string        `json:"value"`
	Package   string        `json:"package"`
	Packages  []string      `json:"packages"`
	Countries []string      `json:"countries"`
	Flags     *StealthFlags `json:"flags"`
	Hook      string        `json:"hook"`
	SDKInt    int           `json:"sdk_int"`
	Error     string        `json:"error"`
	Severity  string        `json:"severity"`
}

func (s *IPCServer) handleDo(w http.ResponseWriter, r *http.Request) {
	var req doRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	res, err := s.execAction(r.Context(), req)
	if err != nil {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if res != nil {
		writeIPCJSON(w, http.StatusOK, res)
		return
	}
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *IPCServer) execAction(ctx context.Context, req doRequest) (map[string]any, error) {
	now := time.Now()
	switch req.Op {
	case "pause":
		d := time.Duration(req.Minutes) * time.Minute
		if req.Minutes <= 0 {
			d = guard.Forever
		}
		s.G.Pause(now, d)
		return nil, nil

	case "unpause":
		s.G.Unpause(now)
		return nil, nil

	case "allow_current_ip":
		if v := strings.TrimSpace(req.Value); v != "" {
			if _, err := config.ParseIPOrNet(v); err != nil {
				return nil, err
			}
			s.G.Update(now, func(c *config.Config) { c.Allow.AddIP(v) })
			return map[string]any{"ok": true, "allowed": v}, nil
		}
		if !s.G.AllowCurrentIP(now) {
			return nil, errors.New("no public IP yet or already allowed")
		}
		return map[string]any{"ok": true}, nil

	case "allow_current_country":
		if v := strings.TrimSpace(req.Value); v != "" {
			cc := config.NormalizeCountryCode(v)
			if cc == "" {
				return nil, fmt.Errorf("invalid 2-letter country code: %q", v)
			}
			s.G.Update(now, func(c *config.Config) { c.Allow.AddCountry(cc) })
			return map[string]any{"ok": true, "allowed": cc}, nil
		}
		if !s.G.AllowCurrentCountry(now) {
			return nil, errors.New("no country detected yet or already allowed")
		}
		return map[string]any{"ok": true}, nil

	case "check_now":
		s.G.CheckNow(now)
		return nil, nil

	case "set_packages":
		cleaned, err := sanitizeAppEntries(req.Packages)
		if err != nil {
			return nil, err
		}
		s.G.Update(now, func(c *config.Config) {
			c.Apps = cleaned
		})
		s.UpdateStealthFromSnapshot(s.G.Snapshot(time.Now()))
		return map[string]any{"ok": true, "apps": cleaned}, nil

	case "toggle_package":
		target := strings.TrimSpace(req.Package)
		if target == "" {
			target = strings.TrimSpace(req.Value)
		}
		if target == "" {
			return nil, errors.New("package is required")
		}
		if IsBlockedSystemPackage(target) {
			return nil, fmt.Errorf("system package %q cannot be protected", target)
		}
		lower := strings.ToLower(target)
		if len(PackagesForPreset(lower)) == 0 && !IsPackageName(target) {
			return nil, fmt.Errorf("invalid preset or Android package name: %q", target)
		}
		var enabled bool
		s.G.Update(now, func(c *config.Config) {
			idx := -1
			for i, a := range c.Apps {
				if strings.EqualFold(a, lower) {
					idx = i
					break
				}
			}
			if idx >= 0 {
				c.Apps = slices.Delete(c.Apps, idx, idx+1)
				enabled = false
			} else {
				c.Apps = append(c.Apps, lower)
				enabled = true
			}
		})
		s.UpdateStealthFromSnapshot(s.G.Snapshot(time.Now()))
		return map[string]any{"ok": true, "package": lower, "enabled": enabled}, nil

	case "set_dns_check":
		v := strings.TrimSpace(req.Value)
		if !slices.Contains([]string{"off", "warn", "block", "strict"}, v) {
			return nil, fmt.Errorf("invalid dns_check %q (expected off, warn, block, strict)", v)
		}
		s.G.Update(now, func(c *config.Config) { c.DNSCheck = v })
		return nil, nil

	case "set_dns_blocked_countries":
		codes, err := parseCountryCodeList(req.Countries, req.Value)
		if err != nil {
			return nil, err
		}
		s.G.Update(now, func(c *config.Config) { c.DNSBlockedCountries = codes })
		return map[string]any{"ok": true, "dns_blocked_countries": codes}, nil

	case "reset_dns_blocked_countries":
		def := append([]string(nil), config.DefaultDNSBlockedCountries...)
		s.G.Update(now, func(c *config.Config) {
			c.DNSBlockedCountries = append([]string(nil), def...)
		})
		return map[string]any{"ok": true, "dns_blocked_countries": def}, nil

	case "set_home_country":
		v := strings.TrimSpace(req.Value)
		if v != "" {
			cc := config.NormalizeCountryCode(v)
			if cc == "" {
				return nil, fmt.Errorf("invalid 2-letter country code: %q", v)
			}
			v = cc
		}
		s.G.Update(now, func(c *config.Config) { c.HomeCountry = v })
		return map[string]any{"ok": true, "home_country": v}, nil

	case "calibrate_dns":
		return s.calibrateDNS(ctx), nil

	case "set_stealth_flags":
		if req.Flags == nil {
			return nil, errors.New("flags object is required")
		}
		flags := *req.Flags
		if err := SaveStealthFlags(s.DataDir, flags); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.flags = flags
		s.lastStealthKey = ""
		s.mu.Unlock()
		s.UpdateStealthFromSnapshot(s.G.Snapshot(time.Now()))
		return map[string]any{"ok": true, "stealth_flags": flags}, nil

	case "report_hook_failure":
		recorded, err := s.recordHookFailure(now, req.Package, req.Hook, req.SDKInt, req.Error, req.Severity)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "recorded": recorded}, nil

	default:
		return nil, fmt.Errorf("unknown op %q", req.Op)
	}
}

func sanitizeAppEntries(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if IsBlockedSystemPackage(s) {
			return nil, fmt.Errorf("system package %q cannot be protected", s)
		}
		lower := strings.ToLower(s)
		if len(PackagesForPreset(lower)) == 0 && !IsPackageName(s) {
			return nil, fmt.Errorf("invalid preset or Android package name: %q", s)
		}
		if !seen[lower] {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	return out, nil
}

func parseCountryCodeList(list []string, raw string) ([]string, error) {
	var tokens []string
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
		})
	}
	if list != nil {
		for _, item := range list {
			tokens = append(tokens, split(item)...)
		}
	} else {
		tokens = split(raw)
	}
	out := make([]string, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		cc := config.NormalizeCountryCode(tok)
		if cc == "" {
			return nil, fmt.Errorf("invalid country code: %q", tok)
		}
		if !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	return out, nil
}

func defaultAndroidCalibrateProbe(ctx context.Context, cfg *config.Config) CalibrateProbeResult {
	geo := netwatch.NewGeo()
	geo.SetServices(cfg.Infra.EffectiveGeoServices())

	var res CalibrateProbeResult
	var v6 netwatch.IPResult
	var err6 error = netwatch.ErrOffline
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		var v4 netwatch.IPResult
		v4, res.Err = netwatch.PublicIP(ctx, cfg.EffectiveIPServices(), 6*time.Second, false, 1)
		res.IP = v4.IP
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		res.DNS = netwatch.DNSResolverHost(dctx, cfg.Infra.EffectiveDNSHost())
		cancel()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		v6, err6 = netwatch.PublicIP(ctx, cfg.EffectiveIPv6Services(), 4*time.Second, true, 1)
	}()
	wg.Wait()

	if res.Err == nil && res.IP != "" {
		res.Country = geo.Country(ctx, res.IP, 5*time.Second)
	}
	if res.DNS != "" {
		res.DNSCountry = geo.Country(ctx, res.DNS, 5*time.Second)
	}
	if err6 == nil && v6.IP != "" {
		res.IPv6 = v6.IP
	}
	return res
}

func (s *IPCServer) calibrateDNS(ctx context.Context) map[string]any {
	cfg := s.G.Snapshot(time.Now()).Config
	probeFn := s.CalibrateProbe
	if probeFn == nil {
		probeFn = defaultAndroidCalibrateProbe
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := probeFn(pctx, cfg)
	if res.Err != nil || strings.TrimSpace(res.IP) == "" {
		return map[string]any{
			"ok":    false,
			"error": "no_internet",
		}
	}

	cc := config.NormalizeCountryCode(res.Country)
	dnsCC := config.NormalizeCountryCode(res.DNSCountry)
	ipv6Detected := strings.TrimSpace(res.IPv6) != ""

	allow := cfg.EffectiveAllow()
	if !allow.IsEmpty() && allow.Matches(res.IP, cc) {
		msg := "VPN still appears to be on. Turn off VPN and try again."
		if cc != "" {
			msg = "VPN still appears to be on (country " + cc + "). Turn off VPN and try again."
		}
		return map[string]any{
			"ok":               false,
			"vpn_still_on":     true,
			"detected_country": cc,
			"dns_country":      dnsCC,
			"ipv6_detected":    ipv6Detected,
			"message":          msg,
		}
	}

	if cc == "" {
		return map[string]any{
			"ok":            false,
			"error":         "geo_failed",
			"dns_country":   dnsCC,
			"ipv6_detected": ipv6Detected,
		}
	}

	var outHome, outDNSCheck string
	var outBlocked []string
	s.G.Update(time.Now(), func(c *config.Config) {
		c.HomeCountry = cc
		if len(c.DNSBlockedCountries) == 0 {
			c.DNSBlockedCountries = append([]string(nil), config.DefaultDNSBlockedCountries...)
		}
		eff := c.EffectiveAllow()
		dnsAllowed := slices.Contains(eff.Countries, dnsCC) || (res.DNS != "" && eff.Matches(res.DNS, dnsCC))
		if dnsCC != "" && dnsCC != cc && !dnsAllowed && !slices.Contains(c.DNSBlockedCountries, dnsCC) {
			c.DNSBlockedCountries = append(c.DNSBlockedCountries, dnsCC)
		}
		if c.DNSCheck == "off" {
			c.DNSCheck = "warn"
		}
		outHome = c.HomeCountry
		outDNSCheck = c.DNSCheck
		outBlocked = nonNilSlice(c.DNSBlockedCountries)
	})
	return map[string]any{
		"ok":                    true,
		"home_country":          outHome,
		"dns_country":           dnsCC,
		"dns_check":             outDNSCheck,
		"dns_blocked_countries": outBlocked,
		"ipv6_detected":         ipv6Detected,
	}
}

func (s *IPCServer) recordHookFailure(now time.Time, rawPkg, rawHook string, sdkInt int, rawErr, rawSev string) (bool, error) {
	pkg := strings.TrimSpace(rawPkg)
	hook := strings.TrimSpace(rawHook)
	errMsg := strings.TrimSpace(rawErr)
	if hook == "" || len(hook) > 128 || !isSafeHookName(hook) {
		return false, errors.New("valid hook name is required")
	}
	if pkg != "" && (len(pkg) > 128 || !IsPackageName(pkg) || IsBlockedSystemPackage(pkg)) {
		return false, fmt.Errorf("invalid package name: %q", pkg)
	}
	if sdkInt < 0 || sdkInt > 100 {
		return false, errors.New("sdk_int out of range")
	}
	if len(errMsg) > 200 {
		errMsg = errMsg[:200]
	}
	sev := "warn"
	if strings.EqualFold(strings.TrimSpace(rawSev), "critical") {
		sev = "critical"
	}
	reason := fmt.Sprintf("pkg=%s hook=%s sdk=%d", pkg, hook, sdkInt)
	if errMsg != "" {
		reason += " err=" + errMsg
	}
	app.Logf("lsposed hook_failed [%s]: %s", sev, app.Mask(reason))
	recorded := false
	if s.Telemetry != nil {
		snap := s.G.Snapshot(now)
		recorded = s.Telemetry.Record(snap.Config, &snap, sev, "hook_failed", reason, snap.Country, 0)
	}
	return recorded, nil
}

func isSafeHookName(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == ':' || r == '$' || r == '/':
		default:
			return false
		}
	}
	return true
}

type hookEventRequest struct {
	Package  string `json:"package"`
	Hook     string `json:"hook"`
	SDKInt   int    `json:"sdk_int"`
	Error    string `json:"error"`
	Severity string `json:"severity"`
}

// handleHookEvent accepts unauthenticated, strictly rate-limited and validated
// hook_failed diagnostic reports on 127.0.0.1 so scoped LSPosed hooks inside protected
// apps can report Android 16/17 API mismatches without accessing the admin token in /data/adb/.
func (s *IPCServer) handleHookEvent(w http.ResponseWriter, r *http.Request) {
	var req hookEventRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, hookEventMaxBytes)).Decode(&req); err != nil {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	pkg := strings.TrimSpace(req.Package)
	hook := strings.TrimSpace(req.Hook)
	if pkg == "" || !IsPackageName(pkg) || IsBlockedSystemPackage(pkg) || len(pkg) > 128 {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "valid package name is required"})
		return
	}
	if hook == "" || len(hook) > 128 || !isSafeHookName(hook) {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "valid hook name is required"})
		return
	}

	now := time.Now()
	allowed, deduped := s.allowHookEvent(now, pkg+"|"+hook)
	if !allowed {
		writeIPCJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "rate limit exceeded"})
		return
	}
	if deduped {
		writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true, "recorded": false, "deduped": true})
		return
	}

	recorded, err := s.recordHookFailure(now, pkg, hook, req.SDKInt, req.Error, req.Severity)
	if err != nil {
		writeIPCJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true, "recorded": recorded})
}

func (s *IPCServer) allowHookEvent(now time.Time, dedupKey string) (allowed bool, deduped bool) {
	s.hookRateMu.Lock()
	defer s.hookRateMu.Unlock()

	if s.hookDedupSeen == nil {
		s.hookDedupSeen = map[string]time.Time{}
	}
	cutoff := now.Add(-hookEventRateWindow)
	kept := s.hookEventsAt[:0]
	for _, ts := range s.hookEventsAt {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	s.hookEventsAt = kept
	if len(s.hookEventsAt) >= hookEventRateLimit {
		return false, false
	}
	if prev, ok := s.hookDedupSeen[dedupKey]; ok && now.Sub(prev) < hookEventDedupCooldown {
		return true, true
	}
	s.hookEventsAt = append(s.hookEventsAt, now)
	s.hookDedupSeen[dedupKey] = now
	// Prune dedup map if large.
	if len(s.hookDedupSeen) > 256 {
		for k, ts := range s.hookDedupSeen {
			if now.Sub(ts) >= hookEventDedupCooldown {
				delete(s.hookDedupSeen, k)
			}
		}
	}
	return true, false
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}

// ParsePauseDuration parses CLI pause arguments such as "15m", "1h", "30", or "forever".
// Returns minutes (0 means forever).
func ParsePauseDuration(raw string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 15, nil
	}
	if s == "forever" || s == "inf" || s == "0" {
		return 0, nil
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid pause duration %q (example: 15m, 1h, forever)", raw)
	}
	mins := int((d + time.Minute - 1) / time.Minute)
	if mins < 1 {
		mins = 1
	}
	return mins, nil
}
