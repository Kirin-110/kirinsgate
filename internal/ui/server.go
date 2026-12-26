package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/procs"
	"github.com/Kirin-110/kirinsgate/internal/tzcheck"
)

//go:embed panel
var panelFiles embed.FS

// Server is the local API behind the Kirins;Gate panel. It listens on 127.0.0.1 only,
// and every request needs the random token from panel.json (readable by the user
// only), so neither another site in a browser nor another user can reach it.
type Server struct {
	G       *guard.Guard
	Stats   *app.Stats
	Speed   *app.SpeedTracker
	Version string
	// Optional hooks the tray provides.
	UpdateAvailable func() string
	UpdateInfo      func() UpdateInfo
	InstallUpdate   func()
	OpenPanel       func(page string)
	// Optional hook overriding the live probe used by calibrate_dns (for tests).
	CalibrateProbe func(ctx context.Context, cfg *config.Config) CalibrateProbeResult

	news *whatsNew

	tgWaiting bool // a link was opened in Telegram, waiting for the user to press Start

	leakMu      sync.Mutex
	leakRunning bool
	leakReport  *app.LeakReport
	repReport   *app.IPReputation
	first       *onboarding

	panelMu    sync.Mutex
	token      string
	addr       string
	stopCancel context.CancelFunc
	done       chan struct{}
	extPort    string
}

const cookieName = "kirinsgate"

// OnboardingPending: a fresh install that hasn't been through the first setup.
func (s *Server) OnboardingPending() bool { return s.first != nil && s.first.isPending() }

// PanelInfo is what `kirinsgate panel` reads to find the server.
type PanelInfo struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	PID   int    `json:"pid,omitempty"`
}

func panelInfoPath() string { return filepath.Join(app.Dir(), "panel.json") }

// ReadPanelInfo returns the address of the running Kirins;Gate's panel.
func ReadPanelInfo() (PanelInfo, error) {
	var p PanelInfo
	b, err := os.ReadFile(panelInfoPath())
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func writePanelInfo(info PanelInfo) error {
	path := panelInfoPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "panel.json.tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func removePanelInfoIfOwned(token string) {
	if token == "" {
		return
	}
	cur, err := ReadPanelInfo()
	if err != nil {
		return
	}
	if subtle.ConstantTimeCompare([]byte(cur.Token), []byte(token)) != 1 {
		return
	}
	_ = os.Remove(panelInfoPath())
}

func (s *Server) panelInfo() (PanelInfo, bool) {
	s.panelMu.Lock()
	addr, token := s.addr, s.token
	s.panelMu.Unlock()
	if addr == "" || token == "" {
		return PanelInfo{}, false
	}
	return PanelInfo{
		URL:   "http://" + addr + "/",
		Token: token,
		PID:   os.Getpid(),
	}, true
}

// EnsurePanelInfo verifies panel.json on disk matches this running Server and
// atomically rewrites it if missing, unreadable, or stale.
func (s *Server) EnsurePanelInfo() error {
	want, ok := s.panelInfo()
	if !ok {
		return nil
	}
	if cur, err := ReadPanelInfo(); err == nil && cur.URL == want.URL && cur.Token == want.Token {
		return nil
	}
	return writePanelInfo(want)
}

// PanelURL returns the authenticated panel URL directly from memory (with an
// optional safe page fragment), or "" if the server is not started.
func (s *Server) PanelURL(page string) string {
	info, ok := s.panelInfo()
	if !ok {
		return ""
	}
	u := info.URL + "?t=" + info.Token
	if page != "" && !strings.ContainsAny(page, "?#&/") {
		u += "#" + page
	}
	return u
}

// Shutdown closes the panel HTTP server and removes panel.json only if it still
// belongs to this instance, blocking until cleanup completes.
func (s *Server) Shutdown() {
	s.panelMu.Lock()
	stop := s.stopCancel
	done := s.done
	s.panelMu.Unlock()
	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

// Start listens on a random local port and serves until ctx ends or Shutdown is called.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		_ = ln.Close()
		return err
	}
	token := hex.EncodeToString(b)
	addr := ln.Addr().String()
	info := PanelInfo{URL: "http://" + addr + "/", Token: token, PID: os.Getpid()}
	if err := writePanelInfo(info); err != nil {
		_ = ln.Close()
		return err
	}

	srvCtx, stopCancel := context.WithCancel(ctx)
	done := make(chan struct{})

	s.panelMu.Lock()
	s.token = token
	s.addr = addr
	s.stopCancel = stopCancel
	s.done = done
	s.panelMu.Unlock()

	s.news = newWhatsNew(s.Version)
	s.first = newOnboarding()

	mux := http.NewServeMux()
	static, _ := fs.Sub(panelFiles, "panel")
	mux.Handle("GET /", http.FileServer(http.FS(static)))
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("GET /api/countries", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, countryList()) })
	mux.HandleFunc("POST /api/do", s.do)
	mux.HandleFunc("POST /api/calibrate-dns", s.calibrateDNSHandler)

	srv := &http.Server{Handler: s.guardRequest(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		defer close(done)
		<-srvCtx.Done()
		removePanelInfoIfOwned(token)
		_ = srv.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// guardRequest checks the Host (against DNS rebinding), the token, and for
// POSTs the Origin (against cross-site requests).
func (s *Server) guardRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && s.tokenOK(t) {
			// First open: trade the token in the URL for a cookie and drop it from the address.
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !s.tokenOK(c.Value) {
			http.Error(w, "Откройте панель из меню Kirins;Gate. Open the panel from the Kirins;Gate menu.", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Origin") != "http://"+s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- state ----

type countryJSON struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Flag string `json:"flag"`
}

func countryOf(cc string) *countryJSON {
	if cc == "" {
		return nil
	}
	return &countryJSON{Code: cc, Name: CountryName(cc), Flag: Flag(cc)}
}

type ruleJSON struct {
	IPs       []string      `json:"ips"`
	Countries []countryJSON `json:"countries"`
}

func ruleOf(a config.Allow) ruleJSON {
	r := ruleJSON{IPs: append([]string{}, a.IPs...), Countries: []countryJSON{}}
	for _, cc := range a.Countries {
		r.Countries = append(r.Countries, *countryOf(cc))
	}
	return r
}

type appJSON struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Custom  bool      `json:"custom"`
	CLI     bool      `json:"cli,omitempty"`
	Browser bool      `json:"browser"`
	Match   []string  `json:"match,omitempty"`
	Enabled bool      `json:"enabled"`
	Running bool      `json:"running"`
	Status  string    `json:"status"`
	Rule    *ruleJSON `json:"rule"`
}

func panelStatus(s guard.Snapshot) string {
	if s.Paused() {
		return "paused"
	}
	return [...]string{"starting", "ok", "frozen", "blocked"}[s.Status]
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	snap := s.G.Snapshot(now)
	cfg := snap.Config
	running := map[string]bool{}
	for _, p := range snap.Running {
		running[p.AppID] = true
	}
	groupStatus := map[string]string{}
	for _, gr := range snap.Groups {
		st := [...]string{"starting", "ok", "frozen", "blocked"}[gr.Status]
		for _, a := range gr.Apps {
			groupStatus[a] = st
		}
	}
	var apps []appJSON
	for _, p := range procs.Presets {
		a := appJSON{ID: p.ID, Name: p.Name, CLI: p.CLI, Browser: p.Browser, Enabled: slices.Contains(cfg.Apps, p.ID), Running: running[p.ID], Status: groupStatus[p.Name]}
		if r, ok := cfg.AppRules[p.ID]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	for _, c := range cfg.CustomApps {
		id := strings.ToLower(c.Name)
		a := appJSON{ID: id, Name: c.Name, Custom: true, Match: c.Match, Enabled: true, Running: running[id], Status: groupStatus[c.Name]}
		if r, ok := cfg.AppRules[id]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	var hist []map[string]string
	for i := len(snap.History) - 1; i >= 0; i-- {
		e := snap.History[i]
		line := EventLine(e)
		hist = append(hist, map[string]string{"time": e.At.Local().Format("15:04:05"), "date": e.At.Local().Format("02.01"),
			"text": strings.TrimSpace(line[strings.Index(line, " ")+1:]), "kind": eventKind(e.Kind)})
	}
	var trusted []map[string]any
	for _, n := range cfg.TrustedNetworks {
		trusted = append(trusted, map[string]any{"name": n.Name, "id": n.ID, "current": n.ID == snap.NetID})
	}
	update := ""
	if s.UpdateAvailable != nil {
		update = s.UpdateAvailable()
	}
	var upd UpdateInfo
	if s.UpdateInfo != nil {
		upd = s.UpdateInfo()
	}
	newsVer, newsNotes := s.news.get()
	pausedUntil := ""
	if snap.Paused() {
		if snap.PausedUntil.Sub(now) > 24*time.Hour {
			pausedUntil = "forever"
		} else {
			pausedUntil = snap.PausedUntil.Format("15:04")
		}
	}
	var tz *tzcheck.Status
	if cfg.CheckTimezone && snap.Country != "" {
		z := tzcheck.Check(snap.Country)
		tz = &z
	}
	var speedPts []app.SpeedPoint
	if s.Speed != nil {
		speedPts, _ = s.Speed.Snapshot()
	}
	profilesJSON := map[string]ruleJSON{}
	for name, al := range cfg.RuleProfiles {
		profilesJSON[name] = ruleOf(al)
	}
	s.leakMu.Lock()
	rep := s.repReport
	s.leakMu.Unlock()

	pubInfra := cfg.Infra.Clone()
	pubInfra.TelemetryToken = ""

	writeJSON(w, map[string]any{
		"lang": Lang, "goos": runtime.GOOS, "version": s.Version, "studioUrl": app.StudioURL, "extPort": s.extPort,
		"status": panelStatus(snap), "statusText": StatusLine(snap), "reason": reasonKey(snap.Reason), "reasonText": reasonText(snap.Reason, snap.Others),
		"graceLeft": int(snap.GraceLeft.Seconds()), "paused": snap.Paused(), "pausedUntil": pausedUntil,
		"ip": snap.IP, "country": countryOf(snap.Country), "ip6": snap.IP6, "country6": countryOf(snap.Country6),
		"others": snap.Others, "offline": snap.Offline, "allowedNow": snap.AllowedNow,
		"dns": snap.DNS, "dnsCountry": countryOf(snap.DNSCountry), "dnsLeak": snap.DNSLeak,
		"timezone": tz, "speed": speedPts, "reputation": rep,
		"netId": snap.NetID, "network": snap.Network, "trusted": trusted,
		"apps": apps, "favorites": cfg.Favorites,
		"allow": ruleOf(cfg.Allow), "activeProfile": cfg.ActiveProfile, "ruleProfiles": profilesJSON,
		"settings": map[string]any{
			"grace": int(cfg.Grace.D().Seconds()), "close_timeout": int(cfg.CloseTimeout.D().Seconds()),
			"check_interval": int(cfg.CheckInterval.D().Seconds()), "min_agree": cfg.MinAgree,
			"freeze_on_network_change": cfg.FreezeOnNetworkChange, "freeze_on_sleep": cfg.FreezeOnSleep,
			"block_when_offline": cfg.BlockWhenOffline, "close_apps": cfg.CloseApps,
			"check_ipv6": cfg.CheckIPv6, "dns_check": cfg.DNSCheck,
			"dns_blocked_countries":         nonNilStrings(cfg.DNSBlockedCountries),
			"home_country":                  cfg.HomeCountry,
			"default_dns_blocked_countries": config.DefaultDNSBlockedCountries,
			"flush_dns_on_change":           cfg.FlushDNSOnChange, "check_ai_routes": cfg.CheckAIRoutes,
			"check_timezone": cfg.CheckTimezone, "notifications": cfg.Notifications,
			"menubar": cfg.MenuBar, "theme": cfg.Theme,
			"update_check": cfg.UpdateCheck, "auto_update": cfg.AutoUpdate, "auto_update_hour": cfg.AutoUpdateHour,
			"language": cfg.Language, "usage_ping": cfg.UsagePing,
			"remote_control": cfg.RemoteControl, "ip_reputation_watch": cfg.IPReputationWatch,
			"telemetry": cfg.Telemetry, "canary": cfg.Canary,
		},
		"infra": map[string]any{
			"config":              pubInfra,
			"telemetry_token_set": cfg.Infra.TelemetryToken != "",
			"effective_cloud":     cfg.Infra.EffectiveCloudURL(),
			"effective_update":    cfg.Infra.EffectiveUpdateURL(),
			"effective_dns":       cfg.Infra.EffectiveDNSHost(),
			"effective_stun":      cfg.Infra.EffectiveSTUNServers(),
			"effective_ip":        cfg.EffectiveIPServices(),
			"effective_ip6":       cfg.EffectiveIPv6Services(),
		},
		"autostart":  app.AutostartEnabled(),
		"stats":      map[string]any{"days": s.Stats.Last(14, now), "total": s.Stats.Total(), "session": snap.Counters},
		"history":    hist,
		"update":     update,
		"updateInfo": upd,
		"whatsNew":   map[string]any{"version": newsVer, "notes": newsNotes},
		"notes":      CurrentNotes(s.Version),
		"onboarding": map[string]any{"pending": s.first.isPending(), "suggest": s.first.suggest(cfg)},
		"usagePing":  cfg.UsagePing,
		"leaks":      s.leaks(),
		"telegram":   map[string]any{"linked": app.TG.IsLinked(), "waiting": s.waitingTG(), "configured": cfg.Infra.EffectiveCloudURL() != ""},
		"paths":      map[string]string{"config": app.ConfigPath(), "log": app.LogPath()},
	})
}

// watchTG asks the service every few seconds whether the user pressed Start in the bot.
func (s *Server) watchTG() {
	s.leakMu.Lock()
	if s.tgWaiting {
		s.leakMu.Unlock()
		return
	}
	s.tgWaiting = true
	s.leakMu.Unlock()
	go func() {
		defer func() {
			s.leakMu.Lock()
			s.tgWaiting = false
			s.leakMu.Unlock()
		}()
		for i := 0; i < 60; i++ { // 3 minutes
			time.Sleep(3 * time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			linked := app.TG.Refresh(ctx)
			cancel()
			if linked {
				app.TG.Send(T("tg.hello"))
				return
			}
		}
	}()
}

func (s *Server) waitingTG() bool {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	return s.tgWaiting
}

// checkLeaks runs the deep check in the background; the panel polls the state.
func (s *Server) checkLeaks(cfg *config.Config) {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	if s.leakRunning {
		return
	}
	s.leakRunning = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		r := app.CheckLeaks(ctx, cfg)
		s.leakMu.Lock()
		s.leakRunning, s.leakReport = false, &r
		s.leakMu.Unlock()
	}()
}

func (s *Server) leaks() map[string]any {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	return map[string]any{"running": s.leakRunning, "report": s.leakReport}
}

func reasonKey(r guard.Reason) string {
	return [...]string{"", "net", "ip", "offline", "v6", "unconf", "dns"}[r]
}

func eventKind(k guard.EventKind) string {
	switch k {
	case guard.EvFrozen, guard.EvDNSLeak:
		return "warn"
	case guard.EvBlocked, guard.EvKilledNew, guard.EvOffline:
		return "bad"
	case guard.EvResumed, guard.EvUnblocked, guard.EvAutoAllowed, guard.EvAllowedIP, guard.EvAllowedCountry, guard.EvTrusted, guard.EvOnline:
		return "good"
	}
	return "info"
}

// ---- actions ----

type action struct {
	Op        string          `json:"op"`
	Value     string          `json:"value"`
	App       string          `json:"app"`
	Minutes   int             `json:"minutes"`
	IPs       []string        `json:"ips"`
	Countries []string        `json:"countries"`
	Settings  json.RawMessage `json:"settings"`
}

func (s *Server) do(w http.ResponseWriter, r *http.Request) {
	var a action
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&a); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if a.Op == "calibrate_dns" {
		writeJSON(w, s.calibrateDNS(r.Context()))
		return
	}
	if err := s.apply(a); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) calibrateDNSHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.calibrateDNS(r.Context()))
}

func (s *Server) apply(a action) error {
	now := time.Now()
	g := s.G
	switch a.Op {
	case "allow_current_ip":
		g.AllowCurrentIP(now)
	case "allow_current_country":
		g.AllowCurrentCountry(now)
	case "add_ip", "remove_ip", "add_country", "remove_country":
		return s.editAllow(now, a)
	case "toggle_app":
		g.ToggleApp(now, a.App)
		s.first.changed()
	case "set_rule":
		return s.setRule(now, a)
	case "remove_rule":
		g.Update(now, func(c *config.Config) { delete(c.AppRules, a.App) })
	case "remove_custom":
		g.Update(now, func(c *config.Config) {
			c.CustomApps = slices.DeleteFunc(c.CustomApps, func(x config.CustomApp) bool { return strings.ToLower(x.Name) == a.App })
			delete(c.AppRules, a.App)
		})
	case "add_custom":
		name := strings.TrimSpace(a.Value)
		var match []string
		for _, m := range a.IPs { // reused field: the match patterns
			if m = strings.TrimSpace(m); m != "" {
				match = append(match, m)
			}
		}
		if name == "" || len(match) == 0 {
			return errors.New(T("panel.err.custom"))
		}
		g.Update(now, func(c *config.Config) {
			c.CustomApps = append(c.CustomApps, config.CustomApp{Name: name, Match: match})
		})
	case "trust_network":
		if !g.TrustCurrentNetwork(now, a.Value) {
			return errors.New(T("panel.err.trust"))
		}
	case "untrust_network":
		g.Update(now, func(c *config.Config) {
			c.TrustedNetworks = slices.DeleteFunc(c.TrustedNetworks, func(n config.TrustedNetwork) bool { return n.ID == a.Value })
		})
	case "rename_network":
		g.Update(now, func(c *config.Config) {
			for i := range c.TrustedNetworks {
				if c.TrustedNetworks[i].ID == a.App && strings.TrimSpace(a.Value) != "" {
					c.TrustedNetworks[i].Name = strings.TrimSpace(a.Value)
				}
			}
		})
	case "pause":
		d := time.Duration(a.Minutes) * time.Minute
		if a.Minutes <= 0 {
			d = guard.Forever
		}
		g.Pause(now, d)
	case "unpause":
		g.Unpause(now)
	case "check_now":
		g.CheckNow(now)
	case "close_now":
		g.CloseAppsNow(now)
	case "toggle_favorite":
		g.ToggleFavorite(now, a.App)
	case "switch_profile":
		if !g.SwitchProfile(now, a.Value) {
			return errors.New("unknown profile")
		}
	case "save_profile":
		name := strings.TrimSpace(a.Value)
		if name == "" {
			return errors.New("profile name required")
		}
		al := config.Allow{}
		for _, ip := range a.IPs {
			if _, err := config.ParseIPOrNet(ip); err != nil {
				return err
			}
			al.AddIP(ip)
		}
		for _, cc := range a.Countries {
			al.AddCountry(cc)
		}
		if al.IsEmpty() {
			al = g.Snapshot(now).Config.Allow
		}
		g.Update(now, func(c *config.Config) {
			if c.RuleProfiles == nil {
				c.RuleProfiles = map[string]config.Allow{}
			}
			c.RuleProfiles[name] = al
		})
	case "delete_profile":
		g.Update(now, func(c *config.Config) {
			delete(c.RuleProfiles, a.Value)
			if c.ActiveProfile == a.Value {
				c.ActiveProfile = ""
			}
		})
	case "save_infra":
		var in config.Infra
		if err := json.Unmarshal(a.Settings, &in); err != nil {
			return err
		}
		g.Update(now, func(c *config.Config) {
			if in.TelemetryToken == "" {
				in.TelemetryToken = c.Infra.TelemetryToken
			}
			c.Infra = in
		})
		app.SetCloudURL(in.EffectiveCloudURL())
	case "cloud_profile_push":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return app.TG.SaveProfile(ctx, g.Snapshot(now).Config)
	case "cloud_profile_pull":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		p, err := app.TG.FetchProfile(ctx)
		if err != nil {
			return err
		}
		if p == nil {
			return errors.New("no saved cloud profile yet")
		}
		g.Update(now, func(c *config.Config) {
			for _, id := range p.Apps {
				if !slices.Contains(c.Apps, id) {
					c.Apps = append(c.Apps, id)
				}
			}
			for _, cc := range p.Countries {
				c.Allow.AddCountry(cc)
			}
			c.CloseApps = p.CloseApps
			c.CheckIPv6 = p.CheckIPv6
			if p.DNSCheck != "" {
				c.DNSCheck = p.DNSCheck
			}
			c.CheckTimezone = p.CheckTimezone
			c.FlushDNSOnChange = p.FlushDNSOnChange
		})
	case "check_reputation":
		snap := g.Snapshot(now)
		if snap.IP == "" {
			return errors.New("no public IP yet")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		rep, err := app.CheckIPReputation(ctx, snap.IP)
		if err != nil {
			return err
		}
		s.leakMu.Lock()
		s.repReport = rep
		s.leakMu.Unlock()
	case "settings":
		return s.settings(now, a.Settings)
	case "set_dns_check":
		v := strings.TrimSpace(a.Value)
		if !slices.Contains([]string{"off", "warn", "block", "strict"}, v) {
			return errors.New("bad dns_check: " + strconv.Quote(v))
		}
		g.Update(now, func(c *config.Config) { c.DNSCheck = v })
	case "set_dns_blocked_countries":
		codes, err := parseCountryCodes(a.Countries, a.Value)
		if err != nil {
			return err
		}
		g.Update(now, func(c *config.Config) { c.DNSBlockedCountries = codes })
	case "reset_dns_blocked_countries":
		g.Update(now, func(c *config.Config) {
			c.DNSBlockedCountries = append([]string(nil), config.DefaultDNSBlockedCountries...)
		})
	case "set_home_country":
		v := strings.TrimSpace(a.Value)
		if v != "" {
			cc := config.NormalizeCountryCode(v)
			if cc == "" {
				return errors.New(T("panel.err.country"))
			}
			v = cc
		}
		g.Update(now, func(c *config.Config) { c.HomeCountry = v })
	case "autostart":
		return app.SetAutostart(a.Value == "on")
	case "open_config":
		return app.OpenFile(app.ConfigPath())
	case "open_log":
		return app.OpenFile(app.LogPath())
	case "report":
		return app.OpenURL(app.ReportURL(s.Version))
	case "open_url":
		if a.Value == app.RepoURL || a.Value == app.StudioURL || a.Value == app.TelegramURL || strings.HasPrefix(a.Value, app.RepoURL+"/") {
			return app.OpenURL(a.Value)
		}
		return errors.New("unknown link")
	case "onboard_not_vpn":
		// First run, the IP that got allowed is the home one: forget it, so the
		// apps wait until the VPN is on and its IP is allowed instead.
		g.Update(now, func(c *config.Config) { c.Allow = config.Allow{} })
	case "onboard_done":
		if a.Value == "on" || a.Value == "off" {
			g.Update(now, func(c *config.Config) { c.UsagePing = a.Value })
		}
		s.first.finish()
	case "usage_ping":
		if a.Value != "on" && a.Value != "off" {
			return errors.New("usage_ping: on or off")
		}
		g.Update(now, func(c *config.Config) { c.UsagePing = a.Value })
	case "tg_link":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		u, err := app.TG.Link(ctx)
		if err != nil {
			return errors.New(T("panel.err.tg"))
		}
		s.watchTG()
		return app.OpenURL(u)
	case "tg_unlink":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		app.TG.Unlink(ctx)
	case "tg_test":
		app.TG.Send(T("tg.test"))
	case "check_leaks":
		s.checkLeaks(s.G.Snapshot(now).Config)
	case "dismiss_whatsnew":
		s.news.dismiss()
	case "open_panel":
		if s.OpenPanel == nil {
			return errors.New("no panel")
		}
		s.OpenPanel(a.Value)
	case "install_update":
		if s.InstallUpdate == nil {
			return errors.New("no update")
		}
		go s.InstallUpdate()
	default:
		return errors.New("unknown op " + a.Op)
	}
	return nil
}

func (s *Server) editAllow(now time.Time, a action) error {
	v := strings.TrimSpace(a.Value)
	switch a.Op {
	case "add_ip":
		if _, err := config.ParseIPOrNet(v); err != nil {
			return err
		}
	case "add_country":
		v = strings.ToUpper(v)
		if len(v) != 2 {
			return errors.New(T("panel.err.country"))
		}
	}
	target := func(c *config.Config) *config.Allow {
		if a.App == "" {
			return &c.Allow
		}
		r := c.AppRules[a.App]
		return &r
	}
	s.G.Update(now, func(c *config.Config) {
		if a.App != "" && c.AppRules == nil {
			c.AppRules = map[string]config.Allow{}
		}
		al := target(c)
		switch a.Op {
		case "add_ip":
			al.AddIP(v)
		case "remove_ip":
			al.RemoveIP(v)
		case "add_country":
			al.AddCountry(v)
		case "remove_country":
			al.RemoveCountry(v)
		}
		if a.App != "" {
			c.AppRules[a.App] = *al
		}
	})
	return nil
}

func (s *Server) setRule(now time.Time, a action) error {
	rule := config.Allow{}
	for _, ip := range a.IPs {
		if _, err := config.ParseIPOrNet(ip); err != nil {
			return err
		}
		rule.AddIP(ip)
	}
	for _, cc := range a.Countries {
		rule.AddCountry(cc)
	}
	if rule.IsEmpty() {
		// A rule that allows nothing would keep the app frozen forever; start from the shared list.
		rule = s.G.Snapshot(now).Config.Allow
	}
	s.G.Update(now, func(c *config.Config) {
		if c.AppRules == nil {
			c.AppRules = map[string]config.Allow{}
		}
		c.AppRules[a.App] = rule
	})
	return nil
}

func (s *Server) settings(now time.Time, raw json.RawMessage) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	num := func(k string, min int) (int, bool) {
		f, ok := m[k].(float64)
		if !ok {
			return 0, false
		}
		return max(int(f), min), true
	}
	var err error
	s.G.Update(now, func(c *config.Config) {
		if n, ok := num("grace", 0); ok {
			c.Grace = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("close_timeout", 0); ok {
			c.CloseTimeout = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("check_interval", 3); ok {
			c.CheckInterval = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("min_agree", 1); ok {
			c.MinAgree = n
		}
		if f, ok := m["auto_update_hour"].(float64); ok {
			h := int(f)
			if h >= -1 && h <= 23 {
				c.AutoUpdateHour = h
			}
		}
		for k, dst := range map[string]*bool{
			"freeze_on_network_change": &c.FreezeOnNetworkChange, "freeze_on_sleep": &c.FreezeOnSleep,
			"block_when_offline": &c.BlockWhenOffline, "close_apps": &c.CloseApps,
			"check_ipv6": &c.CheckIPv6, "flush_dns_on_change": &c.FlushDNSOnChange,
			"check_ai_routes": &c.CheckAIRoutes, "check_timezone": &c.CheckTimezone,
			"notifications": &c.Notifications, "update_check": &c.UpdateCheck,
			"auto_update": &c.AutoUpdate, "remote_control": &c.RemoteControl,
			"ip_reputation_watch": &c.IPReputationWatch,
			"telemetry":           &c.Telemetry, "canary": &c.Canary,
		} {
			if v, ok := m[k].(bool); ok {
				*dst = v
			}
		}
		for k, allowed := range map[string][]string{
			"dns_check": {"warn", "block", "strict", "off"}, "menubar": {"ip", "country", "icon"},
			"theme": {"system", "light", "dark"}, "language": {"auto", "ru", "en"},
			"usage_ping": {"ask", "on", "off"},
		} {
			if v, ok := m[k].(string); ok {
				if !slices.Contains(allowed, v) {
					err = errors.New("bad " + k + ": " + strconv.Quote(v))
					continue
				}
				switch k {
				case "dns_check":
					c.DNSCheck = v
				case "menubar":
					c.MenuBar = v
				case "theme":
					c.Theme = v
				case "usage_ping":
					c.UsagePing = v
				case "language":
					c.Language = v
					Lang = app.Language(v)
					config.CommentLang = Lang
				}
			}
		}
		if v, ok := m["home_country"].(string); ok {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				c.HomeCountry = ""
			} else if cc := config.NormalizeCountryCode(trimmed); cc != "" {
				c.HomeCountry = cc
			} else {
				err = errors.New(T("panel.err.country"))
			}
		}
		if rawList, ok := m["dns_blocked_countries"]; ok {
			switch vv := rawList.(type) {
			case string:
				codes, perr := parseCountryCodes(nil, vv)
				if perr != nil {
					err = perr
				} else {
					c.DNSBlockedCountries = codes
				}
			case []any:
				strs := make([]string, 0, len(vv))
				for _, item := range vv {
					if s, ok := item.(string); ok {
						strs = append(strs, s)
					}
				}
				codes, perr := parseCountryCodes(strs, "")
				if perr != nil {
					err = perr
				} else {
					c.DNSBlockedCountries = codes
				}
			}
		}
	})
	return err
}

// CalibrateProbeResult holds live network measurements used by DNS calibration.
type CalibrateProbeResult struct {
	IP         string
	Country    string
	DNS        string
	DNSCountry string
	IPv6       string
	Err        error
}

func defaultCalibrateProbe(ctx context.Context, cfg *config.Config) CalibrateProbeResult {
	var res CalibrateProbeResult
	geo := netwatch.NewGeo()
	geo.SetServices(cfg.Infra.EffectiveGeoServices())

	var v6 netwatch.IPResult
	var err6 error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		v4, err := netwatch.PublicIP(ctx, cfg.EffectiveIPServices(), 6*time.Second, false, 1)
		res.IP, res.Err = v4.IP, err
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

func (s *Server) calibrateDNS(ctx context.Context) map[string]any {
	now := time.Now()
	cfg := s.G.Snapshot(now).Config
	probeFn := s.CalibrateProbe
	if probeFn == nil {
		probeFn = defaultCalibrateProbe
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
		if Lang == "ru" {
			msg = "Похоже, VPN ещё включён. Выключите VPN и нажмите ещё раз."
		}
		if cc != "" {
			if Lang == "ru" {
				msg = "Похоже, VPN ещё включён (страна " + cc + "). Выключите VPN и нажмите ещё раз."
			} else {
				msg = "VPN still appears to be on (country " + cc + "). Turn off VPN and try again."
			}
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
		outBlocked = nonNilStrings(c.DNSBlockedCountries)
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

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}

func parseCountryCodes(list []string, raw string) ([]string, error) {
	var tokens []string
	if list != nil {
		for _, item := range list {
			parts := strings.FieldsFunc(item, func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
			})
			tokens = append(tokens, parts...)
		}
	} else {
		tokens = strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
		})
	}
	out := make([]string, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		cc := config.NormalizeCountryCode(tok)
		if cc == "" {
			return nil, errors.New(T("panel.err.country") + ": " + tok)
		}
		if !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	return out, nil
}
