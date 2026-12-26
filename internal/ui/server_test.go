package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

type noProcs struct{}

func (noProcs) List() ([]procs.Proc, error) { return nil, nil }
func (noProcs) Freeze(procs.Proc) error     { return nil }
func (noProcs) Resume(procs.Proc) error     { return nil }
func (noProcs) Close(procs.Proc) error      { return nil }
func (noProcs) Kill(procs.Proc) error       { return nil }

func startServer(t *testing.T) (*Server, PanelInfo, *guard.Guard) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	g := guard.New(cfg, guard.Deps{Fingerprint: func() string { return "x" }, StartProbe: func(*config.Config) {},
		Procs: noProcs{}, SaveConfig: func(*config.Config) error { return nil }})
	g.Step(time.Now())
	g.HandleProbe(time.Now(), guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{G: g, Stats: app.LoadStats(), Version: "1.2.0"}
	if err := s.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		s.Shutdown()
	})
	info, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	return s, info, g
}

func TestServerAuth(t *testing.T) {
	_, info, g := startServer(t)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// No token: refused.
	if r, _ := plain.Get(info.URL + "api/state"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	// Wrong token: refused.
	if r, _ := plain.Get(info.URL + "?t=nope"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	// DNS rebinding: a foreign Host header is refused even with the token.
	req, _ := http.NewRequest("GET", info.URL+"?t="+info.Token, nil)
	req.Host = "evil.example:80"
	if r, _ := plain.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign host: %d", r.StatusCode)
	}

	// The real flow: token in the URL -> cookie -> API works.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	r, err := c.Get(info.URL + "?t=" + info.Token)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("open panel: %v %d", err, r.StatusCode)
	}
	r, _ = c.Get(info.URL + "api/state")
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	if st["status"] != "ok" || st["ip"] != "64.137.54.87" {
		t.Fatalf("state: %v", st)
	}

	// A POST from another origin (a site the user visits) is refused even with the cookie.
	post := func(origin, body string) int {
		req, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode
	}
	if code := post("https://evil.example", `{"op":"pause","minutes":0}`); code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", code)
	}
	if g.Snapshot(time.Now()).Paused() {
		t.Fatal("cross-site post paused protection")
	}
	// From the panel itself it works.
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_country","value":"de"}`); code != 200 {
		t.Fatalf("panel post: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.Allow.Countries; len(got) != 1 || got[0] != "DE" {
		t.Fatalf("countries %v", got)
	}
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_ip","value":"not an ip"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ip accepted: %d", code)
	}
}

func TestServerRedactsTelemetryTokenAndTogglesFlags(t *testing.T) {
	_, info, g := startServer(t)
	g.Update(time.Now(), func(c *config.Config) {
		c.Infra.TelemetryToken = "super-secret-telemetry-token"
	})

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if _, err := c.Get(info.URL + "?t=" + info.Token); err != nil {
		t.Fatal(err)
	}
	r, err := c.Get(info.URL + "api/state")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	infra := st["infra"].(map[string]any)
	infraCfg := infra["config"].(map[string]any)
	if got := infraCfg["telemetry_token"]; got != "" {
		t.Fatalf("raw telemetry_token leaked to UI: %v", got)
	}
	if infra["telemetry_token_set"] != true {
		t.Fatalf("expected telemetry_token_set=true, got %v", infra["telemetry_token_set"])
	}

	post := func(body string) int {
		req, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", strings.TrimSuffix(info.URL, "/"))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	// Saving infra from UI without telemetry_token must preserve the existing token.
	if code := post(`{"op":"save_infra","settings":{"domain":"example.org"}}`); code != 200 {
		t.Fatalf("save_infra: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.Infra.TelemetryToken; got != "super-secret-telemetry-token" {
		t.Fatalf("save_infra wiped telemetry_token: %q", got)
	}
	// Toggling telemetry & canary via settings op.
	if code := post(`{"op":"settings","settings":{"telemetry":true,"canary":true}}`); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	cfg := g.Snapshot(time.Now()).Config
	if !cfg.Telemetry || !cfg.Canary {
		t.Fatalf("expected telemetry=true canary=true, got %v %v", cfg.Telemetry, cfg.Canary)
	}
}

func TestExtGuard(t *testing.T) {
	h := extGuard(ExtPort, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	try := func(host, origin string) (int, string) {
		r := httptest.NewRequest("GET", "/ext/v1/state", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("Access-Control-Allow-Origin")
	}
	if c, cors := try("127.0.0.1:"+ExtPort, "chrome-extension://abc"); c != 200 || cors != "chrome-extension://abc" {
		t.Fatalf("extension: %d %q", c, cors)
	}
	if c, _ := try("127.0.0.1:"+ExtPort, "https://evil.example"); c != 403 {
		t.Fatalf("website origin: %d", c)
	}
	if c, _ := try("evil.example:"+ExtPort, ""); c != 403 {
		t.Fatalf("rebinding host: %d", c)
	}
}

func TestServerDNSSettingsAndCalibration(t *testing.T) {
	s, info, g := startServer(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if _, err := c.Get(info.URL + "?t=" + info.Token); err != nil {
		t.Fatal(err)
	}
	postJSON := func(path, body string) (int, map[string]any) {
		req, _ := http.NewRequest("POST", info.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", strings.TrimSuffix(info.URL, "/"))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. /api/state exposes DNS hybrid fields.
	r, err := c.Get(info.URL + "api/state")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	r.Body.Close()
	settingsMap := st["settings"].(map[string]any)
	if settingsMap["dns_check"] != "warn" {
		t.Fatalf("dns_check = %v, want warn", settingsMap["dns_check"])
	}
	if _, ok := settingsMap["default_dns_blocked_countries"]; !ok {
		t.Fatal("missing default_dns_blocked_countries in /api/state")
	}

	// 2. set_dns_check supports strict and rejects invalid values.
	if code, _ := postJSON("api/do", `{"op":"set_dns_check","value":"strict"}`); code != 200 {
		t.Fatalf("set_dns_check strict: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.DNSCheck; got != "strict" {
		t.Fatalf("dns_check = %q, want strict", got)
	}
	if code, _ := postJSON("api/do", `{"op":"set_dns_check","value":"bogus"}`); code != 400 {
		t.Fatalf("expected 400 for bogus dns_check, got %d", code)
	}

	// 3. set_dns_blocked_countries + reset_dns_blocked_countries.
	if code, _ := postJSON("api/do", `{"op":"set_dns_blocked_countries","value":"ru, by, ru, cn"}`); code != 200 {
		t.Fatalf("set_dns_blocked_countries string: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.DNSBlockedCountries; len(got) != 3 || got[0] != "RU" || got[1] != "BY" || got[2] != "CN" {
		t.Fatalf("unexpected dns_blocked_countries: %v", got)
	}
	if code, _ := postJSON("api/do", `{"op":"set_dns_blocked_countries","countries":["kz","tr"]}`); code != 200 {
		t.Fatalf("set_dns_blocked_countries array: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.DNSBlockedCountries; len(got) != 2 || got[0] != "KZ" || got[1] != "TR" {
		t.Fatalf("unexpected dns_blocked_countries array: %v", got)
	}
	if code, _ := postJSON("api/do", `{"op":"set_dns_blocked_countries","value":"INVALID"}`); code != 400 {
		t.Fatalf("expected 400 for invalid country code, got %d", code)
	}
	if code, _ := postJSON("api/do", `{"op":"reset_dns_blocked_countries"}`); code != 200 {
		t.Fatalf("reset_dns_blocked_countries: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.DNSBlockedCountries; len(got) != len(config.DefaultDNSBlockedCountries) {
		t.Fatalf("reset failed: %v", got)
	}

	// 4. set_home_country.
	if code, _ := postJSON("api/do", `{"op":"set_home_country","value":"rs"}`); code != 200 {
		t.Fatalf("set_home_country: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.HomeCountry; got != "RS" {
		t.Fatalf("home_country = %q, want RS", got)
	}
	if code, _ := postJSON("api/do", `{"op":"set_home_country","value":""}`); code != 200 {
		t.Fatalf("clear home_country: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.HomeCountry; got != "" {
		t.Fatalf("home_country not cleared: %q", got)
	}

	// 5. calibrate_dns refuses when VPN is still ON (matching EffectiveAllow) and preserves home_country!
	s.CalibrateProbe = func(context.Context, *config.Config) CalibrateProbeResult {
		return CalibrateProbeResult{IP: "64.137.54.87", Country: "NL", DNS: "1.1.1.1", DNSCountry: "NL"}
	}
	code, res := postJSON("api/calibrate-dns", `{}`)
	if code != 200 || res["ok"] != false || res["vpn_still_on"] != true || res["detected_country"] != "NL" {
		t.Fatalf("expected vpn_still_on rejection, got %d %+v", code, res)
	}
	if got := g.Snapshot(time.Now()).Config.HomeCountry; got != "" {
		t.Fatalf("vpn_still_on must not modify home_country, got %q", got)
	}

	// 6. calibrate_dns handles offline / no_internet cleanly.
	s.CalibrateProbe = func(context.Context, *config.Config) CalibrateProbeResult {
		return CalibrateProbeResult{Err: context.DeadlineExceeded}
	}
	code, res = postJSON("api/do", `{"op":"calibrate_dns"}`)
	if code != 200 || res["ok"] != false || res["error"] != "no_internet" {
		t.Fatalf("expected no_internet, got %d %+v", code, res)
	}

	// 7. calibrate_dns succeeds on direct connection: sets home_country, fills defaults + adds direct DNS country, enables warn if off.
	g.Update(time.Now(), func(cfg *config.Config) {
		cfg.DNSCheck = "off"
		cfg.DNSBlockedCountries = []string{}
	})
	s.CalibrateProbe = func(context.Context, *config.Config) CalibrateProbeResult {
		return CalibrateProbeResult{
			IP:         "198.51.100.10",
			Country:    "KZ",
			DNS:        "198.51.100.53",
			DNSCountry: "AM",
			IPv6:       "2001:db8::1",
		}
	}
	code, res = postJSON("api/calibrate-dns", `{}`)
	if code != 200 || res["ok"] != true || res["home_country"] != "KZ" || res["dns_country"] != "AM" || res["dns_check"] != "warn" || res["ipv6_detected"] != true {
		t.Fatalf("unexpected successful calibration response: %d %+v", code, res)
	}
	cfg := g.Snapshot(time.Now()).Config
	if cfg.HomeCountry != "KZ" || cfg.DNSCheck != "warn" {
		t.Fatalf("config not updated after calibration: home=%q dns_check=%q", cfg.HomeCountry, cfg.DNSCheck)
	}
	hasAM, hasRU := false, false
	for _, cc := range cfg.DNSBlockedCountries {
		if cc == "AM" {
			hasAM = true
		}
		if cc == "RU" {
			hasRU = true
		}
	}
	if !hasRU || !hasAM {
		t.Fatalf("expected default blocked countries + AM after calibration, got %v", cfg.DNSBlockedCountries)
	}
}

func TestServerUnconfirmedReasonText(t *testing.T) {
	t.Cleanup(func() { Lang = "ru" })
	Lang = "ru"
	_, info, g := startServer(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if _, err := c.Get(info.URL + "?t=" + info.Token); err != nil {
		t.Fatal(err)
	}
	getState := func() map[string]any {
		r, err := c.Get(info.URL + "api/state")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var st map[string]any
		_ = json.NewDecoder(r.Body).Decode(&st)
		return st
	}

	// Conflicting addresses: immediate freeze with "разные адреса".
	now := time.Now().Add(5 * time.Second)
	g.HandleProbe(now, guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Others: []string{"95.24.1.1"}})
	st := getState()
	if st["reason"] != "unconf" || st["reasonText"] != "IP не подтверждён (разные адреса)" {
		t.Fatalf("conflict state: reason=%v reasonText=%v", st["reason"], st["reasonText"])
	}

	// Too few replies (Votes=1, no Others) while already Suspect: reasonText becomes "мало ответов".
	g.HandleProbe(now.Add(time.Second), guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	st = getState()
	if st["reason"] != "unconf" || st["reasonText"] != "IP не подтверждён (мало ответов)" {
		t.Fatalf("few-replies state: reason=%v reasonText=%v", st["reason"], st["reasonText"])
	}
}

func TestServerExposesCLIPresets(t *testing.T) {
	_, info, _ := startServer(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if _, err := c.Get(info.URL + "?t=" + info.Token); err != nil {
		t.Fatal(err)
	}
	r, err := c.Get(info.URL + "api/state")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var st struct {
		Apps []appJSON `json:"apps"`
	}
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	byID := map[string]appJSON{}
	for _, a := range st.Apps {
		byID[a.ID] = a
	}
	for _, id := range []string{"claude", "codex", "agy", "gemini", "copilot", "cursor-agent", "opencode", "aider", "amp", "pi", "cline", "kilo", "kiro", "droid", "auggie", "crush", "gcloud", "aws", "wrangler", "vercel", "supabase"} {
		a, ok := byID[id]
		if !ok {
			t.Fatalf("missing CLI preset %q in /api/state", id)
		}
		if !a.CLI || a.Browser {
			t.Fatalf("preset %q: cli=%v browser=%v, want cli=true browser=false", id, a.CLI, a.Browser)
		}
	}
	if byID["claude"].Name != "Claude Code" || byID["codex"].Name != "Codex CLI" || byID["agy"].Name != "Antigravity CLI (agy)" {
		t.Fatalf("unexpected top CLI preset names: claude=%q codex=%q agy=%q", byID["claude"].Name, byID["codex"].Name, byID["agy"].Name)
	}
	for _, removed := range []string{"kimi", "qwen", "vibe", "goose", "openhands", "hermes", "plandex", "roocode", "llm", "mods", "sgpt", "aichat", "gh"} {
		if _, ok := byID[removed]; ok {
			t.Fatalf("removed preset %q still exposed in /api/state", removed)
		}
	}
	if a, ok := byID["chatgpt"]; !ok || a.CLI || a.Browser {
		t.Fatalf("chatgpt preset unexpected flags: %+v (ok=%v)", a, ok)
	}
	if a, ok := byID["antigravity"]; !ok || a.CLI || a.Browser {
		t.Fatalf("antigravity preset unexpected flags: %+v (ok=%v)", a, ok)
	}
	if a, ok := byID["chrome"]; !ok || a.CLI || !a.Browser {
		t.Fatalf("chrome preset unexpected flags: %+v (ok=%v)", a, ok)
	}
}

func TestServerPanelInfoRestartRace(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KIRINSGATE_DIR", dir)
	newSrv := func() *Server {
		cfg := config.Default()
		g := guard.New(cfg, guard.Deps{
			Fingerprint: func() string { return "x" },
			StartProbe:  func(*config.Config) {},
			Procs:       noProcs{},
			SaveConfig:  func(*config.Config) error { return nil },
		})
		return &Server{G: g, Stats: app.LoadStats(), Version: "1.2.0"}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	srv1 := newSrv()
	if err := srv1.Start(ctx1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel1()
		srv1.Shutdown()
	})
	info1, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info1.PID != os.Getpid() {
		t.Fatalf("info1.PID = %d, want %d", info1.PID, os.Getpid())
	}

	// Simulate a new instance starting and overwriting panel.json before the old one finishes shutting down.
	ctx2, cancel2 := context.WithCancel(context.Background())
	srv2 := newSrv()
	if err := srv2.Start(ctx2); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel2()
		srv2.Shutdown()
	})
	info2, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info2.Token == info1.Token || info2.URL == info1.URL {
		t.Fatalf("expected distinct panel info for srv2: info1=%+v info2=%+v", info1, info2)
	}

	// Old server shuts down: must NOT remove the new server's panel.json.
	cancel1()
	srv1.Shutdown()

	got, err := ReadPanelInfo()
	if err != nil {
		t.Fatalf("old server shutdown removed new server panel.json: %v", err)
	}
	if got.Token != info2.Token || got.URL != info2.URL {
		t.Fatalf("panel.json after srv1 shutdown = %+v, want %+v", got, info2)
	}

	// Verify no temp files were left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "panel.json.tmp") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// Now the owning server shuts down: panel.json must be removed.
	cancel2()
	srv2.Shutdown()
	if _, err := ReadPanelInfo(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected panel.json removed after srv2 shutdown, got err=%v", err)
	}
}

func TestServerPanelURLAndEnsurePanelInfo(t *testing.T) {
	var unstarted Server
	if got := unstarted.PanelURL(""); got != "" {
		t.Fatalf("unstarted.PanelURL('') = %q, want empty", got)
	}
	if got := unstarted.PanelURL("apps"); got != "" {
		t.Fatalf("unstarted.PanelURL('apps') = %q, want empty", got)
	}
	if err := unstarted.EnsurePanelInfo(); err != nil {
		t.Fatalf("unstarted.EnsurePanelInfo() = %v, want nil", err)
	}

	s, info, _ := startServer(t)
	base := info.URL + "?t=" + info.Token

	if got := s.PanelURL(""); got != base {
		t.Fatalf("PanelURL('') = %q, want %q", got, base)
	}
	if got := s.PanelURL("apps"); got != base+"#apps" {
		t.Fatalf("PanelURL('apps') = %q, want %q", got, base+"#apps")
	}
	for _, bad := range []string{"bad?x", "bad#x", "bad&x", "bad/x"} {
		if got := s.PanelURL(bad); got != base {
			t.Fatalf("PanelURL(%q) = %q, want %q", bad, got, base)
		}
	}

	// EnsurePanelInfo restores a deleted panel.json.
	if err := os.Remove(panelInfoPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPanelInfo(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ENOENT after remove, got %v", err)
	}
	if err := s.EnsurePanelInfo(); err != nil {
		t.Fatalf("EnsurePanelInfo after remove: %v", err)
	}
	restored, err := ReadPanelInfo()
	if err != nil {
		t.Fatalf("ReadPanelInfo after EnsurePanelInfo: %v", err)
	}
	if restored.URL != info.URL || restored.Token != info.Token {
		t.Fatalf("restored = %+v, want %+v", restored, info)
	}

	// EnsurePanelInfo also heals a stale panel.json with another token.
	if err := os.WriteFile(panelInfoPath(), []byte(`{"url":"http://127.0.0.1:1/","token":"stale"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsurePanelInfo(); err != nil {
		t.Fatalf("EnsurePanelInfo after stale write: %v", err)
	}
	healed, err := ReadPanelInfo()
	if err != nil {
		t.Fatalf("ReadPanelInfo after heal: %v", err)
	}
	if healed.URL != info.URL || healed.Token != info.Token {
		t.Fatalf("healed = %+v, want %+v", healed, info)
	}
}

func TestTrayOpenPanelUsesCustomCallback(t *testing.T) {
	var got []string
	tr := &Tray{
		OpenPanelFn: func(page string) {
			got = append(got, page)
		},
	}
	tr.openPanel("")
	tr.openPanel("networks")
	if len(got) != 2 || got[0] != "" || got[1] != "networks" {
		t.Fatalf("OpenPanelFn calls = %q, want [\"\" \"networks\"]", got)
	}
}
