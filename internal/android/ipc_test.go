package android

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

type noopProcCtrl struct{}

func (noopProcCtrl) List() ([]procs.Proc, error) { return nil, nil }
func (noopProcCtrl) Freeze(procs.Proc) error     { return nil }
func (noopProcCtrl) Resume(procs.Proc) error     { return nil }
func (noopProcCtrl) Close(procs.Proc) error      { return nil }
func (noopProcCtrl) Kill(procs.Proc) error       { return nil }

func TestIPCServerEndpointsAuthAndTelemetry(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("KIRINSGATE_DIR", dataDir)

	prevOS := app.PlatformOS()
	app.SetPlatformOS("android")
	t.Cleanup(func() { app.SetPlatformOS(prevOS) })

	procs.SetTargetResolver(Targets)
	t.Cleanup(func() { procs.SetTargetResolver(nil) })

	// Capture telemetry events sent by report_hook_failure.
	var tlMu sync.Mutex
	var gotTelemetry []app.TelemetryEvent
	tlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Events []app.TelemetryEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		tlMu.Lock()
		gotTelemetry = append(gotTelemetry, payload.Events...)
		tlMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tlSrv.Close()

	cfg := config.Default()
	cfg.Apps = []string{"claude"}
	cfg.Allow.Countries = []string{"LV"}
	cfg.DNSCheck = "off"
	cfg.Telemetry = true
	cfg.Infra.CloudURL = tlSrv.URL
	cfg.Infra.TelemetryToken = "super-secret-telemetry-token"

	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "fp1" },
		StartProbe:  func(*config.Config) {},
		Procs:       noopProcCtrl{},
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, guard.ProbeResult{IP: "91.197.3.10", Country: "LV", Votes: 2})

	pkgFile := filepath.Join(t.TempDir(), "packages.list")
	_ = os.WriteFile(pkgFile, []byte("com.anthropic.claude 10201 0 /data/user/0/com.anthropic.claude default\ncom.openai.chatgpt 10202 0 /data/user/0/com.openai.chatgpt default\n"), 0o644)
	procCtrl := NewProcsWithRoot(t.TempDir(), pkgFile, &mockCmdRunner{})

	fw := NewFirewall(&mockCmdRunner{})
	tl := app.NewTelemetry("0.2.0-test")
	tl.Configure(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Refusing non-127.0.0.1 bind must fail immediately.
	badSrv := &IPCServer{G: g, DataDir: dataDir, ListenAddr: "0.0.0.0:47835"}
	if err := badSrv.Start(ctx); err == nil {
		t.Fatal("expected IPCServer to refuse non-127.0.0.1 ListenAddr")
	}

	prefsDir := t.TempDir()
	srv := &IPCServer{
		G:               g,
		FW:              fw,
		Procs:           procCtrl,
		Telemetry:       tl,
		Stats:           app.LoadStats(),
		Version:         "0.2.0-test",
		DataDir:         dataDir,
		SharedPrefsPath: filepath.Join(prefsDir, "kg_stealth.xml"),
		ListenAddr:      "127.0.0.1:0",
		CalibrateProbe: func(context.Context, *config.Config) CalibrateProbeResult {
			return CalibrateProbeResult{
				IP:         "198.51.100.77",
				Country:    "RU",
				DNS:        "198.51.100.53",
				DNSCountry: "DE",
				IPv6:       "2001:db8::1",
			}
		},
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("IPCServer.Start failed: %v", err)
	}
	srv.UpdateStealthFromSnapshot(g.Snapshot(time.Now()))

	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. GET /api/health without token succeeds.
	resp, err := client.Get(baseURL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || health["ok"] != true || health["os"] != "android" {
		t.Fatalf("unexpected /api/health: code=%d body=%+v", resp.StatusCode, health)
	}

	// 1b. GET /api/stealth-profile without token succeeds, checks Host, and returns active StealthProfile without secrets.
	reqBadProfHost, _ := http.NewRequest(http.MethodGet, baseURL+"/api/stealth-profile", nil)
	reqBadProfHost.Host = "evil.example:47835"
	resp, err = client.Do(reqBadProfHost)
	if err != nil {
		t.Fatalf("GET /api/stealth-profile bad host: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host on /api/stealth-profile, got %d", resp.StatusCode)
	}

	resp, err = client.Get(baseURL + "/api/stealth-profile")
	if err != nil {
		t.Fatalf("GET /api/stealth-profile: %v", err)
	}
	rawProf, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/stealth-profile status=%d body=%s", resp.StatusCode, string(rawProf))
	}
	if strings.Contains(string(rawProf), "super-secret-telemetry-token") || strings.Contains(string(rawProf), "91.197.3.10") {
		t.Fatalf("sensitive secret or IP leaked in /api/stealth-profile: %s", string(rawProf))
	}
	var profOut StealthProfile
	if err := json.Unmarshal(rawProf, &profOut); err != nil {
		t.Fatalf("unmarshal /api/stealth-profile: %v", err)
	}
	if profOut.Country != "LV" || profOut.Timezone != "Europe/Riga" || len(profOut.ProtectedPackages) != 1 || profOut.ProtectedPackages[0] != "com.anthropic.claude" {
		t.Fatalf("unexpected /api/stealth-profile payload: %+v", profOut)
	}

	// 2. GET /api/state without token -> 401.
	resp, err = client.Get(baseURL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/state, got %d", resp.StatusCode)
	}

	// 3. GET /api/state with bad Host header -> 403.
	reqBadHost, _ := http.NewRequest(http.MethodGet, baseURL+"/api/state", nil)
	reqBadHost.Host = "evil.example:47835"
	reqBadHost.Header.Set("Authorization", "Bearer "+srv.Token())
	resp, err = client.Do(reqBadHost)
	if err != nil {
		t.Fatalf("GET /api/state bad host: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host, got %d", resp.StatusCode)
	}

	// 4. GET /api/state with X-KirinsGate-Token succeeds and NEVER leaks infra.telemetry_token.
	reqState, _ := http.NewRequest(http.MethodGet, baseURL+"/api/state", nil)
	reqState.Header.Set("X-KirinsGate-Token", srv.Token())
	resp, err = client.Do(reqState)
	if err != nil {
		t.Fatalf("GET /api/state authed: %v", err)
	}
	rawState, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/state status=%d body=%s", resp.StatusCode, string(rawState))
	}
	if strings.Contains(string(rawState), "super-secret-telemetry-token") {
		t.Fatalf("telemetry_token leaked in /api/state response: %s", string(rawState))
	}
	var stateObj map[string]any
	if err := json.Unmarshal(rawState, &stateObj); err != nil {
		t.Fatalf("unmarshal /api/state: %v", err)
	}
	infraObj := stateObj["infra"].(map[string]any)
	if infraObj["telemetry_token_set"] != true {
		t.Fatalf("expected telemetry_token_set=true, got %+v", infraObj)
	}

	doPost := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/do", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+srv.Token())
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /api/do %v: %v", body["op"], err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}

	// 5. set_packages rejects GMS, accepts presets + packages.
	code, _ := doPost(map[string]any{"op": "set_packages", "packages": []string{"claude", "com.google.android.gms"}})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when setting GMS package, got %d", code)
	}
	code, out := doPost(map[string]any{"op": "set_packages", "packages": []string{"claude", "com.openai.chatgpt"}})
	if code != http.StatusOK || out["ok"] != true {
		t.Fatalf("set_packages failed: code=%d out=%+v", code, out)
	}

	// 6. calibrate_dns updates home_country, dns_blocked_countries, and enables dns_check.
	code, calOut := doPost(map[string]any{"op": "calibrate_dns"})
	if code != http.StatusOK || calOut["ok"] != true || calOut["home_country"] != "RU" || calOut["dns_check"] != "warn" {
		t.Fatalf("calibrate_dns unexpected: code=%d out=%+v", code, calOut)
	}

	// 7. report_hook_failure records hook_failed event in Telemetry with os="android".
	code, hookOut := doPost(map[string]any{
		"op":      "report_hook_failure",
		"package": "com.openai.chatgpt",
		"hook":    "TelephonyManager.getSimCountryIso",
		"sdk_int": 37,
		"error":   "NoSuchMethodError on API 37",
	})
	if code != http.StatusOK || hookOut["ok"] != true || hookOut["recorded"] != true {
		t.Fatalf("report_hook_failure unexpected: code=%d out=%+v", code, hookOut)
	}
	if err := tl.FlushOnce(ctx); err != nil {
		t.Fatalf("telemetry FlushOnce: %v", err)
	}
	tlMu.Lock()
	defer tlMu.Unlock()
	if len(gotTelemetry) != 1 {
		t.Fatalf("expected 1 telemetry event, got %d", len(gotTelemetry))
	}
	ev := gotTelemetry[0]
	if ev.OS != "android" || ev.Event != "hook_failed" || ev.Severity != "warn" || !strings.Contains(ev.Reason, "sdk=37") {
		t.Fatalf("unexpected hook_failed telemetry event: %+v", ev)
	}
	tlMu.Unlock()

	// 8. Unauthenticated POST /api/hook-event (SELinux-safe path from inside hooked app):
	//    - rejects system/GMS package with 400
	//    - accepts valid user app package without admin token -> records telemetry
	//    - deduplicates repeat within cooldown
	postHookEvent := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		resp, err := client.Post(baseURL+"/api/hook-event", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("POST /api/hook-event: %v", err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, _ = postHookEvent(map[string]any{
		"package": "com.google.android.gms",
		"hook":    "LocationHooks.getLastKnownLocation",
		"sdk_int": 36,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for GMS hook-event, got %d", code)
	}

	code, evOut := postHookEvent(map[string]any{
		"package": "com.anthropic.claude",
		"hook":    "LocationHooks.getCurrentLocation",
		"sdk_int": 37,
		"error":   "NoSuchMethodError",
	})
	if code != http.StatusOK || evOut["ok"] != true || evOut["recorded"] != true {
		t.Fatalf("valid /api/hook-event unexpected: code=%d out=%+v", code, evOut)
	}

	// Duplicate event is deduped cleanly.
	code, evOut2 := postHookEvent(map[string]any{
		"package": "com.anthropic.claude",
		"hook":    "LocationHooks.getCurrentLocation",
		"sdk_int": 37,
		"error":   "NoSuchMethodError",
	})
	if code != http.StatusOK || evOut2["deduped"] != true {
		t.Fatalf("expected deduped=true on repeat hook-event, got code=%d out=%+v", code, evOut2)
	}

	if err := tl.FlushOnce(ctx); err != nil {
		t.Fatalf("telemetry FlushOnce(2): %v", err)
	}
	tlMu.Lock()
	if len(gotTelemetry) != 2 {
		t.Fatalf("expected 2 total telemetry events, got %d", len(gotTelemetry))
	}
}
