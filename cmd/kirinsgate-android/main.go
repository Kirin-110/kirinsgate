// Kirins;Gate Android Root Daemon (Layer 1 — Magisk / KernelSU / APatch).
//
// Runs outside Android app processes as a static arm64 Go binary (CGO_ENABLED=0,
// 16 KB page-size safe), enforcing per-UID iptables/ip6tables kill-switch chains
// (KG_OUT / KG_OUT6), SIGSTOP / am force-stop process control, hybrid DNS leak
// protection, stealth profile synchronization, and a token-authenticated local IPC API.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gofrs/flock"

	"github.com/Kirin-110/kirinsgate/internal/android"
	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

const defaultAndroidDataDir = "/data/adb/kirinsgate"

var version = "dev"

func main() {
	android.ConfigureAndroidCerts()
	if strings.TrimSpace(os.Getenv("KIRINSGATE_DIR")) == "" {
		_ = os.Setenv("KIRINSGATE_DIR", defaultAndroidDataDir)
	}

	app.SetPlatformOS("android")
	app.SetProbeTimeout(8 * time.Second)
	if model := detectAndroidModel(android.ExecRunner{}); model != "" {
		app.SetDeviceName(model)
	}
	procs.SetTargetResolver(android.Targets)
	app.SetHWIDProvider(func() string {
		return android.RawDeviceID(android.ExecRunner{}, app.Dir())
	})
	if android.NeedsAndroidDNSBootstrap() {
		android.InstallAndroidDNSResolver(android.ExecRunner{})
	}

	if len(os.Args) > 1 && os.Args[1] == "--canary" {
		if err := app.RunCanaryChild(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "kirinsgate-android canary:", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) <= 1 || os.Args[1] == "daemon" {
		if err := runDaemon(); err != nil {
			fmt.Fprintln(os.Stderr, "kirinsgate-android:", err)
			os.Exit(1)
		}
		return
	}

	if err := runCLI(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kirinsgate-android:", err)
		os.Exit(1)
	}
}

func runDaemon() error {
	dataDir := app.Dir()
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dataDir, err)
	}

	lock := flock.New(app.LockPath())
	locked := false
	for i := 0; i < 10 && !locked; i++ {
		if ok, _ := lock.TryLock(); ok {
			locked = true
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !locked {
		return errors.New("daemon is already running (lock held)")
	}
	defer func() { _ = lock.Unlock() }()

	cfg, _, err := config.Load(app.ConfigPath())
	if err != nil {
		app.Logf("config.yaml: %v - using default settings", err)
		cfg = config.Default()
	}

	app.Logf("Kirins;Gate Android %s daemon starting (dir=%s)", version, dataDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runner := android.ExecRunner{}
	fw := android.NewFirewall(runner)
	if err := fw.EnsureChains(ctx); err != nil {
		app.Logf("firewall init warning: %v", err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = fw.Cleanup(cctx)
	}()

	procCtrl := android.NewProcs(runner)
	procCtrl.SetFirewall(fw)
	r := app.NewRunnerWithProcs(ctx, cfg, procCtrl)
	r.EnableDaemonServices(version)
	stats := app.LoadStats()

	listenAddr := strings.TrimSpace(os.Getenv("KIRINSGATE_IPC_ADDR"))
	if listenAddr == "" {
		listenAddr = android.DefaultIPCAddr
	}
	sharedPrefsPath := strings.TrimSpace(os.Getenv("KIRINSGATE_SHARED_PREFS"))
	if sharedPrefsPath == "" {
		sharedPrefsPath = android.DefaultSharedPrefsPath
	}

	ipcSrv := &android.IPCServer{
		G:               r.G,
		FW:              fw,
		Procs:           procCtrl,
		Telemetry:       r.Telemetry,
		Stats:           stats,
		Version:         version,
		DataDir:         dataDir,
		SharedPrefsPath: sharedPrefsPath,
		ListenAddr:      listenAddr,
	}
	if err := ipcSrv.Start(ctx); err != nil {
		return fmt.Errorf("start IPC server on %s: %w", listenAddr, err)
	}
	app.Logf("IPC server listening on http://%s", ipcSrv.Addr())

	// Sync per-UID iptables/ip6tables rules, stealth profile, stats, and state.json on every guard transition.
	r.G.AddObserver(func(snap guard.Snapshot, evs []guard.Event) {
		for _, e := range evs {
			if e.Kind == guard.EvNetChanged || e.Kind == guard.EvOnline {
				android.InvalidateAndroidDNSCache()
				break
			}
		}
		now := time.Now()
		stats.Record(snap.Counters, now)

		fctx, fcancel := context.WithTimeout(ctx, 5*time.Second)
		if err := android.SyncFirewallFromSnapshot(fctx, fw, snap, procCtrl.Packages()); err != nil {
			app.Logf("firewall sync error: %v", err)
		}
		fcancel()

		ipcSrv.UpdateStealthFromSnapshot(snap)

		app.WriteState(app.State{
			Status:  daemonStatusString(snap),
			Line:    daemonStatusLine(snap),
			IP:      snap.IP,
			Country: snap.Country,
			Allowed: snap.AllowedNow,
			Apps:    procs.AppNames(snap.Running),
			Frozen:  snap.Frozen,
			Paused:  snap.Paused(),
		})
	})

	// Apply fail-closed initial firewall rules immediately before the first probe completes.
	initCtx, initCancel := context.WithTimeout(ctx, 5*time.Second)
	_ = android.SyncFirewallFromSnapshot(initCtx, fw, r.G.Snapshot(time.Now()), procCtrl.Packages())
	initCancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run()
	}()
	go app.PingLoop(ctx, version, func() bool {
		return r.G.Snapshot(time.Now()).Config.UsagePing == "on"
	})

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	sig := <-sigCh
	app.Logf("received signal %v, shutting down cleanly", sig)

	cancel()
	<-done
	app.Logf("Kirins;Gate Android daemon stopped")
	return nil
}

func daemonStatusString(s guard.Snapshot) string {
	if s.Paused() {
		return "paused"
	}
	names := [...]string{"starting", "ok", "frozen", "blocked"}
	if int(s.Status) >= 0 && int(s.Status) < len(names) {
		return names[s.Status]
	}
	return "unknown"
}

func daemonStatusLine(s guard.Snapshot) string {
	st := daemonStatusString(s)
	if s.Country != "" {
		return fmt.Sprintf("%s (%s)", st, s.Country)
	}
	if s.Offline {
		return st + " (offline)"
	}
	return st
}

// ---- CLI commands (for ADB QA & Magisk action.sh) ----

const usage = `Kirins;Gate Android Root Daemon (GPL-3.0).

  kirinsgate-android                  run root daemon (default)
  kirinsgate-android daemon           run root daemon
  kirinsgate-android status           show daemon, IP, DNS, firewall & stealth status
  kirinsgate-android allow [ip|CC]    allow current IP, explicit IP/CIDR, or 2-letter country
  kirinsgate-android pause [15m|1h]   pause protection (default 15m; use "forever" until restart)
  kirinsgate-android unpause          resume protection
  kirinsgate-android calibrate        calibrate home country & DNS without VPN
  kirinsgate-android packages         list protected Android packages, UIDs, and block status
  kirinsgate-android version          print version
  kirinsgate-android help             print this help
`

func runCLI(args []string) error {
	switch args[0] {
	case "status":
		return cliStatus()
	case "allow":
		return cliAllow(args[1:])
	case "pause":
		return cliPause(args[1:])
	case "unpause":
		return cliSimpleAction("unpause", "Protection resumed.")
	case "calibrate":
		return cliCalibrate()
	case "packages":
		return cliPackages()
	case "version", "--version", "-v":
		fmt.Println("kirinsgate-android", version)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
}

func ipcRequest(method, path string, body any) (map[string]any, error) {
	info, err := android.ReadPanelInfo(app.Dir())
	if err != nil {
		return nil, fmt.Errorf("daemon not running (cannot read %s): %w", android.PanelInfoPath(app.Dir()), err)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(info.URL, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+info.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out map[string]any
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusOK {
		if msg, ok := out["error"].(string); ok && msg != "" {
			return out, errors.New(msg)
		}
		return out, fmt.Errorf("daemon HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return out, nil
}

func cliStatus() error {
	st, err := ipcRequest(http.MethodGet, "/api/state", nil)
	if err != nil {
		// Fallback to persisted state.json if daemon is stopped.
		if s, serr := app.ReadState(); serr == nil {
			fmt.Println("Daemon:   stopped (last state from " + s.Updated.Format(time.RFC3339) + ")")
			fmt.Println("Status:  ", s.Status)
			if s.IP != "" {
				fmt.Printf("IP:       %s (%s)\n", s.IP, s.Country)
			}
			fmt.Println("Config:  ", app.ConfigPath())
			return nil
		}
		fmt.Println("Daemon:   not running")
		fmt.Println("Config:  ", app.ConfigPath())
		return nil
	}

	fmt.Printf("Daemon:   running (%s, os=%s)\n", strVal(st["version"]), strVal(st["os"]))
	statusLine := strVal(st["status"])
	if reason := strVal(st["reason"]); reason != "" {
		statusLine += " (" + reason + ")"
	}
	if paused, _ := st["paused"].(bool); paused {
		if pu := strVal(st["paused_until"]); pu != "" {
			statusLine += " until " + pu
		}
	}
	fmt.Println("Status:  ", statusLine)
	if ip := strVal(st["ip"]); ip != "" {
		cc := strVal(st["country"])
		if cc != "" {
			fmt.Printf("IPv4:     %s (%s)\n", ip, cc)
		} else {
			fmt.Println("IPv4:    ", ip)
		}
	} else {
		fmt.Println("IPv4:     - (offline)")
	}
	if ip6 := strVal(st["ip6"]); ip6 != "" {
		fmt.Printf("IPv6:     %s (%s)\n", ip6, strVal(st["country6"]))
	}
	if dns := strVal(st["dns"]); dns != "" {
		leak := ""
		if dl, _ := st["dns_leak"].(bool); dl {
			leak = " [LEAK]"
		}
		fmt.Printf("DNS:      %s (%s)%s\n", dns, strVal(st["dns_country"]), leak)
	}
	if fw, ok := st["firewall"].(map[string]any); ok {
		fmt.Printf("Firewall: v4_blocked=%v v6_blocked=%v\n", fw["blocked_v4_uids"], fw["blocked_v6_uids"])
	}
	if prof, ok := st["stealth_profile"].(map[string]any); ok && prof != nil {
		fmt.Printf("Stealth:  %s (%s, %s, %s/%s %s)\n",
			strVal(prof["country"]), strVal(prof["timezone"]), strVal(prof["locale"]),
			strVal(prof["mcc"]), strVal(prof["mnc"]), strVal(prof["operator_name"]))
	}
	fmt.Println("Config:  ", app.ConfigPath())
	return nil
}

func cliAllow(args []string) error {
	if len(args) == 0 {
		if _, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": "allow_current_ip"}); err != nil {
			return err
		}
		fmt.Println("Allowed current IP.")
		return nil
	}
	arg := strings.TrimSpace(args[0])
	if len(arg) == 2 && !strings.ContainsAny(arg, ".:/") {
		cc := config.NormalizeCountryCode(arg)
		if cc == "" {
			return fmt.Errorf("invalid 2-letter country code: %q", arg)
		}
		if _, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": "allow_current_country", "value": cc}); err == nil {
			fmt.Println("Allowed country:", cc)
			return nil
		}
		// Offline config fallback when daemon is stopped.
		cfg, _, err := config.Load(app.ConfigPath())
		if err != nil {
			return err
		}
		cfg.Allow.AddCountry(cc)
		if err := config.Save(app.ConfigPath(), cfg); err != nil {
			return err
		}
		fmt.Println("Allowed country (config):", cc)
		return nil
	}
	if _, err := config.ParseIPOrNet(arg); err != nil {
		return err
	}
	if _, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": "allow_current_ip", "value": arg}); err == nil {
		fmt.Println("Allowed IP:", arg)
		return nil
	}
	cfg, _, err := config.Load(app.ConfigPath())
	if err != nil {
		return err
	}
	cfg.Allow.AddIP(arg)
	if err := config.Save(app.ConfigPath(), cfg); err != nil {
		return err
	}
	fmt.Println("Allowed IP (config):", arg)
	return nil
}

func cliPause(args []string) error {
	raw := "15m"
	if len(args) > 0 {
		raw = args[0]
	}
	mins, err := android.ParsePauseDuration(raw)
	if err != nil {
		return err
	}
	if _, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": "pause", "minutes": mins}); err != nil {
		return err
	}
	if mins == 0 {
		fmt.Println("Protection paused until restart.")
	} else {
		fmt.Printf("Protection paused for %d minute(s).\n", mins)
	}
	return nil
}

func cliSimpleAction(op, msg string) error {
	if _, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": op}); err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func cliCalibrate() error {
	res, err := ipcRequest(http.MethodPost, "/api/do", map[string]any{"op": "calibrate_dns"})
	if err != nil {
		return err
	}
	ok, _ := res["ok"].(bool)
	if !ok {
		if msg := strVal(res["message"]); msg != "" {
			return errors.New(msg)
		}
		return fmt.Errorf("calibration failed: %s", strVal(res["error"]))
	}
	fmt.Printf("Calibrated: home_country=%s dns_country=%s dns_check=%s blocked=%v ipv6=%v\n",
		strVal(res["home_country"]), strVal(res["dns_country"]), strVal(res["dns_check"]),
		res["dns_blocked_countries"], res["ipv6_detected"])
	return nil
}

func cliPackages() error {
	st, err := ipcRequest(http.MethodGet, "/api/state", nil)
	if err == nil {
		rawPkgs, _ := st["packages"].([]any)
		if len(rawPkgs) == 0 {
			fmt.Println("No protected packages configured.")
			return nil
		}
		for _, item := range rawPkgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			uid := 0
			if f, ok := m["uid"].(float64); ok {
				uid = int(f)
			}
			installed, _ := m["installed"].(bool)
			running, _ := m["running"].(bool)
			b4, _ := m["blocked_v4"].(bool)
			b6, _ := m["blocked_v6"].(bool)
			fmt.Printf("%-36s uid=%-6d installed=%-5t running=%-5t status=%-8s drop_v4=%-5t drop_v6=%t\n",
				strVal(m["package"]), uid, installed, running, strVal(m["status"]), b4, b6)
		}
		return nil
	}

	// Offline fallback: read config + /data/system/packages.list directly.
	cfg, _, cerr := config.Load(app.ConfigPath())
	if cerr != nil {
		return cerr
	}
	pkgUIDs, _ := android.ReadPackagesList("")
	protected := android.PackagesForConfig(cfg)
	sort.Strings(protected)
	for _, pkg := range protected {
		uid, canonical, installed := android.LookupPackageUID(pkgUIDs, pkg)
		if canonical != "" {
			pkg = canonical
		}
		fmt.Printf("%-36s uid=%-6d installed=%t\n", pkg, uid, installed)
	}
	return nil
}

func detectAndroidModel(runner android.CmdRunner) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := runner.Run(ctx, "getprop", "ro.product.model")
	if err != nil {
		return ""
	}
	model := strings.TrimSpace(string(out))
	if model == "" || strings.EqualFold(model, "localhost") || strings.EqualFold(model, "unknown") {
		return ""
	}
	return model
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}
