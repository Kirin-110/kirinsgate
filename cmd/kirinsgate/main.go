// Kirins;Gate freezes chosen apps the moment your network or public IP changes,
// and keeps them paused or closes them if an allowed IP doesn't come back.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gofrs/flock"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
	"github.com/Kirin-110/kirinsgate/internal/power"
	"github.com/Kirin-110/kirinsgate/internal/procs"
	"github.com/Kirin-110/kirinsgate/internal/ui"
	"github.com/Kirin-110/kirinsgate/internal/update"
	"github.com/Kirin-110/kirinsgate/internal/window"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--canary" {
		if err := app.RunCanaryChild(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "kirinsgate canary:", err)
			os.Exit(1)
		}
		return
	}
	attachConsole()
	if len(os.Args) > 1 {
		if err := cli(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "kirinsgate:", err)
			os.Exit(1)
		}
		return
	}
	run(true)
}

func setupLang(cfg *config.Config) {
	ui.Lang = app.Language(cfg.Language)
	config.CommentLang = ui.Lang
}

func run(tray bool) {
	if err := os.MkdirAll(app.Dir(), 0o755); err != nil {
		fatal(err)
	}
	ui.Lang = app.Language("auto")
	if os.Getenv(childEnv) == "" {
		if checkAlreadyRunning(app.LockPath()) {
			handleDuplicateLaunch(tray, openPanel, app.Notify)
			return
		}
		if supervise() {
			return
		}
	}
	lock := flock.New(app.LockPath())
	ok := false
	for i := 0; i < 10 && !ok; i++ {
		if ok, _ = lock.TryLock(); !ok {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !ok {
		handleDuplicateLaunch(tray, openPanel, app.Notify)
		if os.Getenv(childEnv) != "" {
			os.Exit(exitCodeAlreadyRunning)
		}
		return
	}
	defer lock.Unlock()

	ui.Lang = app.Language("auto")
	config.CommentLang = ui.Lang
	cfg, created, err := config.Load(app.ConfigPath())
	if err != nil {
		app.Logf("config.yaml: %v - default settings are used", err)
		app.Notify(ui.T("cfg.error.t"), ui.T("cfg.error.b", err))
		cfg = config.Default()
	}
	setupLang(cfg)
	if created && os.Getenv("KIRINSGATE_DIR") == "" {
		_ = app.SetAutostart(true)
	}
	app.Logf("Kirins;Gate %s started", version)
	update.Cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	r := app.NewRunner(ctx, cfg)
	r.EnableDaemonServices(version)
	r.G.AdoptHeld(procs.TakeLedger(holdLedgerPath()))
	r.OnConfigError = func(err error) { app.Notify(ui.T("cfg.error.t"), ui.T("cfg.error.b", err)) }
	stats := app.LoadStats()
	speed := app.NewSpeedTracker()
	srv := &ui.Server{G: r.G, Stats: stats, Speed: speed, Version: version}
	if err := srv.Start(ctx); err != nil {
		app.Logf("panel server: %v", err)
	}
	srv.StartExt(ctx)

	done := make(chan struct{})
	go func() { r.Run(); close(done) }()
	go app.PingLoop(ctx, version, func() bool { return r.G.Snapshot(time.Now()).Config.UsagePing == "on" })
	go remoteLoop(ctx, r.G, stats, speed, version)
	go speedLoop(ctx, speed)
	go autoUpdateLoop(ctx, r.G, version)
	go func() {
		for ctx.Err() == nil {
			if app.TG.IsLinked() {
				c, ccancel := context.WithTimeout(ctx, 15*time.Second)
				app.TG.Refresh(c)
				ccancel()
			}
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Minute):
			}
		}
	}()
	stop := func() {
		cancel()
		srv.Shutdown()
		<-done
		app.Logf("Kirins;Gate stopped")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	if !tray {
		r.G.OnChange(func(snap guard.Snapshot, evs []guard.Event) {
			stats.Record(snap.Counters, time.Now())
			ui.HeadlessRender(snap, evs)
		})
		<-sig
		stop()
		return
	}
	openCurrentPanel := func(page string) {
		if err := srv.EnsurePanelInfo(); err != nil {
			app.Logf("panel.json: %v", err)
		}
		if u := srv.PanelURL(page); u != "" {
			if err := openPanelURL(u); err != nil {
				app.Logf("open panel: %v", err)
			}
			return
		}
		ui.OpenPanel(page)
	}
	t := &ui.Tray{G: r.G, Version: version, OnQuit: stop, UpdateCheck: cfg.UpdateCheck, Stats: stats, OpenPanelFn: openCurrentPanel}
	srv.UpdateAvailable, srv.UpdateInfo, srv.InstallUpdate = t.UpdateAvailable, t.UpdateInfo, t.InstallUpdate
	srv.OpenPanel = openCurrentPanel
	t.Onboarding = srv.OnboardingPending
	go func() {
		<-sig
		stop()
		os.Exit(0)
	}()
	t.Run()
}

// remoteLoop pushes sanitized status (no IP!) to the self-hosted cloud server every 15s
// and executes interactive remote commands pressed in Telegram / Web Panel.
func remoteLoop(ctx context.Context, g *guard.Guard, stats *app.Stats, speed *app.SpeedTracker, ver string) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			snap := g.Snapshot(now)
			if !snap.Config.RemoteControl || !app.TG.IsLinked() || app.GetCloudURL() == "" {
				continue
			}
			pts, _ := speed.Snapshot()
			payload := map[string]any{
				"version":        ver,
				"status":         [...]string{"starting", "ok", "frozen", "blocked"}[snap.Status],
				"paused":         snap.Paused(),
				"country":        snap.Country,
				"dns_leak":       snap.DNSLeak,
				"apps":           procs.AppNames(snap.Running),
				"frozen":         snap.Frozen,
				"active_profile": snap.Config.ActiveProfile,
				"profiles":       profileNames(snap.Config),
				"week_days":      stats.Last(7, now),
				"speed":          pts,
			}
			c, cancel := context.WithTimeout(ctx, 12*time.Second)
			cmds, err := app.TG.Heartbeat(c, payload)
			cancel()
			if err != nil {
				continue
			}
			for _, cmd := range cmds {
				applyRemoteCommand(g, cmd)
			}
		}
	}
}

func profileNames(c *config.Config) []string {
	out := make([]string, 0, len(c.RuleProfiles))
	for k := range c.RuleProfiles {
		out = append(out, k)
	}
	return out
}

func applyRemoteCommand(g *guard.Guard, cmd app.RemoteCommand) {
	now := time.Now()
	switch cmd.Action {
	case "pause_15":
		g.Pause(now, 15*time.Minute)
		app.TG.SendAlert("Paused for 15 minutes.", "remote", nil, true)
	case "pause_60":
		g.Pause(now, time.Hour)
		app.TG.SendAlert("Paused for 1 hour.", "remote", nil, true)
	case "unpause":
		g.Unpause(now)
		app.TG.SendAlert("Protection resumed.", "remote", nil, true)
	case "allow_ip":
		if g.AllowCurrentIP(now) {
			app.TG.SendAlert("Current IP allowed.", "remote", nil, true)
		}
	case "allow_country":
		if g.AllowCurrentCountry(now) {
			app.TG.SendAlert("Current country allowed.", "remote", nil, true)
		}
	case "check_now":
		g.CheckNow(now)
	case "close_now":
		g.CloseAppsNow(now)
	case "profile":
		if g.SwitchProfile(now, cmd.Value) {
			app.TG.SendAlert("Switched rule profile to: "+cmd.Value, "remote", nil, true)
		}
	}
}

func speedLoop(ctx context.Context, speed *app.SpeedTracker) {
	// Wait briefly after startup, then measure every 15 minutes.
	select {
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
	}
	for {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		speed.Measure(c)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Minute):
		}
	}
}

// autoUpdateLoop installs signed updates when the user is idle and no protected apps are running.
func autoUpdateLoop(ctx context.Context, g *guard.Guard, curVer string) {
	if curVer == "dev" {
		return
	}
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			snap := g.Snapshot(now)
			cfg := snap.Config
			if !cfg.AutoUpdate || !cfg.UpdateCheck {
				continue
			}
			if cfg.AutoUpdateHour >= 0 && now.Hour() != cfg.AutoUpdateHour {
				continue
			}
			if len(snap.Running) > 0 {
				continue // never disrupt active protected apps
			}
			if power.IdleDuration() < 10*time.Minute {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 2*time.Minute)
			rel, err := update.LatestFrom(c, cfg.Infra.EffectiveUpdateURL())
			cancel()
			if err != nil || !update.Newer(curVer, rel.Version()) {
				continue
			}
			c2, cancel2 := context.WithTimeout(ctx, 5*time.Minute)
			restart, err := update.InstallVerified(c2, rel, cfg.Infra.UpdatePubKey, nil)
			cancel2()
			if err != nil {
				app.Logf("auto-update to %s failed: %v", rel.Version(), err)
				continue
			}
			app.Logf("auto-updated to %s; restarting", rel.Version())
			g.Shutdown()
			if restart != nil {
				_ = restart()
			}
			os.Exit(0)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "kirinsgate:", err)
	os.Exit(1)
}

func cli(args []string) error {
	cfg := config.Default()
	if data, err := os.ReadFile(app.ConfigPath()); err == nil {
		if cfg, err = config.Parse(data); err != nil {
			return fmt.Errorf("%s: %w", app.ConfigPath(), err)
		}
	}
	setupLang(cfg)
	switch args[0] {
	case "status":
		return status(cfg)
	case "allow":
		return allow(cfg, args[1:])
	case "profile":
		return cliProfile(cfg, args[1:])
	case "infra":
		return cliInfra(cfg)
	case "run":
		return runCommand(cfg, args[1:])
	case "config":
		fmt.Println(app.ConfigPath())
		return nil
	case "autostart":
		if len(args) < 2 || (args[1] != "on" && args[1] != "off") {
			return errors.New("usage: kirinsgate autostart on|off")
		}
		return app.SetAutostart(args[1] == "on")
	case "headless":
		run(false)
		return nil
	case "update":
		return selfUpdate(cfg)
	case "panel":
		page := ""
		if len(args) > 1 {
			page = args[1]
		}
		return openPanel(page)
	case "popover":
		return runPopover()
	case "version", "--version", "-v":
		fmt.Println("kirinsgate", version)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

const usage = `Kirins;Gate - open-source kill switch for apps (GPL-3.0).

  kirinsgate                 start in the tray
  kirinsgate status          current IP, country and state
  kirinsgate allow           allow the current IP
  kirinsgate allow 1.2.3.4   allow an IP or a subnet (1.2.3.0/24)
  kirinsgate allow NL        allow a country
  kirinsgate profile [name]  list or switch rule profiles (use "default" for shared allow)
  kirinsgate infra           show resolved self-hosted infrastructure endpoints
  kirinsgate run -- cmd ...  run a single command under Kirins;Gate protection
  kirinsgate config          print the config file path
  kirinsgate autostart on|off
  kirinsgate panel           open the Kirins;Gate panel
  kirinsgate update          install the latest verified release
  kirinsgate headless        run without a tray icon
  kirinsgate version

https://github.com/Kirin-110/kirinsgate
`

func cliInfra(cfg *config.Config) error {
	fmt.Println("Domain:      ", cfg.Infra.Domain)
	fmt.Println("Cloud API:   ", cfg.Infra.EffectiveCloudURL())
	fmt.Println("Update URL:  ", cfg.Infra.EffectiveUpdateURL())
	fmt.Println("DNS Host:    ", cfg.Infra.EffectiveDNSHost())
	fmt.Println("IPv4 checks: ", strings.Join(cfg.EffectiveIPServices(), ", "))
	fmt.Println("IPv6 checks: ", strings.Join(cfg.EffectiveIPv6Services(), ", "))
	fmt.Println("Geo checks:  ", strings.Join(cfg.Infra.EffectiveGeoServices(), ", "))
	fmt.Println("STUN servers:", strings.Join(cfg.Infra.EffectiveSTUNServers(), ", "))
	return nil
}

func cliProfile(cfg *config.Config, args []string) error {
	if len(args) == 0 {
		cur := cfg.ActiveProfile
		if cur == "" {
			cur = "default"
		}
		fmt.Println("Active profile:", cur)
		for name, al := range cfg.RuleProfiles {
			fmt.Printf("  - %s (countries=%v, ips=%v)\n", name, al.Countries, al.IPs)
		}
		return nil
	}
	name := args[0]
	if name == "default" || name == "-" {
		cfg.ActiveProfile = ""
	} else {
		if _, ok := cfg.RuleProfiles[name]; !ok {
			return fmt.Errorf("profile %q not found in config.yaml", name)
		}
		cfg.ActiveProfile = name
	}
	if err := config.Save(app.ConfigPath(), cfg); err != nil {
		return err
	}
	fmt.Println("active profile:", name)
	return nil
}

func status(cfg *config.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	geo := netwatch.NewGeo()
	geo.SetServices(cfg.Infra.EffectiveGeoServices())
	r, err := netwatch.PublicIP(ctx, cfg.EffectiveIPServices(), 4*time.Second, false, cfg.Need())
	if err != nil {
		fmt.Println("IP:         -", "(offline)")
	} else {
		fmt.Println("IP:        ", ui.IPWithCountry(r.IP, geo.Country(ctx, r.IP, 4*time.Second)))
		if len(r.Others) > 0 {
			fmt.Println("            other services say:", strings.Join(r.Others, ", "))
		}
	}
	if r6, err := netwatch.PublicIP(ctx, cfg.EffectiveIPv6Services(), 4*time.Second, true, 1); err == nil {
		fmt.Println("IPv6:      ", ui.IPWithCountry(r6.IP, geo.Country(ctx, r6.IP, 4*time.Second)))
	}
	s, err := app.ReadState()
	running := err == nil && processAlive(s.PID) && time.Since(s.Updated) < 24*time.Hour
	if !running {
		fmt.Println("Kirins;Gate: not running")
	} else {
		fmt.Println("Kirins;Gate:", s.Line)
		if len(s.Apps) > 0 {
			fmt.Println("Apps:      ", strings.Join(s.Apps, ", "))
		}
	}
	fmt.Println("Config:    ", app.ConfigPath())
	return nil
}

func allow(cfg *config.Config, args []string) error {
	var what string
	switch {
	case len(args) == 0:
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		r, err := netwatch.PublicIP(ctx, cfg.EffectiveIPServices(), 4*time.Second, false, cfg.Need())
		if err != nil {
			return errors.New("no internet - nothing to allow")
		}
		cfg.Allow.AddIP(r.IP)
		what = r.IP
		if r6, err := netwatch.PublicIP(ctx, cfg.EffectiveIPv6Services(), 4*time.Second, true, 1); err == nil && cfg.CheckIPv6 {
			cfg.Allow.AddIP(r6.IP)
			what += ", " + r6.IP
		}
	case len(args[0]) == 2 && !strings.ContainsAny(args[0], ".:/"):
		cfg.Allow.AddCountry(args[0])
		what = strings.ToUpper(args[0])
	default:
		if _, err := config.ParseIPOrNet(args[0]); err != nil {
			return err
		}
		cfg.Allow.AddIP(args[0])
		what = args[0]
	}
	if err := config.Save(app.ConfigPath(), cfg); err != nil {
		return err
	}
	fmt.Println("allowed:", what)
	return nil
}

func selfUpdate(cfg *config.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rel, err := update.LatestFrom(ctx, cfg.Infra.EffectiveUpdateURL())
	if err != nil {
		return err
	}
	if !update.Newer(version, rel.Version()) {
		fmt.Println("kirinsgate", version, "is the latest version")
		return nil
	}
	fmt.Println("installing", rel.Version(), "…")
	restart, err := update.InstallVerified(ctx, rel, cfg.Infra.UpdatePubKey, nil)
	if err != nil {
		return err
	}
	fmt.Println("installed", rel.Version())
	if s, err := app.ReadState(); err == nil && processAlive(s.PID) {
		if stopProcess(s.PID) {
			return restart()
		}
		fmt.Println("restart Kirins;Gate (Quit in the menu and open it again) to use it")
	}
	return nil
}

func runPopover() error {
	p, err := ui.ReadPanelInfo()
	if err != nil {
		return errors.New("Kirins;Gate is not running")
	}
	return window.Popover(p.URL+"pop.html?t="+p.Token, os.Stdin)
}

func openPanelURL(u string) error {
	if err := window.Open(u, "Kirins;Gate", ui.T("panel.close"), ui.T("panel.quit")); err != nil {
		return app.OpenURL(u)
	}
	return nil
}

func openPanel(page string) error {
	p, err := ui.ReadPanelInfo()
	if err != nil {
		return errors.New("Kirins;Gate is not running - start it first")
	}
	url := p.URL + "?t=" + p.Token
	if page != "" && !strings.ContainsAny(page, "?#&/") {
		url += "#" + page
	}
	return openPanelURL(url)
}
