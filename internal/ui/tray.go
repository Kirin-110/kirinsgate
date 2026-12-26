package ui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
	"github.com/Kirin-110/kirinsgate/internal/update"
)

const (
	historyItems = 12
	customItems  = 10
)

// Tray is the menu bar (macOS) / notification area (Windows, Linux) app.
type Tray struct {
	G           *guard.Guard
	Version     string
	OnQuit      func()
	UpdateCheck bool
	Stats       *app.Stats
	Onboarding  func() bool       // a fresh install: the tray window opens by itself for the first setup
	OpenPanelFn func(page string) // optional override to open panel directly without spawning a subprocess

	mu           sync.Mutex
	lastIcon     string
	lastTip      string
	lastBarTitle string
	lastPaused   *bool
	snap         guard.Snapshot
	haveSnap     bool

	mStatus, mNow, mNow6, mOthers, mAllowed *systray.MenuItem
	mAllowIP, mAllowCountry, mCheck         *systray.MenuItem
	mPause, mP15, mP60, mPForever, mUnpause *systray.MenuItem
	mApps                                   *systray.MenuItem
	appItems                                map[string]*systray.MenuItem
	customs                                 []*systray.MenuItem
	mAddApp                                 *systray.MenuItem
	mHistory                                *systray.MenuItem
	hist                                    []*systray.MenuItem
	mSettings, mLog, mAutostart             *systray.MenuItem
	mBar, mBarIP, mBarCountry, mBarIcon     *systray.MenuItem
	mAbout, mStudio, mQuit                  *systray.MenuItem
	mUpdate, mPanel, mTrust, mDNS, mReport  *systray.MenuItem
	mOpen                                   *systray.MenuItem // "Open Kirins;Gate": the tray window
	pop                                     *popover
	latest                                  update.Release
	installing                              bool
	done, total                             int64
	quitNow                                 chan struct{}
}

// Run blocks on the main thread until Quit.
func (t *Tray) Run() {
	t.quitNow = make(chan struct{})
	systray.Run(t.onReady, func() {})
}

func (t *Tray) onReady() {
	systray.SetTooltip("Kirins;Gate")
	t.lastTip = "Kirins;Gate"
	t.setIcon(guard.Snapshot{Config: config.Default()})

	// On macOS and Windows a click on the icon opens the tray window; the menu
	// (right click) keeps only what's needed without it. Everything else still
	// exists, under a hidden item, so the rest of the code doesn't care.
	compact := popoverSupported()
	var hidden *systray.MenuItem
	if compact {
		t.pop = &popover{
			OnFallback: func() { go t.openPanel("") },
		}
		hidden = systray.AddMenuItem("", "")
		hidden.Hide()
	}
	item := func(title string) *systray.MenuItem {
		if compact {
			return hidden.AddSubMenuItem(title, "")
		}
		return systray.AddMenuItem(title, "")
	}
	itemCheck := func(title string, on bool) *systray.MenuItem {
		if compact {
			return hidden.AddSubMenuItemCheckbox(title, "", on)
		}
		return systray.AddMenuItemCheckbox(title, "", on)
	}
	sep := func() {
		if !compact {
			systray.AddSeparator()
		}
	}

	t.mUpdate = systray.AddMenuItem("", "")
	t.mUpdate.Hide()
	if compact {
		t.mOpen = systray.AddMenuItem(T("open.pop"), "")
	}
	t.mPanel = systray.AddMenuItem(T("panel"), "")
	systray.AddSeparator()
	t.mStatus = item(T("starting"))
	t.mStatus.Disable()
	t.mNow = item(T("now.unknown"))
	t.mNow.Disable()
	t.mNow6 = item("")
	t.mNow6.Disable()
	t.mNow6.Hide()
	t.mOthers = item("")
	t.mOthers.Disable()
	t.mOthers.Hide()
	t.mDNS = item("")
	t.mDNS.Disable()
	t.mDNS.Hide()
	t.mAllowed = item("")
	t.mAllowed.Disable()
	sep()

	t.mAllowIP = item("")
	t.mAllowCountry = item("")
	t.mAllowIP.Hide()
	t.mAllowCountry.Hide()
	t.mTrust = item(T("trust"))
	t.mTrust.Hide()
	t.mCheck = systray.AddMenuItem(T("check"), "")
	t.mPause = systray.AddMenuItem(T("pause"), "")
	t.mP15 = t.mPause.AddSubMenuItem(T("pause.15m"), "")
	t.mP60 = t.mPause.AddSubMenuItem(T("pause.1h"), "")
	t.mPForever = t.mPause.AddSubMenuItem(T("pause.forever"), "")
	t.mUnpause = systray.AddMenuItem(T("unpause"), "")
	t.mUnpause.Hide()
	initPaused := false
	t.lastPaused = &initPaused
	systray.AddSeparator()

	t.mApps = item(T("apps"))
	t.appItems = map[string]*systray.MenuItem{}
	for i, p := range procs.Presets {
		if i > 0 && ((p.CLI && !procs.Presets[i-1].CLI) || (p.Browser && !procs.Presets[i-1].Browser)) {
			t.mApps.AddSeparator()
		}
		t.appItems[p.ID] = t.mApps.AddSubMenuItemCheckbox(p.Name, "", false)
	}
	t.mApps.AddSeparator()
	for i := 0; i < customItems; i++ {
		it := t.mApps.AddSubMenuItem("", "")
		it.Disable()
		it.Hide()
		t.customs = append(t.customs, it)
	}
	t.mAddApp = t.mApps.AddSubMenuItem(T("apps.edit"), "")

	t.mHistory = item(T("history"))
	for i := 0; i < historyItems; i++ {
		it := t.mHistory.AddSubMenuItem("", "")
		it.Disable()
		t.hist = append(t.hist, it)
	}
	t.hist[0].SetTitle(T("history.empty"))
	for _, it := range t.hist[1:] {
		it.Hide()
	}
	sep()

	t.mSettings = item(T("settings"))
	t.mLog = item(T("log"))
	t.mReport = item(T("report"))
	t.mAutostart = itemCheck(T("autostart"), app.AutostartEnabled())
	t.mBar = item(T("menubar"))
	t.mBarIP = t.mBar.AddSubMenuItemCheckbox(T("menubar.ip"), "", false)
	t.mBarCountry = t.mBar.AddSubMenuItemCheckbox(T("menubar.country"), "", false)
	t.mBarIcon = t.mBar.AddSubMenuItemCheckbox(T("menubar.icon"), "", false)
	sep()
	t.mAbout = item(T("about", t.Version))
	t.mStudio = item(T("studio"))
	sep()
	t.mQuit = systray.AddMenuItem(T("quit"), "")
	if compact {
		go t.pop.send("") // start the window now, so the first click is instant too
		if t.Onboarding != nil && t.Onboarding() {
			go func() {
				time.Sleep(4 * time.Second) // the window loads and the first IP check is in
				if !t.pop.send("show") {
					t.openPanel("")
				}
			}()
		}
		systray.SetOnTapped(t.iconClicked)
	}

	t.G.OnChange(t.render)
	t.render(t.G.Snapshot(time.Now()), nil)
	go t.loop()
	if t.UpdateCheck {
		go t.updateLoop()
	}
}

func (t *Tray) loop() {
	appClicks := make(chan string)
	for id, it := range t.appItems {
		go func(id string, it *systray.MenuItem) {
			for range it.ClickedCh {
				appClicks <- id
			}
		}(id, it)
	}
	var openClicks chan struct{} // nil without the tray window: never fires
	if t.mOpen != nil {
		openClicks = t.mOpen.ClickedCh
	}
	setBar := func(v string) {
		t.G.Update(time.Now(), func(c *config.Config) { c.MenuBar = v })
	}
	for {
		select {
		case <-t.mAllowIP.ClickedCh:
			t.G.AllowCurrentIP(time.Now())
		case <-t.mAllowCountry.ClickedCh:
			t.G.AllowCurrentCountry(time.Now())
		case <-t.mPanel.ClickedCh:
			go t.openPanel("")
		case <-openClicks:
			go func() {
				if !t.pop.send("show") {
					t.openPanel("")
				}
			}()
		case <-t.mTrust.ClickedCh:
			t.G.TrustCurrentNetwork(time.Now(), "")
			go t.openPanel("networks") // to give it a name
		case <-t.mReport.ClickedCh:
			_ = app.OpenURL(app.ReportURL(t.Version))
		case <-t.mCheck.ClickedCh:
			t.G.CheckNow(time.Now())
		case <-t.mP15.ClickedCh:
			t.G.Pause(time.Now(), 15*time.Minute)
		case <-t.mP60.ClickedCh:
			t.G.Pause(time.Now(), time.Hour)
		case <-t.mPForever.ClickedCh:
			t.G.Pause(time.Now(), guard.Forever)
		case <-t.mUnpause.ClickedCh:
			t.G.Unpause(time.Now())
		case id := <-appClicks:
			t.G.ToggleApp(time.Now(), id)
		case <-t.mAddApp.ClickedCh:
			_ = app.OpenFile(app.ConfigPath())
		case <-t.mSettings.ClickedCh:
			_ = app.OpenFile(app.ConfigPath())
		case <-t.mLog.ClickedCh:
			_ = app.OpenFile(app.LogPath())
		case <-t.mAutostart.ClickedCh:
			on := !app.AutostartEnabled()
			if err := app.SetAutostart(on); err == nil {
				setChecked(t.mAutostart, on)
			}
		case <-t.mBarIP.ClickedCh:
			setBar("ip")
		case <-t.mBarCountry.ClickedCh:
			setBar("country")
		case <-t.mBarIcon.ClickedCh:
			setBar("icon")
		case <-t.mUpdate.ClickedCh:
			if t.installUpdate() {
				return
			}
		case <-t.quitNow:
			return
		case <-t.mAbout.ClickedCh:
			_ = app.OpenURL(app.RepoURL)
		case <-t.mStudio.ClickedCh:
			_ = app.OpenURL(app.StudioURL)
		case <-t.mQuit.ClickedCh:
			if t.pop != nil {
				t.pop.stop()
			}
			if t.OnQuit != nil {
				t.OnQuit()
			}
			systray.Quit()
			return
		}
	}
}

// iconClicked: a left click on the icon opens the tray window, or the full
// panel if the tray window can't start. Never blocks the systray UI thread.
func (t *Tray) iconClicked() {
	if rightClick() {
		return // macOS reports a right click here too; the menu opens on its own
	}
	go func() {
		if !t.pop.send("toggle") {
			app.Logf("окно в трее не запускается, открываю панель")
			t.openPanel("")
		}
	}()
}

// updateCheckEvery: often enough that a fix reaches people the same day.
const updateCheckEvery = 6 * time.Hour

// updateLoop checks GitHub a minute after start and then every few hours.
func (t *Tray) updateLoop() {
	time.Sleep(time.Minute)
	notified := ""
	for {
		cfg := t.G.Snapshot(time.Now()).Config
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		rel, err := update.LatestFrom(ctx, cfg.Infra.EffectiveUpdateURL())
		cancel()
		if err == nil && update.Newer(t.Version, rel.Version()) {
			t.mu.Lock()
			t.latest = rel
			t.mu.Unlock()
			t.mUpdate.SetTitle("⬆ " + T("update.available", rel.Version()))
			t.mUpdate.Enable()
			t.mUpdate.Show()
			if notified != rel.Version() {
				notified = rel.Version()
				app.Notify(T("update.t", rel.Version()), T("update.b", rel.Version()))
				app.Logf("доступна версия %s", rel.Version())
			}
		}
		time.Sleep(updateCheckEvery)
	}
}

// UpdateAvailable is the newer version found, or "".
func (t *Tray) UpdateAvailable() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if update.Newer(t.Version, t.latest.Version()) {
		return t.latest.Version()
	}
	return ""
}

// UpdateInfo is the newer version with its notes and download progress, or a zero value.
func (t *Tray) UpdateInfo() UpdateInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !update.Newer(t.Version, t.latest.Version()) {
		return UpdateInfo{}
	}
	return UpdateInfo{Version: t.latest.Version(), Notes: update.Notes(update.ReleaseNotes(t.latest.Body)), Page: t.latest.Page,
		Installing: t.installing, Done: t.done, Total: t.total}
}

// InstallUpdate is the panel's "Update" button.
func (t *Tray) InstallUpdate() {
	if t.installUpdate() {
		close(t.quitNow)
	}
}

// installUpdate replaces Kirins;Gate with the new version and restarts it; true means we're exiting.
func (t *Tray) installUpdate() bool {
	t.mu.Lock()
	rel := t.latest
	if rel.Tag == "" || t.installing {
		t.mu.Unlock()
		return false
	}
	t.installing, t.done, t.total = true, 0, 0
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.installing = false
		t.mu.Unlock()
	}()
	t.mUpdate.SetTitle(T("update.installing", rel.Version()))
	t.mUpdate.Disable()
	cfg := t.G.Snapshot(time.Now()).Config
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	restart, err := update.InstallVerified(ctx, rel, cfg.Infra.UpdatePubKey, func(done, total int64) {
		t.mu.Lock()
		t.done, t.total = done, total
		t.mu.Unlock()
	})
	if err != nil {
		app.Logf("обновление не установилось: %v", err)
		app.Notify(T("update.failed.t"), T("update.failed.b", err))
		_ = app.OpenURL(rel.Page)
		t.mUpdate.SetTitle("⬆ " + T("update.available", rel.Version()))
		t.mUpdate.Enable()
		return false
	}
	app.Logf("установлена версия %s, перезапуск", rel.Version())
	if t.OnQuit != nil {
		t.OnQuit() // un-freeze apps before handing over
	}
	_ = restart()
	systray.Quit()
	return true
}

func setChecked(it *systray.MenuItem, on bool) {
	if on {
		it.Check()
	} else {
		it.Uncheck()
	}
}

func showIf(it *systray.MenuItem, on bool) {
	if on {
		it.Show()
	} else {
		it.Hide()
	}
}

// render is called by the guard after every change.
func (t *Tray) render(s guard.Snapshot, evs []guard.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.snap, t.haveSnap = s, true
	cfg := s.Config

	for _, e := range evs {
		line := EventLine(e)
		app.Logf("%s", line[strings.Index(line, " ")+2:])
		if title, body, ok := Notification(e); ok && cfg.Notifications {
			app.Notify(title, body)
		}
		if msg, ok := TelegramText(e); ok {
			switch e.Kind {
			case guard.EvFrozen, guard.EvBlocked:
				app.TG.SendAlert(msg, "vpn", []string{"pause_60", "allow_ip", "allow_country"}, false)
			case guard.EvDNSLeak:
				app.TG.SendAlert(msg, "leaks", nil, false)
			default:
				app.TG.SendAlert(msg, "vpn", nil, false)
			}
		}
	}

	t.setIcon(s)
	if t.Stats != nil {
		t.Stats.Record(s.Counters, time.Now())
	}

	allowed := s.Allowed()
	paused := s.Paused()
	running := procs.AppNames(s.Running)

	// Only mutate visible Pause/Unpause menu items when paused state actually changes,
	// avoiding unnecessary Win32 menu modifications that contend with TrackPopupMenu.
	if t.lastPaused == nil || *t.lastPaused != paused {
		p := paused
		t.lastPaused = &p
		showIf(t.mPause, !paused)
		showIf(t.mUnpause, paused)
	}

	// In compact mode (Windows/macOS), all detailed items live under a hidden submenu
	// and are never shown to the user. Skipping their Win32/Cocoa mutations prevents
	// background Runner ticks from contending with the right-click context menu.
	if !popoverSupported() {
		t.mStatus.SetTitle(dotFor(ToneOf(s)) + " " + StatusLine(s))
		switch {
		case s.Offline:
			t.mNow.SetTitle(T("now.offline"))
		case s.IP == "":
			t.mNow.SetTitle(T("now.unknown"))
		default:
			t.mNow.SetTitle(T("now", IPWithCountry(s.IP, s.Country)))
		}
		showIf(t.mNow6, s.IP6 != "" && cfg.CheckIPv6)
		t.mNow6.SetTitle(T("now6", IPWithCountry(s.IP6, s.Country6)))
		showIf(t.mOthers, len(s.Others) > 0)
		t.mOthers.SetTitle(T("others", strings.Join(s.Others, ", ")))
		t.mAllowed.SetTitle(T("allowed.summary", allowedSummary(cfg.Allow)))
		showIf(t.mDNS, s.DNSLeak)
		t.mDNS.SetTitle(T("dns.leak", IPWithCountry(s.DNS, s.DNSCountry)))
		showIf(t.mTrust, s.NetID != "" && s.Network == "" && !paused)
		if s.Network != "" {
			t.mAllowed.SetTitle(T("trusted.on", s.Network))
		}

		showIf(t.mAllowIP, s.IP != "" && !allowed && !paused && (s.Reason == guard.IPNotAllowed || s.Reason == guard.IPv6Leak))
		t.mAllowIP.SetTitle(T("allow.ip", s.IP))
		showIf(t.mAllowCountry, s.Country != "" && !slices.Contains(cfg.Allow.Countries, s.Country) && !paused)
		t.mAllowCountry.SetTitle(T("allow.country", Country(s.Country)))

		if len(running) > 0 {
			t.mApps.SetTitle(T("apps.running", strings.Join(running, ", ")))
		} else {
			t.mApps.SetTitle(T("apps"))
		}
		for id, it := range t.appItems {
			setChecked(it, slices.Contains(cfg.Apps, id))
		}
		for i, it := range t.customs {
			if i < len(cfg.CustomApps) {
				it.SetTitle("✓ " + T("apps.custom", cfg.CustomApps[i].Name))
				it.Show()
			} else {
				it.Hide()
			}
		}

		if len(s.History) > 0 {
			for i, it := range t.hist {
				j := len(s.History) - 1 - i // newest first
				if j >= 0 {
					it.SetTitle(EventLine(s.History[j]))
					it.Show()
				} else {
					it.Hide()
				}
			}
		}

		// Autostart can also be switched from the CLI, so the tick is re-read every time.
		setChecked(t.mAutostart, app.AutostartEnabled())
		setChecked(t.mBarIP, cfg.MenuBar == "ip")
		setChecked(t.mBarCountry, cfg.MenuBar == "country")
		setChecked(t.mBarIcon, cfg.MenuBar == "icon")
	}

	app.WriteState(app.State{
		Status: statusName(s.Status), Line: StatusLine(s), IP: s.IP, Country: s.Country,
		Allowed: allowed, Apps: running, Frozen: s.Frozen, Paused: paused,
	})
}

func statusName(st guard.Status) string {
	return [...]string{"starting", "ok", "frozen", "blocked"}[st]
}

func dotFor(t Tone) string {
	return map[Tone]string{Gray: "⚪", Green: "🟢", Amber: "🟠", Red: "🔴"}[t]
}

func allowedSummary(a config.Allow) string {
	var parts []string
	if len(a.IPs) > 0 {
		parts = append(parts, T("n.ips", len(a.IPs)))
	}
	if len(a.Countries) > 0 {
		parts = append(parts, T("n.countries", strings.Join(a.Countries, ", ")))
	}
	if len(parts) == 0 {
		return T("allowed.none")
	}
	return strings.Join(parts, ", ")
}

// barText is what sits next to the icon in the macOS menu bar.
func barText(s guard.Snapshot) string {
	mode := s.Config.MenuBar
	if mode == "icon" {
		return ""
	}
	if s.Offline {
		return T("now.offline")[strings.Index(T("now.offline"), ":")+2:]
	}
	if s.IP == "" {
		return "…"
	}
	var b strings.Builder
	if f := Flag(s.Country); f != "" {
		b.WriteString(f + " ")
	}
	if mode == "country" {
		b.WriteString(s.Country)
	} else {
		b.WriteString(s.IP)
	}
	if s.Status == guard.Suspect && s.Reason != guard.NetChanged && !s.Paused() {
		b.WriteString(" · " + Dur(s.GraceLeft))
	}
	return b.String()
}

func tooltipFor(s guard.Snapshot) string {
	tone := ToneOf(s)
	tip := map[Tone]string{Gray: T("tip.paused"), Green: T("tip.ok"), Amber: T("tip.frozen"), Red: T("tip.blocked")}[tone]
	if s.Status == guard.Starting && !s.Paused() {
		tip = "Kirins;Gate: " + T("starting")
	}
	if s.IP != "" && s.Config.MenuBar != "icon" {
		if s.Config.MenuBar == "country" {
			tip += "\n" + Country(s.Country)
		} else {
			tip += "\n" + IPWithCountry(s.IP, s.Country)
		}
	}
	return tip
}

func (t *Tray) setIcon(s guard.Snapshot) {
	tone := ToneOf(s)
	cc := s.Country
	if s.Config.MenuBar == "icon" || s.Offline {
		cc = ""
	}
	key := fmt.Sprint(tone, cc)
	if runtime.GOOS == "darwin" {
		if key != t.lastIcon {
			systray.SetIcon(Dot(tone))
		}
		if bar := barText(s); bar != t.lastBarTitle {
			t.lastBarTitle = bar
			systray.SetTitle(bar)
		}
	} else if key != t.lastIcon {
		if runtime.GOOS == "windows" {
			systray.SetIcon(ICO(Badge(tone, cc, 16), Badge(tone, cc, 32), Badge(tone, cc, 48)))
		} else {
			systray.SetIcon(pngBytes(Badge(tone, cc, 64)))
		}
	}
	t.lastIcon = key

	if tip := tooltipFor(s); tip != t.lastTip {
		t.lastTip = tip
		systray.SetTooltip(tip)
	}
}

// HeadlessRender logs and notifies without a tray icon (kirinsgate headless).
func HeadlessRender(s guard.Snapshot, evs []guard.Event) {
	for _, e := range evs {
		line := EventLine(e)
		fmt.Println(line)
		app.Logf("%s", line[strings.Index(line, " ")+2:])
		if title, body, ok := Notification(e); ok && s.Config.Notifications {
			app.Notify(title, body)
		}
		if msg, ok := TelegramText(e); ok {
			switch e.Kind {
			case guard.EvFrozen, guard.EvBlocked:
				app.TG.SendAlert(msg, "vpn", []string{"pause_60", "allow_ip", "allow_country"}, false)
			case guard.EvDNSLeak:
				app.TG.SendAlert(msg, "leaks", nil, false)
			default:
				app.TG.SendAlert(msg, "vpn", nil, false)
			}
		}
	}
	app.WriteState(app.State{
		Status: statusName(s.Status), Line: StatusLine(s), IP: s.IP, Country: s.Country,
		Allowed: s.Allowed(), Apps: procs.AppNames(s.Running), Frozen: s.Frozen, Paused: s.Paused(),
	})
}

func (t *Tray) openPanel(page string) {
	if t.OpenPanelFn != nil {
		t.OpenPanelFn(page)
		return
	}
	OpenPanel(page)
}

// OpenPanel starts `kirinsgate panel`, which shows the panel window, on a page ("" - the overview).
func OpenPanel(page string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "panel", page)
	cmd.Env = append(os.Environ(), "KIRINSGATE_CHILD=1") // the panel needs no supervisor
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}
