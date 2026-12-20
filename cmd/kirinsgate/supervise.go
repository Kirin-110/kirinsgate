package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gofrs/flock"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/procs"
	"github.com/Kirin-110/kirinsgate/internal/ui"
)

const (
	childEnv               = "KIRINSGATE_CHILD"
	exitCodeAlreadyRunning = 42

	winExitDbgTerminateProcess uint32 = 0x40010004 // DBG_TERMINATE_PROCESS (Windows session shutdown/logoff)
	winExitDllInitFailedLogoff uint32 = 0xC000026B // STATUS_DLL_INIT_FAILED_LOGOFF (system shutting down)
	winExitControlC            uint32 = 0xC000013A // STATUS_CONTROL_C_EXIT
)

func isWindowsShutdownExitCode(code uint32) bool {
	switch code {
	case winExitDbgTerminateProcess, winExitDllInitFailedLogoff, winExitControlC:
		return true
	}
	return false
}

func holdLedgerPath() string { return filepath.Join(app.Dir(), "hold.json") }

// checkAlreadyRunning performs a fast non-blocking flock probe to see if another
// Kirins;Gate instance already holds the daemon lock. If free, the lock is
// released immediately so the real child can acquire it.
func checkAlreadyRunning(lockPath string) bool {
	lock := flock.New(lockPath)
	ok, err := lock.TryLock()
	if err != nil {
		return false
	}
	if ok {
		_ = lock.Unlock()
		return false
	}
	return true
}

func handleDuplicateLaunch(tray bool, openPanelFn func(string) error, notifyFn func(string, string)) {
	if data, err := os.ReadFile(app.ConfigPath()); err == nil {
		if c, err := config.Parse(data); err == nil {
			setupLang(c)
		}
	}
	if tray {
		if err := openPanelFn(""); err == nil {
			return
		}
	}
	notifyFn(ui.T("already.t"), ui.T("already.b"))
}

// shouldReleaseOnChildExit determines whether supervise should stop after a child
// exits and whether it is safe to release the hold ledger and stale canary.
// Exit code 42 means the child never acquired the daemon lock (duplicate launch),
// so the supervisor must exit without touching the running instance's state.
func shouldReleaseOnChildExit(err error) (stop bool, release bool) {
	if err == nil {
		return true, true
	}
	if isOSShutdownExit(err) {
		return true, true
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return true, true
	}
	if exit.ExitCode() == exitCodeAlreadyRunning {
		return true, false
	}
	return false, false
}

// supervise runs Kirins;Gate as a child process and restarts it if it crashes.
// Fail-closed watchdog: if the child exits unexpectedly, the supervisor immediately
// freezes protected apps and keeps them frozen while restarting the child.
func supervise() bool {
	if os.Getenv(childEnv) != "" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	var crashes []time.Time
	for {
		cmd := exec.Command(exe, os.Args[1:]...)
		cmd.Env = append(os.Environ(), childEnv+"=1")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			return false
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		var err error
		select {
		case err = <-done:
		case s := <-sig:
			_ = cmd.Process.Signal(s)
			<-done
			procs.ReleaseLedger(holdLedgerPath())
			procs.ReleaseStaleCanary(app.CanaryRecordPath())
			return true
		}
		if stop, release := shouldReleaseOnChildExit(err); stop {
			if release {
				procs.ReleaseLedger(holdLedgerPath())
				procs.ReleaseStaleCanary(app.CanaryRecordPath())
			}
			return true
		}

		// Fail-closed: hold protected apps immediately while restarting the daemon.
		var heldCount int
		var lastCfg *config.Config
		if data, rerr := os.ReadFile(app.ConfigPath()); rerr == nil {
			if cfg, perr := config.Parse(data); perr == nil {
				lastCfg = cfg
				held := procs.FreezeTargets(cfg, os.Getpid(), holdLedgerPath())
				heldCount = len(held)
				if heldCount > 0 {
					app.Logf("watchdog: held %d protected processes after crash (%v)", heldCount, err)
				}
			}
		}
		procs.ReleaseStaleCanary(app.CanaryRecordPath())
		app.RecordWatchdogCrash(err.Error(), heldCount)

		now := time.Now()
		crashes = append(crashes, now)
		for len(crashes) > 0 && now.Sub(crashes[0]) > time.Minute {
			crashes = crashes[1:]
		}
		app.Logf("Kirins;Gate crashed (%v), restarting", err)
		if len(crashes) > 5 {
			app.Logf("Kirins;Gate crashed too many times, stopping (releasing held apps)")
			app.ClearWatchdogCrash()
			app.EnqueueWatchdogTelemetry(lastCfg, version, err.Error(), heldCount)
			procs.ReleaseLedger(holdLedgerPath())
			app.Notify(ui.T("crash.t"), ui.T("crash.b", app.LogPath()))
			return true
		}
		time.Sleep(time.Second)
	}
}
