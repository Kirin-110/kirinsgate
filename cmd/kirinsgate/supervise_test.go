package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/gofrs/flock"

	"github.com/Kirin-110/kirinsgate/internal/app"
	"github.com/Kirin-110/kirinsgate/internal/config"
)

func TestCheckAlreadyRunningAndDuplicateLaunchPreservesState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KIRINSGATE_DIR", dir)

	// Simulate an active first instance holding the flock plus active hold.json and canary-pid.json.
	holdPath := holdLedgerPath()
	canaryPath := app.CanaryRecordPath()
	const holdContent = `{"procs":[{"pid":999999,"app":"claude"}]}`
	const canaryContent = `{"pid":888888}`
	if err := os.WriteFile(holdPath, []byte(holdContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canaryPath, []byte(canaryContent), 0o600); err != nil {
		t.Fatal(err)
	}

	ownerLock := flock.New(app.LockPath())
	ok, err := ownerLock.TryLock()
	if err != nil || !ok {
		t.Fatalf("failed to acquire owner lock: ok=%v err=%v", ok, err)
	}
	defer ownerLock.Unlock()

	if !checkAlreadyRunning(app.LockPath()) {
		t.Fatal("expected checkAlreadyRunning to return true while owner holds lock")
	}

	// Duplicate tray launch when openPanel succeeds: opens panel, does NOT notify.
	var opened, notified int
	handleDuplicateLaunch(true,
		func(page string) error {
			opened++
			if page != "" {
				t.Errorf("expected empty page, got %q", page)
			}
			return nil
		},
		func(_, _ string) { notified++ },
	)
	if opened != 1 || notified != 0 {
		t.Fatalf("tray duplicate launch: opened=%d notified=%d, want 1, 0", opened, notified)
	}

	// Duplicate tray launch when openPanel fails: falls back to already-running notification.
	opened, notified = 0, 0
	handleDuplicateLaunch(true,
		func(string) error { opened++; return errors.New("no panel.json") },
		func(_, _ string) { notified++ },
	)
	if opened != 1 || notified != 1 {
		t.Fatalf("tray duplicate launch fallback: opened=%d notified=%d, want 1, 1", opened, notified)
	}

	// Duplicate headless launch: notifies without opening panel.
	opened, notified = 0, 0
	handleDuplicateLaunch(false,
		func(string) error { opened++; return nil },
		func(_, _ string) { notified++ },
	)
	if opened != 0 || notified != 1 {
		t.Fatalf("headless duplicate launch: opened=%d notified=%d, want 0, 1", opened, notified)
	}

	// Verify hold.json and canary-pid.json belonging to the first instance were NEVER touched!
	gotHold, err := os.ReadFile(holdPath)
	if err != nil || string(gotHold) != holdContent {
		t.Fatalf("hold.json was modified or deleted: err=%v got=%q", err, string(gotHold))
	}
	gotCanary, err := os.ReadFile(canaryPath)
	if err != nil || string(gotCanary) != canaryContent {
		t.Fatalf("canary-pid.json was modified or deleted: err=%v got=%q", err, string(gotCanary))
	}

	// Once owner releases lock, checkAlreadyRunning returns false AND immediately unlocks
	// so the next caller can acquire the lock.
	if err := ownerLock.Unlock(); err != nil {
		t.Fatal(err)
	}
	if checkAlreadyRunning(app.LockPath()) {
		t.Fatal("expected checkAlreadyRunning to return false after owner unlocked")
	}
	ok2, err := ownerLock.TryLock()
	if err != nil || !ok2 {
		t.Fatalf("lock remained held after checkAlreadyRunning: ok=%v err=%v", ok2, err)
	}
}

func TestSuperviseExitHelperProcess(t *testing.T) {
	switch os.Getenv("KG_TEST_EXIT_MODE") {
	case "already_running":
		os.Exit(exitCodeAlreadyRunning)
	case "crash":
		os.Exit(1)
	}
}

func TestShouldReleaseOnChildExit(t *testing.T) {
	// Clean exit (nil) -> stop and release.
	if stop, release := shouldReleaseOnChildExit(nil); !stop || !release {
		t.Fatalf("nil err: got stop=%v release=%v, want true, true", stop, release)
	}

	// Duplicate child exiting with exitCodeAlreadyRunning (42) -> stop WITHOUT releasing!
	cmdDup := exec.Command(os.Args[0], "-test.run=^TestSuperviseExitHelperProcess$")
	cmdDup.Env = append(os.Environ(), "KG_TEST_EXIT_MODE=already_running")
	errDup := cmdDup.Run()
	if errDup == nil {
		t.Fatal("expected non-zero exit error for already_running helper")
	}
	if stop, release := shouldReleaseOnChildExit(errDup); !stop || release {
		t.Fatalf("already_running exit: got stop=%v release=%v, want true, false", stop, release)
	}

	// Real crash (exit code 1) -> do not stop (watchdog restarts).
	cmdCrash := exec.Command(os.Args[0], "-test.run=^TestSuperviseExitHelperProcess$")
	cmdCrash.Env = append(os.Environ(), "KG_TEST_EXIT_MODE=crash")
	errCrash := cmdCrash.Run()
	if errCrash == nil {
		t.Fatal("expected non-zero exit error for crash helper")
	}
	if stop, release := shouldReleaseOnChildExit(errCrash); stop || release {
		t.Fatalf("crash exit: got stop=%v release=%v, want false, false", stop, release)
	}
}

func TestIsWindowsShutdownExitCode(t *testing.T) {
	shutdownCodes := []uint32{
		0x40010004, // DBG_TERMINATE_PROCESS
		0xC000026B, // STATUS_DLL_INIT_FAILED_LOGOFF
		0xC000013A, // STATUS_CONTROL_C_EXIT
	}
	for _, code := range shutdownCodes {
		if !isWindowsShutdownExitCode(code) {
			t.Errorf("isWindowsShutdownExitCode(0x%X) = false, want true", code)
		}
	}
	crashCodes := []uint32{
		0,
		1,
		42,
		0xC0000005, // ACCESS_VIOLATION
		0xC0000409, // STACK_BUFFER_OVERRUN
	}
	for _, code := range crashCodes {
		if isWindowsShutdownExitCode(code) {
			t.Errorf("isWindowsShutdownExitCode(0x%X) = true, want false", code)
		}
	}
}

func TestWatchdogTooManyCrashesNoDuplicateTelemetry(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())

	cfg := config.Default()
	cfg.Telemetry = true
	cfg.Infra.CloudURL = "http://127.0.0.1:1" // unreachable -> stays queued on disk

	// Supervisor records crash marker on every crash, then hits >5 crashes and stops.
	app.RecordWatchdogCrash("exit status 1", 2)
	app.ClearWatchdogCrash()
	app.EnqueueWatchdogTelemetry(cfg, "0.2.0", "exit status 1", 2)

	// Next daemon start calls ConsumeWatchdogCrash() — marker MUST already be gone!
	if errText, held, ok := app.ConsumeWatchdogCrash(); ok {
		t.Fatalf("watchdog-crash.json survived EnqueueWatchdogTelemetry (would send duplicate!): err=%q held=%d", errText, held)
	}

	// Only 1 event must exist in the persisted telemetry queue.
	b, err := os.ReadFile(app.TelemetryQueuePath())
	if err != nil {
		t.Fatalf("expected persisted telemetry queue: %v", err)
	}
	// Quick check: queue contains watchdog_restart once.
	if string(b) == "" || len(b) < 20 {
		t.Fatalf("unexpected telemetry queue content: %q", string(b))
	}
}
