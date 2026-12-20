package android

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

func writeFakeProc(t *testing.T, procRoot string, pid, ppid, uid int, comm, cmdline string, startTicks int64) {
	t.Helper()
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, uid, uid, uid, uid)
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	// Fields after ")": state(3), ppid(4), pgrp(5)..utime..starttime(22) -> 20 fields where f[1]=ppid, f[19]=start
	stat := fmt.Sprintf("%d (%s) S %d 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %d 0\n", pid, comm, ppid, startTicks)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAndroidProcsListFreezeResumeCloseAndPIDReuse(t *testing.T) {
	procRoot := t.TempDir()
	pkgFile := filepath.Join(t.TempDir(), "packages.list")
	_ = os.WriteFile(pkgFile, []byte("com.anthropic.claude 10201 0 /data/user/0/com.anthropic.claude default\n"), 0o644)

	// Fake daemon self=500, parent=100, canary=501 (UID 0 with --canary).
	writeFakeProc(t, procRoot, 100, 1, 0, "init_parent", "/system/bin/sh\x00", 10)
	writeFakeProc(t, procRoot, 500, 100, 0, "kirinsgate-andr", "/data/adb/modules/kirinsgate/bin/kirinsgate-android\x00daemon\x00", 20)
	writeFakeProc(t, procRoot, 501, 500, 0, "kirinsgate-andr", "/data/adb/modules/kirinsgate/bin/kirinsgate-android\x00--canary\x00", 25)
	// System processes that MUST be filtered out.
	writeFakeProc(t, procRoot, 600, 1, 1000, "system_server", "system_server\x00", 30)
	writeFakeProc(t, procRoot, 601, 1, 10123, "gms", "com.google.android.gms\x00", 35)
	// Protected user app main process + background service process.
	writeFakeProc(t, procRoot, 700, 200, 10201, "anthropic.claud", "com.anthropic.claude\x00", 4000)
	writeFakeProc(t, procRoot, 701, 200, 10201, "claude:push", "com.anthropic.claude:push\x00", 4100)

	runner := &mockCmdRunner{}
	ctrl := NewProcsWithRoot(procRoot, pkgFile, runner)
	ctrl.selfPID = 500
	ctrl.selfPPID = 100

	var signaled []string
	ctrl.signalFn = func(pid int, sig procSignal, verifyFn func() bool) error {
		if verifyFn != nil && !verifyFn() {
			return nil
		}
		signaled = append(signaled, fmt.Sprintf("%d:%d", pid, sig))
		return nil
	}

	list, err := ctrl.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	var pids []int
	byPID := map[int]procs.Proc{}
	for _, p := range list {
		pids = append(pids, p.PID)
		byPID[p.PID] = p
	}
	for _, forbidden := range []int{100, 600, 601} {
		if slices.Contains(pids, forbidden) {
			t.Fatalf("forbidden pid %d appeared in List(): %+v", forbidden, list)
		}
	}
	if byPID[700].Name != "com.anthropic.claude" || byPID[700].Start != 4000 {
		t.Fatalf("unexpected pid 700: %+v", byPID[700])
	}
	if byPID[701].Name != "com.anthropic.claude" || byPID[701].Args != "com.anthropic.claude:push" {
		t.Fatalf("expected :push suffix stripped to base package, got %+v", byPID[701])
	}

	// Freeze & Resume on normal app PID 700 works.
	if err := ctrl.Freeze(byPID[700]); err != nil {
		t.Fatalf("Freeze(700): %v", err)
	}
	if err := ctrl.Resume(byPID[700]); err != nil {
		t.Fatalf("Resume(700): %v", err)
	}
	// Freeze on canary PID 501 works, but Close on canary MUST be refused.
	if err := ctrl.Freeze(byPID[501]); err != nil {
		t.Fatalf("Freeze(canary 501): %v", err)
	}
	if err := ctrl.Close(byPID[501]); err != nil {
		t.Fatalf("Close(canary 501): %v", err)
	}
	// Freeze on system_server (600), GMS (601), self (500), and parent (100) MUST be ignored.
	_ = ctrl.Freeze(procs.Proc{PID: 600, Start: 30})
	_ = ctrl.Freeze(procs.Proc{PID: 601, Start: 35})
	_ = ctrl.Freeze(procs.Proc{PID: 500, Start: 20})
	_ = ctrl.Freeze(procs.Proc{PID: 100, Start: 10})

	// PID reuse protection: wrong Start time for PID 700 MUST NOT signal.
	stale := byPID[700]
	stale.Start = 999999
	_ = ctrl.Freeze(stale)

	wantSig := []string{
		fmt.Sprintf("700:%d", sigStop),
		fmt.Sprintf("700:%d", sigCont),
		fmt.Sprintf("501:%d", sigStop),
	}
	if !slices.Equal(signaled, wantSig) {
		t.Fatalf("signals = %v, want %v", signaled, wantSig)
	}

	// Close on PID 700 runs `am force-stop com.anthropic.claude` and falls back to SIGKILL if still alive.
	signaled = nil
	runner.reset()
	if err := ctrl.Close(byPID[700]); err != nil {
		t.Fatalf("Close(700): %v", err)
	}
	if cmds := runner.snapshot(); !slices.Equal(cmds, []string{"am force-stop com.anthropic.claude"}) {
		t.Fatalf("Close commands = %v, want [am force-stop com.anthropic.claude]", cmds)
	}
	if !slices.Equal(signaled, []string{fmt.Sprintf("700:%d", sigKill)}) {
		t.Fatalf("expected SIGKILL fallback while fake proc still exists, got %v", signaled)
	}
}

func TestAndroidProcsFastDirUIDSkipPreservesSelfAndCanary(t *testing.T) {
	procRoot := t.TempDir()

	// Create self (500, UID 0), canary (501, UID 0), user app (700, UID 10201),
	// and an unrelated root process (800, UID 0) whose directory exists WITHOUT status file
	// (if List() skips it via dirUIDFn, it won't even open /proc/800/status!).
	writeFakeProc(t, procRoot, 500, 100, 0, "kirinsgate-andr", "/data/adb/modules/kirinsgate/bin/kirinsgate-android\x00daemon\x00", 20)
	writeFakeProc(t, procRoot, 501, 500, 0, "kirinsgate-andr", "/data/adb/modules/kirinsgate/bin/kirinsgate-android\x00--canary\x00", 25)
	writeFakeProc(t, procRoot, 700, 200, 10201, "anthropic.claud", "com.anthropic.claude\x00", 4000)
	if err := os.MkdirAll(filepath.Join(procRoot, "800"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Also create a real-looking system process 801 with status UID 0 to confirm dirUIDFn skips it.
	writeFakeProc(t, procRoot, 801, 1, 0, "kworker", "kworker\x00", 5)

	ctrl := NewProcsWithRoot(procRoot, filepath.Join(t.TempDir(), "packages.list"), &mockCmdRunner{})
	ctrl.selfPID = 500
	ctrl.selfPPID = 100

	// Simulate kernel Stat_t.Uid per /proc/<pid> directory.
	uidByName := map[string]int{
		"500": 0,
		"501": 0,
		"700": 10201,
		"800": 0,
		"801": 0,
	}
	ctrl.dirUIDFn = func(info os.FileInfo) (int, bool) {
		u, ok := uidByName[info.Name()]
		return u, ok
	}

	// Verify Guard.SetCanaryPID forwards canaryPID directly to android.Procs.
	g := guard.New(config.Default(), guard.Deps{
		Fingerprint: func() string { return "fp" },
		StartProbe:  func(*config.Config) {},
		Procs:       ctrl,
		Self:        500,
	})
	g.SetCanaryPID(501)

	list, err := ctrl.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	var gotPIDs []int
	for _, p := range list {
		gotPIDs = append(gotPIDs, p.PID)
	}
	slices.Sort(gotPIDs)
	wantPIDs := []int{500, 501, 700}
	if !slices.Equal(gotPIDs, wantPIDs) {
		t.Fatalf("List PIDs = %v, want %v (must include self, canary, app; skip system)", gotPIDs, wantPIDs)
	}
}

func TestAndroidProcsFirewallFirstFreezeAndFailClosedFallback(t *testing.T) {
	procRoot := t.TempDir()
	writeFakeProc(t, procRoot, 500, 100, 0, "kirinsgate-andr", "/bin/kirinsgate-android\x00daemon\x00", 20)
	writeFakeProc(t, procRoot, 501, 500, 0, "kirinsgate-andr", "/bin/kirinsgate-android\x00--canary\x00", 25)
	writeFakeProc(t, procRoot, 700, 200, 10202, "openai.chatgpt", "com.openai.chatgpt\x00", 4000)

	fwFail := false
	fwRunner := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if fwFail {
				return []byte("iptables failed"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	fw := NewFirewall(fwRunner)
	fw.ensured = true

	ctrl := NewProcsWithRoot(procRoot, filepath.Join(t.TempDir(), "packages.list"), &mockCmdRunner{})
	ctrl.selfPID = 500
	ctrl.selfPPID = 100
	ctrl.SetCanaryPID(501)
	ctrl.SetFirewall(fw)

	var signaled []string
	ctrl.signalFn = func(pid int, sig procSignal, verifyFn func() bool) error {
		if verifyFn != nil && !verifyFn() {
			return nil
		}
		signaled = append(signaled, fmt.Sprintf("%d:%d", pid, sig))
		return nil
	}

	appProc := procs.Proc{PID: 700, Start: 4000, Name: "com.openai.chatgpt"}
	canaryProc := procs.Proc{PID: 501, Start: 25, Name: "/bin/kirinsgate-android"}

	// 1. Healthy firewall: Freeze(appProc) blocks UID 10202 in iptables/ip6tables and sends ZERO SIGSTOP!
	if err := ctrl.Freeze(appProc); err != nil {
		t.Fatalf("Freeze(app) with healthy firewall: %v", err)
	}
	if len(signaled) != 0 {
		t.Fatalf("expected NO SIGSTOP for foreground UI app when firewall succeeds, got %v", signaled)
	}
	v4, v6 := fw.BlockedUIDs()
	if !slices.Equal(v4, []int{10202}) || !slices.Equal(v6, []int{10202}) {
		t.Fatalf("expected UID 10202 blocked in v4+v6, got (%v, %v)", v4, v6)
	}
	// Resume(appProc) after firewall-only hold sends NO spurious SIGCONT.
	if err := ctrl.Resume(appProc); err != nil {
		t.Fatalf("Resume(app) firewall-only: %v", err)
	}
	if len(signaled) != 0 {
		t.Fatalf("expected NO SIGCONT for firewall-only app, got %v", signaled)
	}

	// 2. Canary ALWAYS gets SIGSTOP on Freeze and SIGCONT on Resume (even with healthy firewall).
	if err := ctrl.Freeze(canaryProc); err != nil {
		t.Fatalf("Freeze(canary): %v", err)
	}
	if err := ctrl.Resume(canaryProc); err != nil {
		t.Fatalf("Resume(canary): %v", err)
	}
	wantCanary := []string{fmt.Sprintf("501:%d", sigStop), fmt.Sprintf("501:%d", sigCont)}
	if !slices.Equal(signaled, wantCanary) {
		t.Fatalf("canary signals = %v, want %v", signaled, wantCanary)
	}

	// 3. Failing firewall: Freeze(appProc) MUST fail-closed to SIGSTOP, and Resume MUST send SIGCONT.
	signaled = nil
	fw.v4Synced = false
	fw.v6Synced = false
	fw.lastV4 = nil
	fw.lastV6 = nil
	fwFail = true

	if err := ctrl.Freeze(appProc); err != nil {
		t.Fatalf("Freeze(app) fail-closed fallback: %v", err)
	}
	if err := ctrl.Resume(appProc); err != nil {
		t.Fatalf("Resume(app) after fallback SIGSTOP: %v", err)
	}
	wantFallback := []string{fmt.Sprintf("700:%d", sigStop), fmt.Sprintf("700:%d", sigCont)}
	if !slices.Equal(signaled, wantFallback) {
		t.Fatalf("fallback signals = %v, want %v", signaled, wantFallback)
	}
}
