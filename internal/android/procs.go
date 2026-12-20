package android

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/guard"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

const (
	defaultProcRoot   = "/proc"
	packagesCacheTTL  = 2 * time.Second
	amForceStopTimeout = 5 * time.Second
)

// Procs implements procs.Controller for rooted Android devices using `/proc`,
// `/data/system/packages.list`, POSIX SIGSTOP/SIGCONT/SIGKILL, and `am force-stop`.
type Procs struct {
	procRoot     string
	packagesPath string
	runner       CmdRunner
	selfPID      int
	selfPPID     int
	signalFn     func(pid int, sig procSignal, verifyFn func() bool) error
	dirUIDFn     func(os.FileInfo) (int, bool)

	mu         sync.Mutex
	fw         *Firewall
	canaryPID  int
	sigstopped map[int]bool
	pidUID     map[int]int
	pkgCache   map[string]int
	pkgCacheAt time.Time
}

// NewProcs creates an Android procs.Controller reading `/proc` and `/data/system/packages.list`.
func NewProcs(runner CmdRunner) *Procs {
	return NewProcsWithRoot(defaultProcRoot, DefaultPackagesListPath, runner)
}

// NewProcsWithRoot creates an Android procs.Controller with injectable procRoot and
// packagesPath (used in unit tests).
func NewProcsWithRoot(procRoot, packagesPath string, runner CmdRunner) *Procs {
	if strings.TrimSpace(procRoot) == "" {
		procRoot = defaultProcRoot
	}
	if strings.TrimSpace(packagesPath) == "" {
		packagesPath = DefaultPackagesListPath
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	var dirUIDFn func(os.FileInfo) (int, bool)
	if procRoot == defaultProcRoot {
		dirUIDFn = procDirUID
	}
	return &Procs{
		procRoot:     procRoot,
		packagesPath: packagesPath,
		runner:       runner,
		selfPID:      os.Getpid(),
		selfPPID:     os.Getppid(),
		signalFn:     sendOSSignal,
		dirUIDFn:     dirUIDFn,
		sigstopped:   map[int]bool{},
		pidUID:       map[int]int{},
	}
}

// SetFirewall attaches the per-UID iptables/ip6tables Firewall so Freeze() can
// enforce kernel-level UID DROP during Suspect without sending SIGSTOP to foreground
// Android UI apps (avoiding 5s InputDispatcher ANRs). If firewall blocking fails,
// Freeze() falls back fail-closed to SIGSTOP.
func (c *Procs) SetFirewall(fw *Firewall) {
	c.mu.Lock()
	c.fw = fw
	c.mu.Unlock()
}

// SetCanaryPID explicitly registers the daemon's canary child PID so Freeze/Resume may
// touch that PID even though it runs under the daemon's UID (< 10000).
func (c *Procs) SetCanaryPID(pid int) {
	c.mu.Lock()
	if pid <= 1 || pid == c.selfPID || pid == c.selfPPID {
		pid = 0
	}
	c.canaryPID = pid
	c.mu.Unlock()
}

// Packages returns the cached package -> UID mapping from packages.list (refreshed every 2s).
func (c *Procs) Packages() map[string]int {
	c.mu.Lock()
	if c.pkgCache != nil && time.Since(c.pkgCacheAt) < packagesCacheTTL {
		cp := make(map[string]int, len(c.pkgCache))
		for k, v := range c.pkgCache {
			cp[k] = v
		}
		c.mu.Unlock()
		return cp
	}
	c.mu.Unlock()

	pkgs, err := ReadPackagesList(c.packagesPath)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pkgCache != nil {
			cp := make(map[string]int, len(c.pkgCache))
			for k, v := range c.pkgCache {
				cp[k] = v
			}
			return cp
		}
		return map[string]int{}
	}

	c.mu.Lock()
	c.pkgCache = pkgs
	c.pkgCacheAt = time.Now()
	cp := make(map[string]int, len(pkgs))
	for k, v := range pkgs {
		cp[k] = v
	}
	c.mu.Unlock()
	return cp
}

// List enumerates running Android user-app processes (UID >= 10000) from procRoot.
// It also includes the daemon's own PID and its `--canary` child so guard.Guard can
// locate and freeze/resume the canary while procs.Filter always excludes self and children.
func (c *Procs) List() ([]procs.Proc, error) {
	ents, err := os.ReadDir(c.procRoot)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	canaryPID := c.canaryPID
	c.mu.Unlock()

	out := make([]procs.Proc, 0, 64)
	seenUIDs := make(map[int]int, 64)
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == c.selfPPID {
			continue
		}

		// Fast path: stat /proc/<pid> owner UID and skip root/system processes (< 10000)
		// without opening status/stat/cmdline, while always preserving selfPID and canaryPID.
		isSelf := pid == c.selfPID
		isKnownCanary := canaryPID > 1 && pid == canaryPID
		if c.dirUIDFn != nil && !isSelf && !isKnownCanary {
			if info, ierr := e.Info(); ierr == nil {
				if dirUID, ok := c.dirUIDFn(info); ok && dirUID < MinAppUID {
					continue
				}
			}
		}

		dir := filepath.Join(c.procRoot, e.Name())
		uid, ppid, comm, ok := readProcStatus(dir)
		if !ok {
			continue
		}
		statPPID, start := readProcStat(dir)
		if ppid == 0 {
			ppid = statPPID
		}
		basePkg, fullArgs := readProcCmdline(dir)

		isCanary := isKnownCanary || (ppid == c.selfPID && strings.Contains(fullArgs, "--canary"))

		if isSelf || isCanary {
			name := basePkg
			if name == "" {
				name = comm
			}
			out = append(out, procs.Proc{
				PID:   pid,
				PPID:  ppid,
				Start: start,
				Name:  name,
				Path:  basePkg,
				Args:  fullArgs,
			})
			continue
		}

		// Strictly skip root/system UIDs, parent PID, and protected OS/GMS packages.
		if uid < MinAppUID || pid == c.selfPPID {
			continue
		}
		name := basePkg
		if name == "" {
			name = comm
		}
		if name == "" || IsBlockedSystemPackage(name) {
			continue
		}
		seenUIDs[pid] = uid
		out = append(out, procs.Proc{
			PID:   pid,
			PPID:  ppid,
			Start: start,
			Name:  name,
			Path:  basePkg,
			Args:  fullArgs,
		})
	}
	c.mu.Lock()
	c.pidUID = seenUIDs
	c.mu.Unlock()
	return out, nil
}

func readProcStatus(dir string) (uid int, ppid int, name string, ok bool) {
	f, err := os.Open(filepath.Join(dir, "status"))
	if err != nil {
		return 0, 0, "", false
	}
	defer f.Close()

	uid = -1
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Name:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "PPid:"):
			ppid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				if v, err := strconv.Atoi(fields[0]); err == nil {
					uid = v
				}
			}
		}
	}
	if uid < 0 {
		return 0, 0, "", false
	}
	return uid, ppid, name, true
}

func readProcCmdline(dir string) (basePkg string, fullArgs string) {
	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil || len(raw) == 0 {
		return "", ""
	}
	raw = bytes.TrimRight(raw, "\x00")
	if len(raw) == 0 {
		return "", ""
	}
	parts := bytes.Split(raw, []byte{0})
	argv0 := strings.TrimSpace(string(parts[0]))
	basePkg = argv0
	if i := strings.IndexByte(basePkg, ':'); i >= 0 {
		basePkg = basePkg[:i]
	}
	var tokens []string
	for _, part := range parts {
		if s := strings.TrimSpace(string(part)); s != "" {
			tokens = append(tokens, s)
		}
	}
	return basePkg, strings.Join(tokens, " ")
}

// readProcStat reads parent PID (field 4) and start time in clock ticks (field 22)
// from /proc/<pid>/stat.
func readProcStat(dir string) (ppid int, start int64) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, 0
	}
	ppid, _ = strconv.Atoi(f[1])
	start, _ = strconv.ParseInt(f[19], 10, 64)
	return ppid, start
}

func (c *Procs) resolveTarget(p procs.Proc, allowCanary bool) (uid int, isCanary bool, allowed bool) {
	if p.PID <= 1 || p.PID == c.selfPID || p.PID == c.selfPPID {
		return 0, false, false
	}
	dir := filepath.Join(c.procRoot, strconv.Itoa(p.PID))
	uid, ppid, comm, ok := readProcStatus(dir)
	if !ok {
		return 0, false, false
	}
	if p.Start != 0 {
		_, curStart := readProcStat(dir)
		if curStart != 0 && curStart != p.Start {
			return 0, false, false
		}
	}
	basePkg, fullArgs := readProcCmdline(dir)
	if uid < MinAppUID {
		if !allowCanary {
			return uid, false, false
		}
		c.mu.Lock()
		canaryPID := c.canaryPID
		c.mu.Unlock()
		if (canaryPID > 1 && p.PID == canaryPID) || (ppid == c.selfPID && strings.Contains(fullArgs, "--canary")) {
			return uid, true, true
		}
		return uid, false, false
	}
	name := basePkg
	if name == "" {
		name = comm
	}
	if IsBlockedSystemPackage(name) {
		return uid, false, false
	}
	return uid, false, true
}

func (c *Procs) isAllowedTarget(p procs.Proc, allowCanary bool) bool {
	_, _, ok := c.resolveTarget(p, allowCanary)
	return ok
}

func (c *Procs) verifySameStart(p procs.Proc) func() bool {
	return func() bool {
		if p.Start == 0 {
			return true
		}
		dir := filepath.Join(c.procRoot, strconv.Itoa(p.PID))
		_, curStart := readProcStat(dir)
		return curStart == p.Start
	}
}

func (c *Procs) packageNameFor(p procs.Proc) string {
	dir := filepath.Join(c.procRoot, strconv.Itoa(p.PID))
	if basePkg, _ := readProcCmdline(dir); IsPackageName(basePkg) && !IsBlockedSystemPackage(basePkg) {
		return basePkg
	}
	for _, cand := range []string{p.Path, p.Name} {
		if i := strings.IndexByte(cand, ':'); i >= 0 {
			cand = cand[:i]
		}
		if IsPackageName(cand) && !IsBlockedSystemPackage(cand) {
			return cand
		}
	}
	return ""
}

// Freeze holds a target process during Suspect:
//   - For the internal --canary process: always sends SIGSTOP so canary freeze verification works.
//   - For Android user apps (UID >= 10000): prefers kernel-level per-UID iptables/ip6tables DROP
//     via Firewall.BlockUIDNow(uid) so network traffic is cut immediately without triggering
//     Android's 5s InputDispatcher ANR dialog. Falls back fail-closed to SIGSTOP if the firewall
//     is unavailable or returns an error.
func (c *Procs) Freeze(p procs.Proc) error {
	uid, isCanary, ok := c.resolveTarget(p, true)
	if !ok {
		return nil
	}
	if isCanary {
		err := c.signalFn(p.PID, sigStop, c.verifySameStart(p))
		if err == nil {
			c.mu.Lock()
			c.sigstopped[p.PID] = true
			c.mu.Unlock()
		}
		return err
	}

	c.mu.Lock()
	fw := c.fw
	if uid < MinAppUID {
		uid = c.pidUID[p.PID]
	}
	c.mu.Unlock()

	if fw != nil && uid >= MinAppUID {
		if err := fw.BlockUIDNow(uid); err == nil {
			return nil
		}
	}

	// Fail-closed fallback: firewall unavailable or failed -> SIGSTOP the process.
	err := c.signalFn(p.PID, sigStop, c.verifySameStart(p))
	if err == nil {
		c.mu.Lock()
		c.sigstopped[p.PID] = true
		c.mu.Unlock()
	}
	return err
}

// Resume wakes a process via SIGCONT only if it is the canary or was actually SIGSTOP'd.
// Firewall-only held apps need no SIGCONT (KG_OUT/KG_OUT6 rules are cleared by SyncFirewallFromSnapshot).
func (c *Procs) Resume(p procs.Proc) error {
	_, isCanary, ok := c.resolveTarget(p, true)
	c.mu.Lock()
	wasStopped := c.sigstopped[p.PID]
	delete(c.sigstopped, p.PID)
	c.mu.Unlock()

	if !ok {
		return nil
	}
	if !isCanary && !wasStopped {
		return nil
	}
	return c.signalFn(p.PID, sigCont, c.verifySameStart(p))
}

// Close terminates an Android app cleanly using `am force-stop <package>` (which also
// stops background services/jobs), falling back to SIGKILL if the process remains alive
// or if `am` fails. Never touches UID < 10000 or canary.
func (c *Procs) Close(p procs.Proc) error {
	if !c.isAllowedTarget(p, false) {
		return nil
	}
	c.mu.Lock()
	delete(c.sigstopped, p.PID)
	c.mu.Unlock()
	pkg := c.packageNameFor(p)
	if pkg != "" {
		ctx, cancel := context.WithTimeout(context.Background(), amForceStopTimeout)
		_, err := c.runner.Run(ctx, "am", "force-stop", pkg)
		cancel()
		if err == nil {
			// Check if process is still present with the same start time; if gone, we're done.
			if !c.isAllowedTarget(p, false) {
				return nil
			}
		}
	}
	return c.signalFn(p.PID, sigKill, c.verifySameStart(p))
}

// Kill immediately terminates a target app process with SIGKILL and runs `am force-stop`
// when a package name is known so Android does not auto-respawn its services.
func (c *Procs) Kill(p procs.Proc) error {
	if !c.isAllowedTarget(p, false) {
		return nil
	}
	c.mu.Lock()
	delete(c.sigstopped, p.PID)
	c.mu.Unlock()
	pkg := c.packageNameFor(p)
	err := c.signalFn(p.PID, sigKill, c.verifySameStart(p))
	if pkg != "" {
		ctx, cancel := context.WithTimeout(context.Background(), amForceStopTimeout)
		_, _ = c.runner.Run(ctx, "am", "force-stop", pkg)
		cancel()
	}
	return err
}

// SyncFirewallFromSnapshot computes which protected app UIDs should be blocked in
// KG_OUT (IPv4) and KG_OUT6 (IPv6) from the current Guard snapshot and syncs Firewall.
//
// Rules:
//   - When paused or on a trusted network: removes all UID DROP rules.
//   - Otherwise, for every guard group in Starting / Suspect / Blocked: adds all UIDs
//     belonging to that group's packages to both v4UIDs and v6UIDs.
//   - When CheckIPv6 is enabled and snap.Reason == guard.IPv6Leak: keeps all protected
//     app UIDs blocked in v6UIDs.
func SyncFirewallFromSnapshot(ctx context.Context, fw *Firewall, snap guard.Snapshot, pkgUIDs map[string]int) error {
	if fw == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	if snap.Paused() || snap.Network != "" {
		return fw.SyncBlockedUIDs(ctx, nil, nil)
	}

	groupPkgs := GroupPackages(snap.Config)
	var v4UIDs, v6UIDs []int
	for _, gr := range snap.Groups {
		if gr.Status != guard.Starting && gr.Status != guard.Suspect && gr.Status != guard.Blocked {
			continue
		}
		for _, pkg := range groupPkgs[gr.Key] {
			if uid, _, ok := LookupPackageUID(pkgUIDs, pkg); ok && uid >= MinAppUID {
				v4UIDs = append(v4UIDs, uid)
				v6UIDs = append(v6UIDs, uid)
			}
		}
	}
	if snap.Config != nil && snap.Config.CheckIPv6 && snap.Reason == guard.IPv6Leak {
		for _, pkg := range PackagesForConfig(snap.Config) {
			if uid, _, ok := LookupPackageUID(pkgUIDs, pkg); ok && uid >= MinAppUID {
				v6UIDs = append(v6UIDs, uid)
			}
		}
	}
	return fw.SyncBlockedUIDs(ctx, v4UIDs, v6UIDs)
}
