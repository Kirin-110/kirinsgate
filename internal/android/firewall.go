// Package android provides Layer 1 root drivers for the Kirins;Gate Android daemon:
// per-UID iptables/ip6tables firewall chains, Android package/UID resolution,
// /proc-based process freezing and am force-stop, pure-Go DNS bootstrap, stealth
// profile synchronization, HWID derivation, and a token-authenticated localhost IPC API.
package android

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ChainV4 is the dedicated IPv4 OUTPUT chain managed exclusively by Kirins;Gate.
	ChainV4 = "KG_OUT"
	// ChainV6 is the dedicated IPv6 OUTPUT chain managed exclusively by Kirins;Gate.
	ChainV6 = "KG_OUT6"
)

// CmdRunner executes external system binaries (iptables, ip6tables, getprop, am, settings).
// Injected with mocks in unit tests.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner is the default CmdRunner backed by os/exec.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Firewall manages isolated per-UID DROP chains (KG_OUT / KG_OUT6) hooked at the
// head of OUTPUT without touching Android's netd / bw_* / fw_* chains.
type Firewall struct {
	mu       sync.Mutex
	runner   CmdRunner
	ensured  bool
	v4Synced bool
	v6Synced bool
	lastV4   []int
	lastV6   []int
}

// NewFirewall creates a Firewall driver using runner (defaults to ExecRunner).
func NewFirewall(runner CmdRunner) *Firewall {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Firewall{runner: runner}
}

// EnsureChains idempotently creates KG_OUT / KG_OUT6 and inserts jumps at OUTPUT position 1.
func (f *Firewall) EnsureChains(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ensureLocked(ctx)
}

func (f *Firewall) ensureLocked(ctx context.Context) error {
	if err := f.ensureTable(ctx, "iptables", ChainV4); err != nil {
		return err
	}
	if err := f.ensureTable(ctx, "ip6tables", ChainV6); err != nil {
		return err
	}
	f.ensured = true
	return nil
}

func (f *Firewall) ensureTable(ctx context.Context, bin, chain string) error {
	if _, err := f.runner.Run(ctx, bin, "-w", "-L", chain, "-n"); err != nil {
		if out, cerr := f.runner.Run(ctx, bin, "-w", "-N", chain); cerr != nil {
			// Tolerate races where another call created the chain between -L and -N.
			if !strings.Contains(strings.ToLower(string(out)), "chain already exists") {
				return fmt.Errorf("%s -w -N %s: %w (%s)", bin, chain, cerr, strings.TrimSpace(string(out)))
			}
		}
	}
	if _, err := f.runner.Run(ctx, bin, "-w", "-C", "OUTPUT", "-j", chain); err != nil {
		if out, ierr := f.runner.Run(ctx, bin, "-w", "-I", "OUTPUT", "1", "-j", chain); ierr != nil {
			return fmt.Errorf("%s -w -I OUTPUT 1 -j %s: %w (%s)", bin, chain, ierr, strings.TrimSpace(string(out)))
		}
	}
	if _, err := f.runner.Run(ctx, bin, "-w", "-C", chain, "-o", "lo", "-j", "RETURN"); err != nil {
		if out, aerr := f.runner.Run(ctx, bin, "-w", "-A", chain, "-o", "lo", "-j", "RETURN"); aerr != nil {
			return fmt.Errorf("%s -w -A %s -o lo -j RETURN: %w (%s)", bin, chain, aerr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// sanitizeUIDs drops system/root UIDs (< MinAppUID), deduplicates, and sorts ascending.
func sanitizeUIDs(uids []int) []int {
	if len(uids) == 0 {
		return nil
	}
	out := make([]int, 0, len(uids))
	for _, uid := range uids {
		if uid < MinAppUID {
			continue
		}
		out = append(out, uid)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SyncBlockedUIDs atomically updates KG_OUT and KG_OUT6 only when the blocked UID set
// actually changed since the previous sync. System/root UIDs (< 10000) are always ignored
// and loopback (-o lo -j RETURN) is always preserved at the top of each chain.
func (f *Firewall) SyncBlockedUIDs(ctx context.Context, v4UIDs []int, v6UIDs []int) error {
	v4 := sanitizeUIDs(v4UIDs)
	v6 := sanitizeUIDs(v6UIDs)

	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncBlockedUIDsLocked(ctx, v4, v6)
}

func (f *Firewall) syncBlockedUIDsLocked(ctx context.Context, v4 []int, v6 []int) error {
	if !f.ensured {
		if err := f.ensureLocked(ctx); err != nil {
			return err
		}
	}

	if !f.v4Synced || !slices.Equal(f.lastV4, v4) {
		if err := f.applyChain(ctx, "iptables", ChainV4, v4); err != nil {
			return err
		}
		f.lastV4 = append([]int(nil), v4...)
		f.v4Synced = true
	}
	if !f.v6Synced || !slices.Equal(f.lastV6, v6) {
		if err := f.applyChain(ctx, "ip6tables", ChainV6, v6); err != nil {
			return err
		}
		f.lastV6 = append([]int(nil), v6...)
		f.v6Synced = true
	}
	return nil
}

// BlockUIDNow synchronously ensures uid is blocked in both KG_OUT (IPv4) and KG_OUT6 (IPv6).
// Returns nil immediately without invoking iptables when uid < MinAppUID or when uid is
// already present in both active chains. Used by Android's firewall-first Suspect phase
// to cut all network traffic immediately without sending SIGSTOP to foreground UI apps.
func (f *Firewall) BlockUIDNow(uid int) error {
	if uid < MinAppUID {
		return nil
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.ensured && f.v4Synced && f.v6Synced &&
		slices.Contains(f.lastV4, uid) && slices.Contains(f.lastV6, uid) {
		return nil
	}

	nextV4 := sanitizeUIDs(append(append([]int(nil), f.lastV4...), uid))
	nextV6 := sanitizeUIDs(append(append([]int(nil), f.lastV6...), uid))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return f.syncBlockedUIDsLocked(ctx, nextV4, nextV6)
}

func (f *Firewall) applyChain(ctx context.Context, bin, chain string, uids []int) error {
	if out, err := f.runner.Run(ctx, bin, "-w", "-F", chain); err != nil {
		return fmt.Errorf("%s -w -F %s: %w (%s)", bin, chain, err, strings.TrimSpace(string(out)))
	}
	if out, err := f.runner.Run(ctx, bin, "-w", "-A", chain, "-o", "lo", "-j", "RETURN"); err != nil {
		return fmt.Errorf("%s -w -A %s -o lo -j RETURN: %w (%s)", bin, chain, err, strings.TrimSpace(string(out)))
	}
	for _, uid := range uids {
		if uid < MinAppUID {
			continue
		}
		if out, err := f.runner.Run(ctx, bin, "-w", "-A", chain, "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "DROP"); err != nil {
			return fmt.Errorf("%s -w -A %s uid=%d: %w (%s)", bin, chain, uid, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// BlockedUIDs returns copies of the currently blocked IPv4 and IPv6 UID sets.
func (f *Firewall) BlockedUIDs() (v4 []int, v6 []int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.lastV4) > 0 {
		v4 = append([]int(nil), f.lastV4...)
	} else {
		v4 = []int{}
	}
	if len(f.lastV6) > 0 {
		v6 = append([]int(nil), f.lastV6...)
	} else {
		v6 = []int{}
	}
	return v4, v6
}

// Cleanup detaches KG_OUT / KG_OUT6 from OUTPUT, flushes them, and deletes them.
// Safe to call even if chains were already removed.
func (f *Firewall) Cleanup(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.cleanupTable(ctx, "iptables", ChainV4)
	f.cleanupTable(ctx, "ip6tables", ChainV6)

	f.ensured = false
	f.v4Synced = false
	f.v6Synced = false
	f.lastV4 = nil
	f.lastV6 = nil
	return nil
}

func (f *Firewall) cleanupTable(ctx context.Context, bin, chain string) {
	// Remove any jump rules from OUTPUT (bounded loop in case duplicates exist).
	for i := 0; i < 8; i++ {
		if _, err := f.runner.Run(ctx, bin, "-w", "-D", "OUTPUT", "-j", chain); err != nil {
			break
		}
	}
	_, _ = f.runner.Run(ctx, bin, "-w", "-F", chain)
	_, _ = f.runner.Run(ctx, bin, "-w", "-X", chain)
}
