package android

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
)

type mockCmdRunner struct {
	mu   sync.Mutex
	cmds []string
	fn   func(name string, args []string) ([]byte, error)
}

func (m *mockCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	full := name + " " + strings.Join(args, " ")
	m.mu.Lock()
	m.cmds = append(m.cmds, full)
	fn := m.fn
	m.mu.Unlock()
	if fn != nil {
		return fn(name, args)
	}
	return nil, nil
}

func (m *mockCmdRunner) reset() {
	m.mu.Lock()
	m.cmds = nil
	m.mu.Unlock()
}

func (m *mockCmdRunner) snapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.cmds...)
}

func TestFirewallEnsureSyncDedupAndCleanup(t *testing.T) {
	ctx := context.Background()
	chains := map[string]bool{}
	jumps := map[string]bool{}
	loRules := map[string]bool{}

	runner := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			key := name + ":" + joined
			switch {
			case len(args) >= 3 && args[1] == "-L":
				if !chains[name+":"+args[2]] {
					return []byte("No chain/target/match"), errors.New("exit status 1")
				}
				return nil, nil
			case len(args) >= 3 && args[1] == "-N":
				chains[name+":"+args[2]] = true
				return nil, nil
			case len(args) >= 5 && args[1] == "-C" && args[2] == "OUTPUT":
				if !jumps[name+":"+args[4]] {
					return []byte("Bad rule"), errors.New("exit status 1")
				}
				return nil, nil
			case len(args) >= 6 && args[1] == "-I" && args[2] == "OUTPUT":
				jumps[name+":"+args[5]] = true
				return nil, nil
			case len(args) >= 6 && args[1] == "-C" && args[4] == "lo":
				if !loRules[name+":"+args[2]] {
					return []byte("Bad rule"), errors.New("exit status 1")
				}
				return nil, nil
			case len(args) >= 6 && args[1] == "-A" && args[4] == "lo":
				loRules[name+":"+args[2]] = true
				return nil, nil
			case len(args) >= 5 && args[1] == "-D" && args[2] == "OUTPUT":
				if !jumps[name+":"+args[4]] {
					return []byte("Bad rule"), errors.New("exit status 1")
				}
				delete(jumps, name+":"+args[4])
				return nil, nil
			case len(args) >= 3 && args[1] == "-X":
				delete(chains, name+":"+args[2])
				delete(loRules, name+":"+args[2])
				return nil, nil
			default:
				_ = key
				return nil, nil
			}
		},
	}

	fw := NewFirewall(runner)
	if err := fw.EnsureChains(ctx); err != nil {
		t.Fatalf("EnsureChains failed: %v", err)
	}
	cmds := runner.snapshot()
	for _, want := range []string{
		"iptables -w -N KG_OUT",
		"iptables -w -I OUTPUT 1 -j KG_OUT",
		"iptables -w -A KG_OUT -o lo -j RETURN",
		"ip6tables -w -N KG_OUT6",
		"ip6tables -w -I OUTPUT 1 -j KG_OUT6",
		"ip6tables -w -A KG_OUT6 -o lo -j RETURN",
	} {
		if !slices.Contains(cmds, want) {
			t.Fatalf("missing expected EnsureChains command %q in %v", want, cmds)
		}
	}

	// SyncBlockedUIDs must ignore UIDs < 10000, deduplicate/sort, and always preserve lo RETURN.
	runner.reset()
	if err := fw.SyncBlockedUIDs(ctx, []int{0, 1000, 10202, 10201, 10202}, []int{10201}); err != nil {
		t.Fatalf("SyncBlockedUIDs failed: %v", err)
	}
	wantSync := []string{
		"iptables -w -F KG_OUT",
		"iptables -w -A KG_OUT -o lo -j RETURN",
		"iptables -w -A KG_OUT -m owner --uid-owner 10201 -j DROP",
		"iptables -w -A KG_OUT -m owner --uid-owner 10202 -j DROP",
		"ip6tables -w -F KG_OUT6",
		"ip6tables -w -A KG_OUT6 -o lo -j RETURN",
		"ip6tables -w -A KG_OUT6 -m owner --uid-owner 10201 -j DROP",
	}
	if got := runner.snapshot(); !slices.Equal(got, wantSync) {
		t.Fatalf("SyncBlockedUIDs commands =\n%v\nwant:\n%v", got, wantSync)
	}

	// Identical UID sets (even in different order / with filtered system UIDs) must execute ZERO commands.
	runner.reset()
	if err := fw.SyncBlockedUIDs(ctx, []int{10201, 0, 10202}, []int{10201, 9999}); err != nil {
		t.Fatalf("SyncBlockedUIDs noop failed: %v", err)
	}
	if got := runner.snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 commands on unchanged UID set, got %v", got)
	}

	v4, v6 := fw.BlockedUIDs()
	if !slices.Equal(v4, []int{10201, 10202}) || !slices.Equal(v6, []int{10201}) {
		t.Fatalf("BlockedUIDs() = (%v, %v), want ([10201 10202], [10201])", v4, v6)
	}

	// Cleanup must remove jump, flush, and delete both chains.
	runner.reset()
	if err := fw.Cleanup(ctx); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	cleanCmds := runner.snapshot()
	for _, want := range []string{
		"iptables -w -D OUTPUT -j KG_OUT",
		"iptables -w -F KG_OUT",
		"iptables -w -X KG_OUT",
		"ip6tables -w -D OUTPUT -j KG_OUT6",
		"ip6tables -w -F KG_OUT6",
		"ip6tables -w -X KG_OUT6",
	} {
		if !slices.Contains(cleanCmds, want) {
			t.Fatalf("missing Cleanup command %q in %v", want, cleanCmds)
		}
	}
}

func TestSyncFirewallFromSnapshot(t *testing.T) {
	ctx := context.Background()
	runner := &mockCmdRunner{}
	fw := NewFirewall(runner)
	fw.ensured = true

	cfg := config.Default()
	cfg.Apps = []string{"claude", "chatgpt"}
	cfg.CheckIPv6 = true
	pkgUIDs := map[string]int{
		"com.anthropic.claude": 10201,
		"com.openai.chatgpt":   10202,
	}

	// 1. Suspect -> blocks both v4 and v6 UIDs.
	snapSuspect := guard.Snapshot{
		Status: guard.Suspect,
		Reason: guard.IPNotAllowed,
		Groups: []guard.GroupState{{Key: "", Status: guard.Suspect}},
		Config: cfg,
	}
	if err := SyncFirewallFromSnapshot(ctx, fw, snapSuspect, pkgUIDs); err != nil {
		t.Fatalf("SyncFirewallFromSnapshot(Suspect): %v", err)
	}
	v4, v6 := fw.BlockedUIDs()
	if !slices.Equal(v4, []int{10201, 10202}) || !slices.Equal(v6, []int{10201, 10202}) {
		t.Fatalf("Suspect blocked = (%v, %v)", v4, v6)
	}

	// 2. Paused -> clears all DROP rules.
	snapPaused := snapSuspect
	snapPaused.PausedUntil = time.Now().Add(15 * time.Minute)
	if err := SyncFirewallFromSnapshot(ctx, fw, snapPaused, pkgUIDs); err != nil {
		t.Fatalf("SyncFirewallFromSnapshot(Paused): %v", err)
	}
	v4, v6 = fw.BlockedUIDs()
	if len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("Paused should clear all blocked UIDs, got (%v, %v)", v4, v6)
	}

	// 3. IPv6Leak with OK group -> keeps v6 blocked while v4 is open.
	snapV6Leak := guard.Snapshot{
		Status: guard.OK,
		Reason: guard.IPv6Leak,
		Groups: []guard.GroupState{{Key: "", Status: guard.OK}},
		Config: cfg,
	}
	if err := SyncFirewallFromSnapshot(ctx, fw, snapV6Leak, pkgUIDs); err != nil {
		t.Fatalf("SyncFirewallFromSnapshot(IPv6Leak): %v", err)
	}
	v4, v6 = fw.BlockedUIDs()
	if len(v4) != 0 || !slices.Equal(v6, []int{10201, 10202}) {
		t.Fatalf("IPv6Leak blocked = (%v, %v), want ([], [10201 10202])", v4, v6)
	}
}

func TestFirewallBlockUIDNowIdempotentAndFiltersSystemUID(t *testing.T) {
	runner := &mockCmdRunner{}
	fw := NewFirewall(runner)
	fw.ensured = true

	// System/root UID (< 10000) is a complete no-op.
	if err := fw.BlockUIDNow(0); err != nil {
		t.Fatalf("BlockUIDNow(0): %v", err)
	}
	if err := fw.BlockUIDNow(1000); err != nil {
		t.Fatalf("BlockUIDNow(1000): %v", err)
	}
	if got := runner.snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 commands for system UIDs, got %v", got)
	}

	// First BlockUIDNow(10201) blocks UID in both KG_OUT and KG_OUT6.
	if err := fw.BlockUIDNow(10201); err != nil {
		t.Fatalf("BlockUIDNow(10201): %v", err)
	}
	cmds := runner.snapshot()
	if !slices.Contains(cmds, "iptables -w -A KG_OUT -m owner --uid-owner 10201 -j DROP") ||
		!slices.Contains(cmds, "ip6tables -w -A KG_OUT6 -m owner --uid-owner 10201 -j DROP") {
		t.Fatalf("expected v4+v6 DROP for 10201, got %v", cmds)
	}

	// Repeating BlockUIDNow(10201) is idempotent: ZERO extra iptables commands!
	runner.reset()
	if err := fw.BlockUIDNow(10201); err != nil {
		t.Fatalf("BlockUIDNow(10201) repeat: %v", err)
	}
	if got := runner.snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 commands on repeat BlockUIDNow(10201), got %v", got)
	}

	// Adding a second UID preserves the first UID in both chains.
	if err := fw.BlockUIDNow(10202); err != nil {
		t.Fatalf("BlockUIDNow(10202): %v", err)
	}
	v4, v6 := fw.BlockedUIDs()
	if !slices.Equal(v4, []int{10201, 10202}) || !slices.Equal(v6, []int{10201, 10202}) {
		t.Fatalf("BlockedUIDs() = (%v, %v), want ([10201 10202], [10201 10202])", v4, v6)
	}
}
