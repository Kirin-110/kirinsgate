package android

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestAndroidDNSResolverGetpropCacheAndFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	dns1 := "9.9.9.9\n"
	dns2 := "2620:fe::fe\n"
	calls := 0
	runner := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			calls++
			if name == "getprop" && len(args) == 1 {
				switch args[0] {
				case "net.dns1":
					return []byte(dns1), nil
				case "net.dns2":
					return []byte(dns2), nil
				}
			}
			return nil, errors.New("not found")
		},
	}

	r := NewAndroidDNSResolver(runner)
	r.nowFn = func() time.Time { return now }

	// First call reads net.dns1 and net.dns2 (IPv4 + IPv6).
	got := r.ResolveServers(ctx)
	want := []string{"9.9.9.9:53", "[2620:fe::fe]:53"}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveServers = %v, want %v", got, want)
	}
	if calls != 2 {
		t.Fatalf("getprop calls = %d, want 2", calls)
	}

	// Second call within 2s hits cache (0 extra getprop calls).
	now = now.Add(1500 * time.Millisecond)
	got2 := r.ResolveServers(ctx)
	if !slices.Equal(got2, want) || calls != 2 {
		t.Fatalf("expected cached DNS result without extra getprop calls: got=%v calls=%d", got2, calls)
	}

	// After 2s cache expires and empty props -> falls back to 1.1.1.1:53 and 8.8.8.8:53.
	dns1, dns2 = "", "0.0.0.0"
	now = now.Add(1 * time.Second)
	gotFB := r.ResolveServers(ctx)
	if !slices.Equal(gotFB, []string{"1.1.1.1:53", "8.8.8.8:53"}) {
		t.Fatalf("fallback DNS = %v, want [1.1.1.1:53 8.8.8.8:53]", gotFB)
	}
}

func TestRawDeviceIDPriorityAndSeedFallback(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid ro.serialno takes priority.
	r1 := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "getprop" && len(args) == 1 && args[0] == "ro.serialno" {
				return []byte("PIXEL9ABC123\n"), nil
			}
			return nil, errors.New("err")
		},
	}
	if got := rawDeviceID(r1, dir, ""); got != "android-serial:PIXEL9ABC123" {
		t.Fatalf("rawDeviceID(serial) = %q", got)
	}

	// 2. Placeholder ro.serialno ("unknown") falls back to settings android_id.
	r2 := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "getprop" {
				return []byte("unknown\n"), nil
			}
			if name == "settings" {
				return []byte("9774d56d682e549c\n"), nil
			}
			return nil, errors.New("err")
		},
	}
	if got := rawDeviceID(r2, dir, ""); got != "android-id:9774d56d682e549c" {
		t.Fatalf("rawDeviceID(android_id) = %q", got)
	}

	// 3. Both unavailable -> reads soc0 serial file.
	socFile := filepath.Join(t.TempDir(), "serial_number")
	_ = os.WriteFile(socFile, []byte("0x1a2b3c4d\n"), 0o644)
	rFail := &mockCmdRunner{fn: func(string, []string) ([]byte, error) { return nil, errors.New("fail") }}
	if got := rawDeviceID(rFail, dir, socFile); got != "android-soc:0x1a2b3c4d" {
		t.Fatalf("rawDeviceID(soc) = %q", got)
	}

	// 4. Everything unavailable -> generates and persists stable hwid-seed in dataDir.
	s1 := rawDeviceID(rFail, dir, filepath.Join(dir, "missing"))
	s2 := rawDeviceID(rFail, dir, filepath.Join(dir, "missing"))
	if len(s1) != 64 || s1 != s2 {
		t.Fatalf("expected stable 64-char hex seed, got %q vs %q", s1, s2)
	}
}
