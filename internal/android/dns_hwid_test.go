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

	// Second call within 5s hits cache (0 extra getprop calls).
	now = now.Add(3 * time.Second)
	got2 := r.ResolveServers(ctx)
	if !slices.Equal(got2, want) || calls != 2 {
		t.Fatalf("expected cached DNS result without extra getprop calls: got=%v calls=%d", got2, calls)
	}

	// After 5s cache expires and empty props + failed dumpsys -> falls back to 1.1.1.1:53 and 8.8.8.8:53.
	dns1, dns2 = "", "0.0.0.0"
	now = now.Add(3 * time.Second)
	gotFB := r.ResolveServers(ctx)
	if !slices.Equal(gotFB, []string{"1.1.1.1:53", "8.8.8.8:53"}) {
		t.Fatalf("fallback DNS = %v, want [1.1.1.1:53 8.8.8.8:53]", gotFB)
	}
}

func TestDumpsysConnectivityDNSAndroid16(t *testing.T) {
	// 1. Real Android 16 dumpsys connectivity with Wi-Fi (active default) + disconnected Cellular.
	dumpWifiOnly := `
Active default network: 105
Current Networks:
  NetworkAgentInfo{network{102} handle{438086664205} ni{MOBILE[LTE] - DISCONNECTED/DISCONNECTED} lp{{InterfaceName: rmnet_data0 LinkAddresses: [] DnsAddresses: [ /10.0.0.53 ]}} nc{[ Transports: CELLULAR Capabilities: INTERNET ]}}
  NetworkAgentInfo{network{105} handle{450971566093} ni{WIFI[] - CONNECTED/CONNECTED} lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.42/24 ] DnsAddresses: [ /192.168.1.1,/8.8.8.8, /fe80::1 ]}} nc{[ Transports: WIFI Capabilities: INTERNET&VALIDATED ]}}
`
	gotWifi := ParseDumpsysConnectivityDNS(dumpWifiOnly)
	if !slices.Equal(gotWifi, []string{"192.168.1.1:53", "8.8.8.8:53"}) {
		t.Fatalf("Wi-Fi DNS = %v, want [192.168.1.1:53 8.8.8.8:53]", gotWifi)
	}

	// 2. When a CONNECTED VPN network is present alongside Wi-Fi, VPN DNS MUST take priority.
	dumpWithVPN := dumpWifiOnly + `
  NetworkAgentInfo{network{108} handle{463856467981} ni{VPN[] - CONNECTED/CONNECTED} lp{{InterfaceName: tun0 LinkAddresses: [ 10.64.0.2/32 ] DnsAddresses: [ /10.64.0.1,/1.1.1.1 ]}} nc{[ Transports: VPN Capabilities: INTERNET&NOT_RESTRICTED ]}}
`
	gotVPN := ParseDumpsysConnectivityDNS(dumpWithVPN)
	if !slices.Equal(gotVPN, []string{"10.64.0.1:53", "1.1.1.1:53"}) {
		t.Fatalf("VPN DNS = %v, want [10.64.0.1:53 1.1.1.1:53]", gotVPN)
	}

	// 3. End-to-end ResolveServers uses dumpsys connectivity when getprop net.dns1/2 are empty (Android 16)
	//    and caches for 5s.
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	dumpsysCalls := 0
	runner := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "getprop" {
				return []byte("\n"), nil
			}
			if name == "dumpsys" && len(args) == 1 && args[0] == "connectivity" {
				dumpsysCalls++
				return []byte(dumpWithVPN), nil
			}
			return nil, errors.New("unexpected")
		},
	}
	res := NewAndroidDNSResolver(runner)
	res.nowFn = func() time.Time { return now }

	s1 := res.ResolveServers(context.Background())
	if !slices.Equal(s1, []string{"10.64.0.1:53", "1.1.1.1:53"}) || dumpsysCalls != 1 {
		t.Fatalf("first ResolveServers = %v (dumpsysCalls=%d)", s1, dumpsysCalls)
	}
	now = now.Add(4 * time.Second)
	s2 := res.ResolveServers(context.Background())
	if !slices.Equal(s2, s1) || dumpsysCalls != 1 {
		t.Fatalf("cached ResolveServers = %v (dumpsysCalls=%d, want 1)", s2, dumpsysCalls)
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
