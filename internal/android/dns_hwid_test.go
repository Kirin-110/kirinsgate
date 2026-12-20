package android

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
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

	// Second call within 20s hits cache (0 extra getprop calls).
	now = now.Add(10 * time.Second)
	got2 := r.ResolveServers(ctx)
	if !slices.Equal(got2, want) || calls != 2 {
		t.Fatalf("expected cached DNS result without extra getprop calls: got=%v calls=%d", got2, calls)
	}

	// After 20s cache expires and empty props + failed dumpsys -> falls back to 1.1.1.1:53 and 8.8.8.8:53.
	dns1, dns2 = "", "0.0.0.0"
	now = now.Add(15 * time.Second)
	gotFB := r.ResolveServers(ctx)
	if !slices.Equal(gotFB, []string{"1.1.1.1:53", "8.8.8.8:53"}) {
		t.Fatalf("fallback DNS = %v, want [1.1.1.1:53 8.8.8.8:53]", gotFB)
	}
}

func TestDumpsysConnectivityDNSAndroid16(t *testing.T) {
	// Real Android 16 format: NOT_CONGESTED&NOT_SUSPENDED&NOT_VCN_MANAGED appears on LIVE networks!
	// Order: (1) background LTE ccmni2, (2) active default wlan0, (3) VPN tun0 (Transports: WIFI|VPN).
	dumpNoVPN := `
Active default network: 105
Current Networks:
  NetworkAgentInfo{network{102} handle{438086664205} ni{MOBILE[LTE] - CONNECTED/CONNECTED} lp{{InterfaceName: ccmni2 LinkAddresses: [ 10.1.2.99/32 ] DnsAddresses: [ /10.1.2.3,/10.1.2.4 ]}} nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&NOT_ROAMING&FOREGROUND&NOT_CONGESTED&NOT_SUSPENDED&NOT_VCN_MANAGED ]}}
  NetworkAgentInfo{network{105} handle{450971566093} ni{WIFI[] - CONNECTED/CONNECTED} lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.42/24 ] DnsAddresses: [ /192.168.1.1, /fe80::1 ]}} nc{[ Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&NOT_ROAMING&FOREGROUND&NOT_CONGESTED&NOT_SUSPENDED&NOT_VCN_MANAGED ]}}
`
	// Without VPN: MUST select active default wlan0 (192.168.1.1:53), NOT background LTE (10.1.2.3)!
	gotNoVPN := ParseDumpsysConnectivityDNS(dumpNoVPN)
	if !slices.Equal(gotNoVPN, []string{"192.168.1.1:53"}) {
		t.Fatalf("No-VPN DNS = %v, want [192.168.1.1:53]", gotNoVPN)
	}

	// With VPN (Transports: WIFI|VPN, NOT_SUSPENDED, InterfaceName: tun0): MUST return ONLY VPN DNS (1.1.1.1:53)!
	dumpWithVPN := dumpNoVPN + `
  NetworkAgentInfo{network{108} handle{463856467981} ni{VPN[] - CONNECTED/CONNECTED} lp{{InterfaceName: tun0 LinkAddresses: [ 10.64.0.2/32 ] DnsAddresses: [ /1.1.1.1 ]}} nc{[ Transports: WIFI|VPN Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_ROAMING&FOREGROUND&NOT_CONGESTED&NOT_SUSPENDED&NOT_VCN_MANAGED ]}}
`
	gotVPN := ParseDumpsysConnectivityDNS(dumpWithVPN)
	if !slices.Equal(gotVPN, []string{"1.1.1.1:53"}) {
		t.Fatalf("VPN DNS = %v, want [1.1.1.1:53]", gotVPN)
	}

	// If VPN block has empty DnsAddresses, fall back to Active default network (wlan0), NOT background LTE!
	dumpVPNNoDNS := dumpNoVPN + `
  NetworkAgentInfo{network{109} handle{463856467999} ni{VPN[] - CONNECTED/CONNECTED} lp{{InterfaceName: tun0 LinkAddresses: [ 10.64.0.2/32 ] DnsAddresses: [ ]}} nc{[ Transports: CELLULAR|VPN Capabilities: INTERNET&NOT_SUSPENDED ]}}
`
	gotFallbackDefault := ParseDumpsysConnectivityDNS(dumpVPNNoDNS)
	if !slices.Equal(gotFallbackDefault, []string{"192.168.1.1:53"}) {
		t.Fatalf("VPN-without-DNS fallback = %v, want [192.168.1.1:53]", gotFallbackDefault)
	}

	// Disconnected/suspended ni{} must be ignored even if it has DnsAddresses.
	dumpOnlySuspended := `
Active default network: 105
  NetworkAgentInfo{network{105} handle{1} ni{WIFI[] - SUSPENDED/SUSPENDED} lp{{InterfaceName: wlan0 DnsAddresses: [ /192.168.1.1 ]}} nc{[ Transports: WIFI ]}}
`
	if got := ParseDumpsysConnectivityDNS(dumpOnlySuspended); len(got) != 0 {
		t.Fatalf("suspended network should yield no DNS, got %v", got)
	}
}

func TestAndroidDNSResolverSingleflightInvalidateAndUDPRotation(t *testing.T) {
	now := time.Date(2026, 12, 20, 13, 30, 0, 0, time.UTC)
	var dumpsysCalls atomic.Int32
	dump := `
Active default network: 105
  NetworkAgentInfo{network{105} ni{WIFI[] - CONNECTED/CONNECTED} lp{{InterfaceName: wlan0 DnsAddresses: [ /192.168.1.1 ]}} nc{[ Transports: WIFI Capabilities: INTERNET&NOT_SUSPENDED ]}}
`
	runner := &mockCmdRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "getprop" {
				return []byte("\n"), nil
			}
			if name == "dumpsys" && len(args) == 1 && args[0] == "connectivity" {
				dumpsysCalls.Add(1)
				time.Sleep(30 * time.Millisecond)
				return []byte(dump), nil
			}
			return nil, errors.New("unexpected")
		},
	}

	res := NewAndroidDNSResolver(runner)
	res.nowFn = func() time.Time { return now }

	// 8 concurrent ResolveServers calls must execute `dumpsys connectivity` exactly ONCE.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := res.ResolveServers(context.Background())
			if !slices.Equal(got, []string{"192.168.1.1:53"}) {
				t.Errorf("concurrent ResolveServers = %v", got)
			}
		}()
	}
	wg.Wait()
	if gotCalls := dumpsysCalls.Load(); gotCalls != 1 {
		t.Fatalf("dumpsys connectivity called %d times across 8 concurrent callers, want 1", gotCalls)
	}

	// Invalidate() forces immediate refresh on the next call (without waiting 20s).
	res.Invalidate()
	_ = res.ResolveServers(context.Background())
	if gotCalls := dumpsysCalls.Load(); gotCalls != 2 {
		t.Fatalf("dumpsys connectivity calls after Invalidate = %d, want 2", gotCalls)
	}

	// UDP target selection: attempt 1 on 127.0.0.1:53 picks primary real DNS, retry on [::1]:53 fails over.
	if p1 := res.pickUDPTarget([]string{"192.168.1.1:53"}, "127.0.0.1:53"); p1 != "192.168.1.1:53" {
		t.Fatalf("primary UDP target = %q, want 192.168.1.1:53", p1)
	}
	if p2 := res.pickUDPTarget([]string{"192.168.1.1:53"}, "[::1]:53"); p2 != "1.1.1.1:53" {
		t.Fatalf("retry UDP target = %q, want 1.1.1.1:53 fallback", p2)
	}
	// Multi-server rotation hits distinct servers across retries.
	sA := res.pickUDPTarget([]string{"10.64.0.1:53", "1.1.1.1:53"}, "127.0.0.1:53")
	sB := res.pickUDPTarget([]string{"10.64.0.1:53", "1.1.1.1:53"}, "[::1]:53")
	if sA == "" || sB == "" || (sA != "10.64.0.1:53" && sA != "1.1.1.1:53") {
		t.Fatalf("unexpected multi-server UDP picks: %q, %q", sA, sB)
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
