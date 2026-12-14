package netwatch

import (
	"context"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	notifyAddrChange        = iphlpapi.NewProc("NotifyAddrChange")
	notifyRouteChange       = iphlpapi.NewProc("NotifyRouteChange")
	advapi32                = windows.NewLazySystemDLL("advapi32.dll")
	regNotifyChangeKeyValue = advapi32.NewProc("RegNotifyChangeKeyValue")
)

const (
	regNotifyChangeLastSet = 0x00000004
	internetSettingsKey    = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

// watch subscribes to OS-level IP/route changes (TUN/VPN adapters) and to
// Windows system proxy registry changes (ProxyEnable / ProxyServer) so VPN
// drops trigger an immediate freeze in milliseconds instead of waiting for
// the 500ms polling fallback.
func watch(ctx context.Context, notify func()) {
	for _, p := range []*windows.LazyProc{notifyAddrChange, notifyRouteChange} {
		if p.Find() != nil {
			continue
		}
		go func(p *windows.LazyProc) {
			for {
				if r, _, _ := p.Call(0, 0); r != 0 {
					return // NO_ERROR is 0; anything else means the API isn't usable here
				}
				notify()
			}
		}(p)
	}
	go watchProxyRegistry(ctx, notify)
}

func watchProxyRegistry(ctx context.Context, notify func()) {
	if regNotifyChangeKeyValue.Find() != nil {
		return
	}
	subKey, err := windows.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return
	}
	var hKey windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subKey, 0, windows.KEY_NOTIFY, &hKey); err != nil {
		return
	}
	defer windows.RegCloseKey(hKey)

	hChange, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(hChange)

	hCancel, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(hCancel)

	go func() {
		<-ctx.Done()
		_ = windows.SetEvent(hCancel)
	}()

	handles := []windows.Handle{hChange, hCancel}
	for {
		r, _, _ := regNotifyChangeKeyValue.Call(
			uintptr(hKey),
			0,                      // bWatchSubtree = FALSE
			regNotifyChangeLastSet, // value changes (ProxyEnable / ProxyServer)
			uintptr(hChange),
			1, // fAsynchronous = TRUE
		)
		if r != 0 {
			return
		}
		ev, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if err != nil || ev != windows.WAIT_OBJECT_0 {
			return // cancelled or error
		}
		notify()
	}
}
