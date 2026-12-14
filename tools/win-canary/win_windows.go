//go:build windows

package main

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	wininet            = windows.NewLazySystemDLL("wininet.dll")
	internetSetOptionW = wininet.NewProc("InternetSetOptionW")
	powrprof           = windows.NewLazySystemDLL("powrprof.dll")
	setSuspendState    = powrprof.NewProc("SetSuspendState")
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	createWaitableTmr  = kernel32.NewProc("CreateWaitableTimerW")
	setWaitableTmr     = kernel32.NewProc("SetWaitableTimer")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
	inetSettingsKey               = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

func currentSystemProxy() *url.URL {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	en, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || en != 1 {
		return nil
	}
	srv, _, err := k.GetStringValue("ProxyServer")
	if err != nil || strings.TrimSpace(srv) == "" {
		return nil
	}
	srv = strings.TrimSpace(srv)
	if !strings.Contains(srv, "://") {
		srv = "http://" + srv
	}
	u, err := url.Parse(srv)
	if err != nil {
		return nil
	}
	return u
}

func applySystemProxy(val string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	val = strings.TrimSpace(val)
	if val == "" || strings.EqualFold(val, "off") || strings.EqualFold(val, "none") {
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
	} else {
		if err := k.SetStringValue("ProxyServer", val); err != nil {
			return err
		}
		if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
	}
	// Notify WinINET immediately so apps and Kirins;Gate see the change right away.
	internetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	internetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
	return nil
}

// sleepAndWake arms a Win32 wakeable timer for d and suspends Windows.
func sleepAndWake(d time.Duration) error {
	h, _, err := createWaitableTmr.Call(0, 1, 0)
	if h == 0 {
		return fmt.Errorf("CreateWaitableTimerW: %w", err)
	}
	defer windows.CloseHandle(windows.Handle(h))

	// Relative time in 100-nanosecond intervals (negative = relative).
	due := -int64(d / 100)
	r, _, err := setWaitableTmr.Call(h, uintptr(unsafe.Pointer(&due)), 0, 0, 0, 1) // fResume = TRUE
	if r == 0 {
		return fmt.Errorf("SetWaitableTimer: %w", err)
	}
	fmt.Printf("Armed wake timer for %v; suspending Windows now...\n", d)
	// SetSuspendState(bHibernate=0, bForce=1, bWakeupEventsDisabled=0)
	sr, _, serr := setSuspendState.Call(0, 1, 0)
	if sr == 0 {
		return fmt.Errorf("SetSuspendState: %w", serr)
	}
	// Wait briefly after resume so the timer fires cleanly.
	_, _ = windows.WaitForSingleObject(windows.Handle(h), uint32((d+10*time.Second).Milliseconds()))
	return nil
}
