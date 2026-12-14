//go:build windows

package power

import (
	"context"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                                 = windows.NewLazySystemDLL("user32.dll")
	kernel32                               = windows.NewLazySystemDLL("kernel32.dll")
	powrprof                               = windows.NewLazySystemDLL("powrprof.dll")
	registerClassExW                       = user32.NewProc("RegisterClassExW")
	createWindowExW                        = user32.NewProc("CreateWindowExW")
	defWindowProcW                         = user32.NewProc("DefWindowProcW")
	getMessageW                            = user32.NewProc("GetMessageW")
	translateMessage                       = user32.NewProc("TranslateMessage")
	dispatchMessageW                       = user32.NewProc("DispatchMessageW")
	postMessageW                           = user32.NewProc("PostMessageW")
	destroyWindow                          = user32.NewProc("DestroyWindow")
	getLastInputInfo                       = user32.NewProc("GetLastInputInfo")
	getTickCount64                         = kernel32.NewProc("GetTickCount64")
	getModuleHandleW                       = kernel32.NewProc("GetModuleHandleW")
	powerRegisterSuspendResumeNotification = powrprof.NewProc("PowerRegisterSuspendResumeNotification")
	powerUnregisterSuspendResume           = powrprof.NewProc("PowerUnregisterSuspendResumeNotification")
)

const (
	wmPowerBroadcast     = 0x0218
	wmClose              = 0x0010
	pbtAPMSuspend        = 0x0004
	pbtAPMResumeAuto     = 0x0012
	pbtAPMResumeSuspend  = 0x0007
	deviceNotifyCallback = 2
)

type deviceNotifySubscribeParams struct {
	Callback uintptr
	Context  uintptr
}

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type msgWin struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

type lastInputInfo struct {
	Size uint32
	Time uint32
}

// WatchSleep registers for Windows suspend/resume notifications via
// PowerRegisterSuspendResumeNotification (works for both classic S3 sleep and
// Windows 11 Modern Standby S0ix), falling back to a hidden top-level window
// for WM_POWERBROADCAST on older systems.
func WatchSleep(ctx context.Context) <-chan Event {
	ch := make(chan Event, 4)
	var (
		mu       sync.Mutex
		hasState bool
		sleeping bool
	)
	emit := func(wantSleep bool) {
		mu.Lock()
		if hasState && sleeping == wantSleep {
			mu.Unlock()
			return
		}
		hasState = true
		sleeping = wantSleep
		mu.Unlock()
		select {
		case ch <- Event{Sleeping: wantSleep}:
		default:
		}
	}

	go func() {
		defer close(ch)
		if watchSleepPowerNotify(ctx, emit) {
			return
		}
		watchSleepWindow(ctx, emit)
	}()
	return ch
}

func watchSleepPowerNotify(ctx context.Context, emit func(bool)) bool {
	if powerRegisterSuspendResumeNotification.Find() != nil || powerUnregisterSuspendResume.Find() != nil {
		return false
	}
	cb := syscall.NewCallback(func(_, eventType, _ uintptr) uintptr {
		switch eventType {
		case pbtAPMSuspend:
			emit(true)
		case pbtAPMResumeAuto, pbtAPMResumeSuspend:
			emit(false)
		}
		return 0
	})
	params := deviceNotifySubscribeParams{Callback: cb}
	var regHandle uintptr
	r, _, _ := powerRegisterSuspendResumeNotification.Call(
		deviceNotifyCallback,
		uintptr(unsafe.Pointer(&params)),
		uintptr(unsafe.Pointer(&regHandle)),
	)
	if r != 0 || regHandle == 0 {
		return false
	}
	<-ctx.Done()
	powerUnregisterSuspendResume.Call(regHandle)
	runtime.KeepAlive(&params)
	return true
}

func watchSleepWindow(ctx context.Context, emit func(bool)) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := getModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("KirinsGatePowerWatch")

	wndProc := syscall.NewCallback(func(hwnd uintptr, msg uint32, wp, lp uintptr) uintptr {
		if msg == wmPowerBroadcast {
			switch wp {
			case pbtAPMSuspend:
				emit(true)
			case pbtAPMResumeAuto, pbtAPMResumeSuspend:
				emit(false)
			}
			return 1
		}
		r, _, _ := defWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
		return r
	})

	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   wndProc,
		Instance:  hInst,
		ClassName: className,
	}
	registerClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// Must be a hidden top-level window (hwndParent = 0), NOT HWND_MESSAGE:
	// Windows does not deliver broadcast WM_POWERBROADCAST to message-only windows.
	hwnd, _, _ := createWindowExW.Call(
		0, uintptr(unsafe.Pointer(className)), 0, 0,
		0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		<-ctx.Done()
		return
	}

	go func() {
		<-ctx.Done()
		postMessageW.Call(hwnd, wmClose, 0, 0)
	}()

	var m msgWin
	for {
		r, _, _ := getMessageW.Call(uintptr(unsafe.Pointer(&m)), hwnd, 0, 0)
		if int32(r) <= 0 || m.Message == wmClose {
			break
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&m)))
		dispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	destroyWindow.Call(hwnd)
}

// IdleDuration returns time since last mouse/keyboard input on Windows.
func IdleDuration() time.Duration {
	var lii lastInputInfo
	lii.Size = uint32(unsafe.Sizeof(lii))
	r, _, _ := getLastInputInfo.Call(uintptr(unsafe.Pointer(&lii)))
	if r == 0 {
		return 0
	}
	nowMs, _, _ := getTickCount64.Call()
	now32 := uint32(nowMs)
	diff := now32 - lii.Time
	return time.Duration(diff) * time.Millisecond
}
