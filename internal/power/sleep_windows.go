//go:build windows

package power

import (
	"context"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	registerClassExW = user32.NewProc("RegisterClassExW")
	createWindowExW  = user32.NewProc("CreateWindowExW")
	defWindowProcW   = user32.NewProc("DefWindowProcW")
	getMessageW      = user32.NewProc("GetMessageW")
	postMessageW     = user32.NewProc("PostMessageW")
	destroyWindow    = user32.NewProc("DestroyWindow")
	getLastInputInfo = user32.NewProc("GetLastInputInfo")
	getTickCount64   = kernel32.NewProc("GetTickCount64")
	getModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmPowerBroadcast     = 0x0218
	wmClose              = 0x0010
	pbtAPMSuspend        = 0x0004
	pbtAPMResumeAuto     = 0x0012
	pbtAPMResumeSuspend  = 0x0007
	hwndMessage          = ^uintptr(2) // (HWND)-3
)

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

// WatchSleep creates a hidden message-only window to receive WM_POWERBROADCAST suspend/resume events.
func WatchSleep(ctx context.Context) <-chan Event {
	ch := make(chan Event, 4)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(ch)

		hInst, _, _ := getModuleHandleW.Call(0)
		className, _ := windows.UTF16PtrFromString("KirinsGatePowerWatch")

		wndProc := syscall.NewCallback(func(hwnd uintptr, msg uint32, wp, lp uintptr) uintptr {
			if msg == wmPowerBroadcast {
				switch wp {
				case pbtAPMSuspend:
					select {
					case ch <- Event{Sleeping: true}:
					default:
					}
				case pbtAPMResumeAuto, pbtAPMResumeSuspend:
					select {
					case ch <- Event{Sleeping: false}:
					default:
					}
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

		hwnd, _, _ := createWindowExW.Call(
			0, uintptr(unsafe.Pointer(className)), 0, 0,
			0, 0, 0, 0, hwndMessage, 0, hInst, 0,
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
		}
		destroyWindow.Call(hwnd)
	}()
	return ch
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
