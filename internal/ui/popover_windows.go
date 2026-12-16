package ui

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

var allowSetForeground = windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow")

// letForeground: Windows only lets the process that got the click bring a
// window forward, so the tray hands that right to the tray window's process.
func letForeground(pid int) { allowSetForeground.Call(uintptr(pid)) }

// configurePopoverCmd ensures the child popover process never flashes a console
// window without hiding its GUI popup window.
func configurePopoverCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
}
