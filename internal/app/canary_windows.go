//go:build windows

package app

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

func configureCanaryCmd(cmd *exec.Cmd) {
	hidden(cmd)
}

func canaryParentAlive(pid int) bool {
	if pid <= 1 {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code == 259 // STILL_ACTIVE
}
