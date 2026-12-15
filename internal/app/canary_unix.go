//go:build !windows

package app

import (
	"os"
	"os/exec"
	"syscall"
)

func configureCanaryCmd(_ *exec.Cmd) {}

func canaryParentAlive(pid int) bool {
	if pid <= 1 {
		return true
	}
	if os.Getppid() != pid {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}
