//go:build linux

package android

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

type procSignal int

const (
	sigStop procSignal = iota + 1
	sigCont
	sigKill
)

func toSyscallSignal(sig procSignal) syscall.Signal {
	switch sig {
	case sigStop:
		return syscall.SIGSTOP
	case sigCont:
		return syscall.SIGCONT
	default:
		return syscall.SIGKILL
	}
}

// sendOSSignal delivers sig to pid, using Linux pidfd when available so the start-time
// check in verifyFn is race-free against PID reuse.
func sendOSSignal(pid int, sig procSignal, verifyFn func() bool) error {
	s := toSyscallSignal(sig)
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		if verifyFn != nil && !verifyFn() {
			return nil
		}
		if kerr := syscall.Kill(pid, s); kerr != nil && !errors.Is(kerr, syscall.ESRCH) {
			return kerr
		}
		return nil
	}
	defer unix.Close(fd)
	if verifyFn != nil && !verifyFn() {
		return nil
	}
	if err := unix.PidfdSendSignal(fd, s, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}
