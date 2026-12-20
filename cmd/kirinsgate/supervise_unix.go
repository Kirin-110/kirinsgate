//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// isOSShutdownExit reports whether the child was terminated by a standard
// OS shutdown signal (SIGTERM/SIGINT) rather than crashing.
func isOSShutdownExit(err error) bool {
	if err == nil {
		return false
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ProcessState == nil {
		return false
	}
	if ws, ok := exit.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		sig := ws.Signal()
		return sig == syscall.SIGTERM || sig == syscall.SIGINT
	}
	return false
}
