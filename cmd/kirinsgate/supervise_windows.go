//go:build windows

package main

import "errors"

// isOSShutdownExit reports whether err represents a Windows session logoff or
// OS shutdown termination code rather than an application crash.
func isOSShutdownExit(err error) bool {
	if err == nil {
		return false
	}
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) {
		return false
	}
	return isWindowsShutdownExitCode(uint32(ec.ExitCode()))
}
