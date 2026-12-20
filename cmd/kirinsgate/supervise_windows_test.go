//go:build windows

package main

import (
	"fmt"
	"testing"
)

type fakeExitCodeErr int

func (e fakeExitCodeErr) Error() string { return fmt.Sprintf("exit status 0x%x", uint32(e)) }
func (e fakeExitCodeErr) ExitCode() int { return int(e) }

func TestIsOSShutdownExitWindows(t *testing.T) {
	for _, code := range []uint32{0x40010004, 0xC000026B, 0xC000013A} {
		err := fakeExitCodeErr(code)
		if !isOSShutdownExit(err) {
			t.Errorf("isOSShutdownExit(0x%X) = false, want true", code)
		}
		if stop, release := shouldReleaseOnChildExit(err); !stop || !release {
			t.Errorf("shouldReleaseOnChildExit(0x%X) = (%v,%v), want (true,true)", code, stop, release)
		}
	}
	for _, code := range []uint32{1, 0xC0000005} {
		err := fakeExitCodeErr(code)
		if isOSShutdownExit(err) {
			t.Errorf("isOSShutdownExit(0x%X) = true, want false", code)
		}
	}
}
