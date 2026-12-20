//go:build !linux

package android

import (
	"errors"
	"os"
)

type procSignal int

const (
	sigStop procSignal = iota + 1
	sigCont
	sigKill
)

func procDirUID(_ os.FileInfo) (int, bool) {
	return 0, false
}

func sendOSSignal(_ int, _ procSignal, _ func() bool) error {
	return errors.ErrUnsupported
}
