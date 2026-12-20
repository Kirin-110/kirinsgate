//go:build !linux

package android

import "errors"

type procSignal int

const (
	sigStop procSignal = iota + 1
	sigCont
	sigKill
)

func sendOSSignal(_ int, _ procSignal, _ func() bool) error {
	return errors.ErrUnsupported
}
