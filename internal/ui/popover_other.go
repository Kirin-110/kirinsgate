//go:build !windows

package ui

import "os/exec"

func letForeground(int) {}

func configurePopoverCmd(*exec.Cmd) {}
