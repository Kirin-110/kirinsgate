//go:build linux

package netwatch

import (
	"context"
	"os/exec"
	"time"
)

// FlushDNS clears the local OS DNS cache (systemd-resolved / nscd) without requiring root.
func FlushDNS() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if p, err := exec.LookPath("resolvectl"); err == nil {
		_ = exec.CommandContext(ctx, p, "flush-caches").Run()
		return
	}
	if p, err := exec.LookPath("systemd-resolve"); err == nil {
		_ = exec.CommandContext(ctx, p, "--flush-caches").Run()
		return
	}
	if p, err := exec.LookPath("nscd"); err == nil {
		_ = exec.CommandContext(ctx, p, "-i", "hosts").Run()
	}
}
