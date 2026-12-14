//go:build windows

package netwatch

import (
	"context"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var (
	dnsapi                = windows.NewLazySystemDLL("dnsapi.dll")
	dnsFlushResolverCache = dnsapi.NewProc("DnsFlushResolverCache")
)

// FlushDNS clears the Windows DNS resolver cache via DnsFlushResolverCache (no console flash).
func FlushDNS() {
	if dnsFlushResolverCache.Find() == nil {
		if r, _, _ := dnsFlushResolverCache.Call(); r != 0 {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ipconfig", "/flushdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}
