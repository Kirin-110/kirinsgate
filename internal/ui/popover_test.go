package ui

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPopoverCmdEnvAndProxyIsolation(t *testing.T) {
	t.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--some-old-flag")
	cmd := popoverCmd("/fake/kirinsgate")

	var foundChild, foundNoProxy int
	for _, kv := range cmd.Env {
		if kv == "KIRINSGATE_CHILD=1" {
			foundChild++
		}
		if strings.HasPrefix(strings.ToUpper(kv), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=") {
			if kv != "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--no-proxy-server" {
				t.Fatalf("unexpected WebView2 args env: %q", kv)
			}
			foundNoProxy++
		}
	}
	if foundChild != 1 || foundNoProxy != 1 {
		t.Fatalf("expected exactly one KIRINSGATE_CHILD and WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, got child=%d noProxy=%d", foundChild, foundNoProxy)
	}
}

func TestPopoverHelperProcess(t *testing.T) {
	mode := os.Getenv("KG_TEST_POPOVER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "fallback":
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if sc.Text() == "toggle" {
				fmt.Println("fallback")
			}
		}
		os.Exit(0)
	case "hang":
		// Never read stdin so the pipe blocks once filled.
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
}

func helperPopoverCmd(mode string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestPopoverHelperProcess$")
	cmd.Env = append(os.Environ(), "KG_TEST_POPOVER_MODE="+mode)
	return cmd
}

func TestPopoverStdoutFallbackTriggersCallback(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())
	fallbackCh := make(chan struct{}, 1)
	p := &popover{
		OnFallback: func() {
			select {
			case fallbackCh <- struct{}{}:
			default:
			}
		},
		newCmd: func() *exec.Cmd { return helperPopoverCmd("fallback") },
	}
	defer p.stop()

	if !p.send("toggle") {
		t.Fatal("expected send(toggle) to succeed")
	}
	select {
	case <-fallbackCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnFallback from stdout")
	}
}

func TestPopoverNonBlockingWhenPipeStuck(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())
	var fallbacks atomic.Int32
	p := &popover{
		OnFallback: func() { fallbacks.Add(1) },
		newCmd:     func() *exec.Cmd { return helperPopoverCmd("hang") },
		// Very small write timeout so a blocked pipe fails fast.
		writeTimeout: 60 * time.Millisecond,
	}
	defer p.stop()

	// Fill the OS pipe buffer by sending oversized commands until the writer blocks
	// and our non-blocking channel rejects or times out without hanging the caller.
	big := strings.Repeat("x", 128*1024)
	start := time.Now()
	rejected := false
	for i := 0; i < 64; i++ {
		if !p.send(big) {
			rejected = true
			break
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("send() blocked caller for %v", elapsed)
	}
	if !rejected && fallbacks.Load() == 0 {
		// Even if OS pipe accepted all 64 writes into kernel buffer, wait briefly for writeTimeout.
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && fallbacks.Load() == 0 {
			time.Sleep(15 * time.Millisecond)
		}
	}
	// Verify sending "toggle" when broken() returns false immediately.
	p.mu.Lock()
	now := time.Now()
	p.fails = []time.Time{now, now, now}
	p.proc = nil
	p.mu.Unlock()
	if p.send("toggle") {
		t.Fatal("expected send(toggle) to return false when popover is broken")
	}
}
