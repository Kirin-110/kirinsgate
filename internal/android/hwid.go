package android

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultSOCSerialPath = "/sys/devices/soc0/serial_number"
	hwidCmdTimeout       = 2 * time.Second
)

// RawDeviceID returns a stable raw Android device identifier suitable for passing to
// app.SetHWIDProvider (where app.HWID hashes it with SHA-256 + salt).
//
// Resolution order:
//  1. `getprop ro.serialno`
//  2. `settings get secure android_id`
//  3. `/sys/devices/soc0/serial_number`
//  4. Persistent random `hwid-seed` file inside dataDir
func RawDeviceID(runner CmdRunner, dataDir string) string {
	return rawDeviceID(runner, dataDir, defaultSOCSerialPath)
}

func rawDeviceID(runner CmdRunner, dataDir, socSerialPath string) string {
	if runner == nil {
		runner = ExecRunner{}
	}
	if s := runDeviceIDCmd(runner, "getprop", "ro.serialno"); isValidRawDeviceID(s) {
		return "android-serial:" + s
	}
	if s := runDeviceIDCmd(runner, "settings", "get", "secure", "android_id"); isValidRawDeviceID(s) {
		return "android-id:" + s
	}
	if socSerialPath != "" {
		if b, err := os.ReadFile(socSerialPath); err == nil {
			if s := strings.TrimSpace(string(b)); isValidRawDeviceID(s) {
				return "android-soc:" + s
			}
		}
	}
	return loadOrCreateAndroidHWIDSeed(dataDir)
}

func runDeviceIDCmd(runner CmdRunner, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), hwidCmdTimeout)
	defer cancel()
	out, err := runner.Run(ctx, name, args...)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isValidRawDeviceID(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 4 {
		return false
	}
	switch strings.ToLower(s) {
	case "unknown", "null", "none", "0", "0000", "00000000", "000000000000", "0123456789abcdef":
		return false
	}
	// Reject all-zero strings.
	if strings.Trim(s, "0xX:-") == "" {
		return false
	}
	return true
}

func loadOrCreateAndroidHWIDSeed(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	p := filepath.Join(dataDir, "hwid-seed")
	if b, err := os.ReadFile(p); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	seed := hex.EncodeToString(buf)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = atomicWriteFile(p, []byte(seed+"\n"), 0o600)
	return seed
}
