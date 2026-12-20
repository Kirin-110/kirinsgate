package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const hwidSaltPrefix = "kirinsgate-hwid-v1:"

var (
	hwidMu       sync.Mutex
	hwidProvider func() string
	hwidOnce     sync.Once
	hwidVal      string
)

// SetHWIDProvider installs a custom raw device ID provider (e.g. Android serial/android_id)
// to be queried before falling back to desktop machine-id files. Must be called before
// the first HWID() call.
func SetHWIDProvider(fn func() string) {
	hwidMu.Lock()
	hwidProvider = fn
	hwidMu.Unlock()
}

// HWID returns a stable 64-character hex SHA-256 hash of the machine identifier.
// The raw OS machine ID is never exposed or transmitted.
func HWID() string {
	hwidOnce.Do(func() {
		hwidVal = computeHWID(resolveRawMachineID())
	})
	return hwidVal
}

func resolveRawMachineID() string {
	hwidMu.Lock()
	fn := hwidProvider
	hwidMu.Unlock()
	if fn != nil {
		if s := strings.TrimSpace(fn()); s != "" {
			return s
		}
	}
	return readRawMachineID()
}

func computeHWID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = loadOrCreateHWIDSeed()
	}
	sum := sha256.Sum256([]byte(hwidSaltPrefix + raw))
	return hex.EncodeToString(sum[:])
}

func hwidSeedPath() string { return filepath.Join(Dir(), "hwid-seed") }

func loadOrCreateHWIDSeed() string {
	p := hwidSeedPath()
	if b, err := os.ReadFile(p); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	seed := hex.EncodeToString(buf)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte(seed+"\n"), 0o600)
	return seed
}
