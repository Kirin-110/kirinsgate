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
	hwidOnce sync.Once
	hwidVal  string
)

// HWID returns a stable 64-character hex SHA-256 hash of the machine identifier.
// The raw OS machine ID is never exposed or transmitted.
func HWID() string {
	hwidOnce.Do(func() {
		hwidVal = computeHWID(readRawMachineID())
	})
	return hwidVal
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
