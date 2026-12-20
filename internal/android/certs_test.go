package android

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigureAndroidCertsPriorityAndPreservesExisting(t *testing.T) {
	base := t.TempDir()
	conscryptDir := filepath.Join(base, "apex-conscrypt")
	systemDir := filepath.Join(base, "system-cacerts")
	missingDir := filepath.Join(base, "missing-user-cacerts")
	if err := os.MkdirAll(conscryptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(systemDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. When SSL_CERT_DIR is empty, sets existing dirs in priority order skipping missing ones.
	t.Setenv("SSL_CERT_DIR", "")
	got := configureAndroidCerts([]string{conscryptDir, systemDir, missingDir})
	want := conscryptDir + ":" + systemDir
	if got != want {
		t.Fatalf("configureAndroidCerts = %q, want %q", got, want)
	}
	if envVal := os.Getenv("SSL_CERT_DIR"); envVal != want {
		t.Fatalf("SSL_CERT_DIR = %q, want %q", envVal, want)
	}

	// 2. When SSL_CERT_DIR is already set, must NOT overwrite it.
	t.Setenv("SSL_CERT_DIR", "/custom/certs")
	got2 := configureAndroidCerts([]string{conscryptDir, systemDir})
	if got2 != "/custom/certs" || os.Getenv("SSL_CERT_DIR") != "/custom/certs" {
		t.Fatalf("existing SSL_CERT_DIR overwritten: got=%q env=%q", got2, os.Getenv("SSL_CERT_DIR"))
	}

	// 3. When none of the candidate dirs exist, leaves SSL_CERT_DIR empty.
	t.Setenv("SSL_CERT_DIR", "")
	if got3 := configureAndroidCerts([]string{missingDir}); got3 != "" {
		t.Fatalf("expected empty when no dirs exist, got %q", got3)
	}
}
