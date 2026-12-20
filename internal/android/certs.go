package android

import (
	"os"
	"strings"
)

// defaultAndroidCertDirs lists Android's system and APEX CA certificate directories
// in priority order (Android 14–17 Conscrypt APEX first, legacy /system fallback, then user CAs).
var defaultAndroidCertDirs = []string{
	"/apex/com.android.conscrypt/cacerts",
	"/system/etc/security/cacerts",
	"/data/misc/user/0/cacerts-added",
}

// ConfigureAndroidCerts sets SSL_CERT_DIR to the existing Android CA certificate
// directories when SSL_CERT_DIR is not already set. Must be called at process startup
// before any crypto/x509 or net/http TLS requests so static CGO_ENABLED=0 Go binaries
// trust Android 14–17 Conscrypt APEX root CAs.
func ConfigureAndroidCerts() string {
	return configureAndroidCerts(defaultAndroidCertDirs)
}

func configureAndroidCerts(candidates []string) string {
	if existing := strings.TrimSpace(os.Getenv("SSL_CERT_DIR")); existing != "" {
		return existing
	}
	var found []string
	for _, dir := range candidates {
		st, err := os.Stat(dir)
		if err == nil && st.IsDir() {
			found = append(found, dir)
		}
	}
	if len(found) == 0 {
		return ""
	}
	val := strings.Join(found, ":")
	_ = os.Setenv("SSL_CERT_DIR", val)
	return val
}
