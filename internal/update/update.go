// Package update checks a self-hosted mirror or GitHub Releases for a newer Kirins;Gate,
// verifies SHA-256 checksums and optional Ed25519 signature, and installs it safely.
package update

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
)

func githubLatestURL() string {
	repo := strings.TrimSpace(config.BuildGitHubRepo)
	if repo == "" {
		repo = "Kirin-110/kirinsgate"
	}
	return "https://api.github.com/repos/" + repo + "/releases/latest"
}

// Release is the part of release JSON (GitHub or self-hosted mirror) that matters here.
type Release struct {
	Tag    string `json:"tag_name"`
	Page   string `json:"html_url"`
	Body   string `json:"body"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (r Release) Version() string { return strings.TrimPrefix(r.Tag, "v") }

func (r Release) asset(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Newer reports whether latest is a later version than current.
func Newer(current, latest string) bool {
	c, ok1 := parse(current)
	l, ok2 := parse(latest)
	if !ok1 || !ok2 {
		return false
	}
	for i := range c {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	// Pre-release (e.g. 1.0.0-rc1) is older than stable 1.0.0.
	return strings.Contains(current, "-") && !strings.Contains(latest, "-")
}

// AssetName is the release file for this OS and CPU.
func AssetName(goos, goarch string) string {
	switch goos {
	case "windows":
		return "kirinsgate-windows-" + goarch + ".exe"
	default:
		return "kirinsgate-linux-" + goarch + ".tar.gz"
	}
}

// Latest checks GitHub for the newest release (default fallback).
func Latest(ctx context.Context) (Release, error) {
	return LatestFrom(ctx, "")
}

// LatestFrom checks customURL first (if configured), falling back to GitHub Releases.
func LatestFrom(ctx context.Context, customURL string) (Release, error) {
	urls := []string{}
	if u := strings.TrimSpace(customURL); u != "" {
		urls = append(urls, u)
	}
	urls = append(urls, githubLatestURL())

	var lastErr error
	for _, u := range urls {
		r, err := fetchReleaseJSON(ctx, u)
		if err == nil && r.Tag != "" {
			return r, nil
		}
		lastErr = err
	}
	return Release{}, lastErr
}

func fetchReleaseJSON(ctx context.Context, u string) (Release, error) {
	var r Release
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return r, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := netwatch.HTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return r, fmt.Errorf("%s: %s", u, resp.Status)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
	return r, err
}

func sumFor(sums, name string) string {
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

// Progress is told how many bytes of the update are downloaded so far, and of how many (0 if unknown).
type Progress func(done, total int64)

type counter struct {
	done, total int64
	report      Progress
}

func (c *counter) Write(p []byte) (int, error) {
	c.done += int64(len(p))
	if c.report != nil {
		c.report(c.done, c.total)
	}
	return len(p), nil
}

func download(ctx context.Context, url, dst string, progress Progress) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := netwatch.HTTPClient(5 * time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	body := io.Reader(io.LimitReader(resp.Body, 200<<20))
	if progress != nil {
		body = io.TeeReader(body, &counter{total: max(resp.ContentLength, 0), report: progress})
	}
	if _, err := io.Copy(f, body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var (
	ErrChecksum  = errors.New("checksum mismatch: file is corrupted or tampered, update aborted")
	ErrSignature = errors.New("Ed25519 signature verification failed for SHA256SUMS.txt, update aborted")
)

// VerifySignature verifies a raw Ed25519 signature (base64 encoded) over sumsBytes using a base64 public key.
// Supports both raw 32-byte Ed25519 public keys and 44-byte SPKI DER keys (OpenSSL/PEM standard).
func VerifySignature(sumsBytes []byte, sigBase64, pubKeyBase64 string) error {
	pubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyBase64))
	if err != nil {
		return fmt.Errorf("%w: bad public key encoding", ErrSignature)
	}
	if len(pubRaw) == 44 {
		// Standard ASN.1 SPKI prefix for Ed25519 is 12 bytes followed by 32-byte key.
		pubRaw = pubRaw[12:]
	}
	if len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid public key length %d", ErrSignature, len(pubRaw))
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigBase64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: bad signature format", ErrSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), sumsBytes, sig) {
		return ErrSignature
	}
	return nil
}

func fetch(ctx context.Context, r Release, dir, pubKey string, progress Progress) (string, error) {
	name := AssetName(runtime.GOOS, runtime.GOARCH)
	url, sumsURL := r.asset(name), r.asset("SHA256SUMS.txt")
	if url == "" || sumsURL == "" {
		return "", fmt.Errorf("release %s does not contain %s", r.Tag, name)
	}
	sumsPath := filepath.Join(dir, "SHA256SUMS.txt")
	if err := download(ctx, sumsURL, sumsPath, nil); err != nil {
		return "", err
	}
	sumsBytes, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", err
	}
	// If an Ed25519 public key is configured, require a valid SHA256SUMS.txt.sig.
	if strings.TrimSpace(pubKey) != "" {
		sigURL := r.asset("SHA256SUMS.txt.sig")
		if sigURL == "" {
			return "", fmt.Errorf("%w: release missing SHA256SUMS.txt.sig", ErrSignature)
		}
		sigPath := filepath.Join(dir, "SHA256SUMS.txt.sig")
		if err := download(ctx, sigURL, sigPath, nil); err != nil {
			return "", err
		}
		sigBytes, err := os.ReadFile(sigPath)
		if err != nil {
			return "", err
		}
		if err := VerifySignature(sumsBytes, string(sigBytes), pubKey); err != nil {
			return "", err
		}
	}

	want := sumFor(string(sumsBytes), name)
	path := filepath.Join(dir, name)
	if err := download(ctx, url, path, progress); err != nil {
		return "", err
	}
	got, err := fileSum(path)
	if err != nil {
		return "", err
	}
	if want == "" || got != want {
		return "", ErrChecksum
	}
	return path, nil
}

// Install downloads, verifies (SHA-256 + optional Ed25519), and puts the new version in place.
func Install(ctx context.Context, r Release, progress Progress) (restart func() error, err error) {
	return InstallVerified(ctx, r, config.BuildUpdatePubKey, progress)
}

// InstallVerified installs with an explicit Ed25519 public key (empty = SHA-256 only).
func InstallVerified(ctx context.Context, r Release, pubKey string, progress Progress) (restart func() error, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	dir, err := os.MkdirTemp("", "kirinsgate-update-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file, err := fetch(ctx, r, dir, pubKey, progress)
	if err != nil {
		return nil, err
	}
	return replace(exe, file, dir)
}
