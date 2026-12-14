package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"1.0.0", "1.1.0", true},
		{"1.0.0", "v1.0.1", true},
		{"1.9.0", "1.10.0", true},
		{"1.1.0", "1.1.0", false},
		{"2.0.0", "1.9.9", false},
		{"1.0.0-rc1", "1.0.0", true},
		{"dev", "9.9.9", false},
		{"7fadfec", "1.0.0", false},
		{"1.0.0", "garbage", false},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.latest); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.cur, c.latest, got)
		}
	}
}

func TestAssetName(t *testing.T) {
	for _, c := range [][3]string{
		{"windows", "amd64", "kirinsgate-windows-amd64.exe"},
		{"windows", "arm64", "kirinsgate-windows-arm64.exe"},
		{"linux", "amd64", "kirinsgate-linux-amd64.tar.gz"},
	} {
		if got := AssetName(c[0], c[1]); got != c[2] {
			t.Errorf("%s/%s -> %s", c[0], c[1], got)
		}
	}
}

func TestSumFor(t *testing.T) {
	sums := "BBB  kirinsgate-windows-amd64.exe\nccc *kirinsgate-linux-amd64.tar.gz\n"
	if sumFor(sums, "kirinsgate-windows-amd64.exe") != "bbb" || sumFor(sums, "kirinsgate-linux-amd64.tar.gz") != "ccc" {
		t.Fatal("sum not found")
	}
	if sumFor(sums, "kirinsgate-linux") != "" {
		t.Fatal("partial name matched")
	}
}

func TestVerifySignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("abc123  kirinsgate-linux-amd64.tar.gz\n")
	sig := ed25519.Sign(priv, msg)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	if err := VerifySignature(msg, sigB64, pubB64); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifySignature([]byte("tampered"), sigB64, pubB64); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered message accepted: %v", err)
	}
}

func TestFetchVerifies(t *testing.T) {
	name := AssetName(runtime.GOOS, runtime.GOARCH)
	body := []byte("the real build")
	sum := sha256.Sum256(body)
	sumsTxt := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sumsTxt)))

	tampered := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			w.Write([]byte(sumsTxt))
		case "/SHA256SUMS.txt.sig":
			w.Write([]byte(sigB64))
		case "/" + name:
			if tampered {
				w.Write([]byte("evil build"))
			} else {
				w.Write(body)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rel := Release{Tag: "v9.9.9"}
	rel.Assets = append(rel.Assets,
		struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}{name, srv.URL + "/" + name},
		struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}{"SHA256SUMS.txt", srv.URL + "/SHA256SUMS.txt"},
		struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}{"SHA256SUMS.txt.sig", srv.URL + "/SHA256SUMS.txt.sig"})

	if _, err := fetch(context.Background(), rel, t.TempDir(), pubB64, nil); err != nil {
		t.Fatalf("good signed file refused: %v", err)
	}
	tampered = true
	if _, err := fetch(context.Background(), rel, t.TempDir(), pubB64, nil); !errors.Is(err, ErrChecksum) {
		t.Fatalf("tampered file accepted: %v", err)
	}
	if _, err := fetch(context.Background(), Release{Tag: "v1"}, t.TempDir(), "", nil); err == nil {
		t.Fatal("release without the file accepted")
	}
}
