//go:build !windows

package main

import (
	"errors"
	"net/url"
	"os"
	"time"
)

func currentSystemProxy() *url.URL {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := os.Getenv(k); v != "" {
			if u, err := url.Parse(v); err == nil {
				return u
			}
		}
	}
	return nil
}

func applySystemProxy(string) error  { return errors.New("set-proxy is Windows-only") }
func sleepAndWake(time.Duration) error { return errors.New("sleep is Windows-only") }
