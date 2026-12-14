package netwatch

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AIRouteResult describes the IP, country, and response latency observed by an AI service endpoint.
type AIRouteResult struct {
	Service   string `json:"service"`
	URL       string `json:"url"`
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Proxy     string `json:"proxy,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
	Allowed   bool   `json:"allowed"`
	Error     bool   `json:"error,omitempty"`
}

type aiTarget struct {
	Name  string
	URL   string
	Trace bool // Cloudflare /cdn-cgi/trace returns ip= and loc= directly
}

var aiTargets = []aiTarget{
	{Name: "Claude", URL: "https://claude.ai/cdn-cgi/trace", Trace: true},
	{Name: "ChatGPT", URL: "https://chatgpt.com/cdn-cgi/trace", Trace: true},
	{Name: "Perplexity", URL: "https://perplexity.ai/cdn-cgi/trace", Trace: true},
	{Name: "OpenAI API", URL: "https://api.openai.com/cdn-cgi/trace", Trace: true},
	{Name: "Anthropic API", URL: "https://api.anthropic.com/", Trace: false},
	{Name: "Gemini", URL: "https://gemini.google.com/", Trace: false},
}

// ClaudeCodeProxy checks ~/.claude/settings.json and HTTPS_PROXY for a per-CLI proxy.
func ClaudeCodeProxy() *url.URL {
	if home, err := os.UserHomeDir(); err == nil {
		if b, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json")); err == nil {
			var doc struct {
				Env map[string]string `json:"env"`
			}
			if json.Unmarshal(b, &doc) == nil {
				for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
					if v := strings.TrimSpace(doc.Env[k]); v != "" {
						if u, err := url.Parse(v); err == nil && u.Host != "" {
							return u
						}
					}
				}
			}
		}
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				return u
			}
		}
	}
	return nil
}

// CheckAIRoutes probes key AI services to catch split-routing leaks and measure latency.
func CheckAIRoutes(ctx context.Context, geo *Geo, allowFn func(ip, cc string) bool, timeout time.Duration) []AIRouteResult {
	sysProxy := SystemProxy()
	cliProxy := ClaudeCodeProxy()
	out := make([]AIRouteResult, len(aiTargets))
	var wg sync.WaitGroup
	for i, tgt := range aiTargets {
		wg.Add(1)
		go func(i int, tgt aiTarget) {
			defer wg.Done()
			p := sysProxy
			if tgt.Name == "Claude" && cliProxy != nil {
				p = cliProxy
			}
			res := AIRouteResult{Service: tgt.Name, URL: tgt.URL}
			if p != nil {
				res.Proxy = p.Host
			}
			c := client(p, timeout, "tcp")
			req, err := http.NewRequestWithContext(ctx, "GET", tgt.URL, nil)
			if err != nil {
				res.Error = true
				out[i] = res
				return
			}
			req.Header.Set("User-Agent", "curl/8.7.1")
			t0 := time.Now()
			resp, err := c.Do(req)
			res.LatencyMs = time.Since(t0).Milliseconds()
			if err != nil {
				res.Error = true
				out[i] = res
				return
			}
			defer resp.Body.Close()
			if tgt.Trace && resp.StatusCode == 200 {
				sc := bufio.NewScanner(resp.Body)
				for sc.Scan() {
					line := sc.Text()
					if k, v, ok := strings.Cut(line, "="); ok {
						switch k {
						case "ip":
							if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
								res.IP = a.String()
							}
						case "loc":
							v = strings.ToUpper(strings.TrimSpace(v))
							if len(v) == 2 && v != "XX" && v != "T1" {
								res.Country = v
							}
						}
					}
				}
			}
			if res.IP != "" && res.Country == "" && geo != nil {
				res.Country = geo.Country(ctx, res.IP, timeout)
			}
			if res.IP != "" && allowFn != nil {
				res.Allowed = allowFn(res.IP, res.Country)
			} else if !tgt.Trace {
				res.Allowed = true // latency-only probe
			}
			out[i] = res
		}(i, tgt)
	}
	wg.Wait()
	return out
}
