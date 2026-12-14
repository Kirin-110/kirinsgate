// win-canary is a standalone helper for automated Kirins;Gate end-to-end testing on Windows:
//   - -run          runs as a protected target app (parent + optional child), logging 250ms ticks,
//                   freeze-gap detections, and periodic public IP probes through the active system proxy.
//   - -parse-sub    fetches a VLESS subscription URL and generates Xray-core JSON configs per country.
//   - -set-proxy    sets/clears WinINET System Proxy and notifies Windows immediately.
//   - -sleep <sec>  arms a Win32 wakeable waitable timer and puts Windows into S3/Modern Standby sleep.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	runMode := flag.Bool("run", false, "run as canary target app")
	childMode := flag.Bool("child", false, "run as child canary process")
	spawnChild := flag.Bool("spawn-child", false, "spawn a child canary process to test process-tree freezing")
	logPath := flag.String("log", "canary.jsonl", "JSONL output log path")
	childLogPath := flag.String("child-log", "canary-child.jsonl", "child JSONL output log path")
	probeURL := flag.String("probe-url", "https://sync.cyberdeck.life:8443/ip", "IP probe URL for leak verification")

	parseSub := flag.String("parse-sub", "", "VLESS subscription URL to parse into Xray configs")
	outDir := flag.String("out", ".", "output directory for generated Xray configs")
	proxyPort := flag.Int("proxy-port", 10808, "local Xray HTTP/SOCKS port")

	setProxy := flag.String("set-proxy", "", "set WinINET proxy (host:port or 'off')")
	sleepSec := flag.Int("sleep", 0, "put Windows to sleep with automatic wake timer after N seconds")
	flag.Parse()

	switch {
	case *parseSub != "":
		if err := doParseSub(*parseSub, *outDir, *proxyPort); err != nil {
			fmt.Fprintln(os.Stderr, "parse-sub:", err)
			os.Exit(1)
		}
	case *setProxy != "":
		if err := applySystemProxy(*setProxy); err != nil {
			fmt.Fprintln(os.Stderr, "set-proxy:", err)
			os.Exit(1)
		}
		fmt.Println("proxy updated:", *setProxy)
	case *sleepSec > 0:
		if err := sleepAndWake(time.Duration(*sleepSec) * time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "sleep:", err)
			os.Exit(1)
		}
	case *runMode || *childMode:
		runCanary(*childMode, *spawnChild, *logPath, *childLogPath, *probeURL)
	default:
		flag.Usage()
	}
}

type logEntry struct {
	TS       string `json:"ts"`
	PID      int    `json:"pid"`
	Role     string `json:"role"`
	Event    string `json:"event"`
	Tick     int64  `json:"tick,omitempty"`
	GapMs    int64  `json:"gap_ms,omitempty"`
	IP       string `json:"ip,omitempty"`
	Proxy    string `json:"proxy,omitempty"`
	Err      string `json:"err,omitempty"`
}

func runCanary(isChild, spawnChild bool, logPath, childLogPath, probeURL string) {
	role := "parent"
	if isChild {
		role = "child"
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open log:", err)
		os.Exit(1)
	}
	defer f.Close()

	writeEv := func(e logEntry) {
		e.TS = time.Now().Format(time.RFC3339Nano)
		e.PID = os.Getpid()
		e.Role = role
		b, _ := json.Marshal(e)
		_, _ = f.Write(append(b, '\n'))
		_ = f.Sync()
	}

	var childCmd *exec.Cmd
	if !isChild && spawnChild {
		exe, _ := os.Executable()
		childCmd = exec.Command(exe, "-child", "-log", childLogPath, "-probe-url", probeURL)
		if err := childCmd.Start(); err == nil {
			writeEv(logEntry{Event: "spawned_child", Tick: int64(childCmd.Process.Pid)})
		}
	}

	writeEv(logEntry{Event: "started"})

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	// Background IP leak probe (every 1.2s, respects live Windows SystemProxy)
	stopProbe := make(chan struct{})
	if !isChild && probeURL != "" {
		go func() {
			t := time.NewTicker(1200 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stopProbe:
					return
				case <-t.C:
					ip, proxyStr, err := fetchIP(probeURL)
					if err != nil {
						writeEv(logEntry{Event: "ip_err", Proxy: proxyStr, Err: err.Error()})
					} else {
						writeEv(logEntry{Event: "ip_seen", IP: ip, Proxy: proxyStr})
					}
				}
			}
		}()
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var tick int64
	last := time.Now()
	for {
		select {
		case <-sig:
			close(stopProbe)
			if childCmd != nil && childCmd.Process != nil {
				_ = childCmd.Process.Kill()
			}
			writeEv(logEntry{Event: "stopped", Tick: tick})
			return
		case now := <-ticker.C:
			tick++
			gap := now.Sub(last).Milliseconds()
			last = now
			if gap > 1500 {
				writeEv(logEntry{Event: "thawed", Tick: tick, GapMs: gap})
			} else {
				writeEv(logEntry{Event: "tick", Tick: tick, GapMs: gap})
			}
		}
	}
}

func fetchIP(targetURL string) (string, string, error) {
	proxyURL := currentSystemProxy()
	proxyStr := ""
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
	}
	if proxyURL != nil {
		proxyStr = proxyURL.Host
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return "", proxyStr, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", proxyStr, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", proxyStr, err
	}
	return strings.TrimSpace(string(b)), proxyStr, nil
}

// ---- VLESS subscription parser -> Xray-core JSON configs ----

type nodeInfo struct {
	Key     string `json:"key"`
	Country string `json:"country"`
	Label   string `json:"label"`
	Config  string `json:"config"`
}

func doParseSub(subURL, outDir string, proxyPort int) error {
	_ = os.MkdirAll(outDir, 0o755)
	c := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest("GET", subURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "v2rayN/7.0")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	raw := strings.TrimSpace(string(rawBytes))
	text := raw
	if !strings.Contains(raw, "://") {
		if dec, err := decodeB64(raw); err == nil {
			text = dec
		}
	}

	var nodes []nodeInfo
	counts := map[string]int{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "vless://") {
			continue
		}
		u, err := url.Parse(ln)
		if err != nil {
			continue
		}
		label, _ := url.QueryUnescape(u.Fragment)
		cc := detectCountry(label)
		counts[cc]++
		key := fmt.Sprintf("%s_%d", strings.ToLower(cc), counts[cc])
		if strings.Contains(strings.ToLower(label), "fast") {
			key = strings.ToLower(cc) + "_fast"
		} else if strings.Contains(strings.ToLower(label), "filter") {
			key = strings.ToLower(cc) + "_alt"
		}
		cfgMap := buildXrayConfig(u, proxyPort)
		cfgFile := filepath.Join(outDir, "xray-"+key+".json")
		b, _ := json.MarshalIndent(cfgMap, "", "  ")
		if err := os.WriteFile(cfgFile, b, 0o600); err != nil {
			return err
		}
		nodes = append(nodes, nodeInfo{
			Key:     key,
			Country: cc,
			Label:   label,
			Config:  cfgFile,
		})
	}
	if len(nodes) == 0 {
		return fmt.Errorf("no vless:// nodes found in subscription")
	}
	meta, _ := json.MarshalIndent(nodes, "", "  ")
	return os.WriteFile(filepath.Join(outDir, "nodes.json"), meta, 0o644)
}

func decodeB64(s string) (string, error) {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", ""))
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.URLEncoding.DecodeString(s)
	}
	return string(b), err
}

func detectCountry(label string) string {
	l := strings.ToLower(label)
	switch {
	case strings.Contains(l, "latvia") || strings.Contains(label, "🇱🇻"):
		return "LV"
	case strings.Contains(l, "finland") || strings.Contains(label, "🇫🇮"):
		return "FI"
	case strings.Contains(l, "germany") || strings.Contains(label, "🇩🇪"):
		return "DE"
	case strings.Contains(l, "netherlands") || strings.Contains(label, "🇳🇱"):
		return "NL"
	case strings.Contains(l, "united states") || strings.Contains(label, "🇺🇸"):
		return "US"
	default:
		return "XX"
	}
}

func buildXrayConfig(u *url.URL, proxyPort int) map[string]any {
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	user := map[string]any{
		"id":         u.User.Username(),
		"encryption": defaultStr(q.Get("encryption"), "none"),
	}
	if flow := q.Get("flow"); flow != "" {
		user["flow"] = flow
	}

	netType := defaultStr(q.Get("type"), "tcp")
	sec := defaultStr(q.Get("security"), "none")
	stream := map[string]any{
		"network":  netType,
		"security": sec,
	}
	switch sec {
	case "reality":
		stream["realitySettings"] = map[string]any{
			"serverName":  q.Get("sni"),
			"fingerprint": defaultStr(q.Get("fp"), "chrome"),
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
			"spiderX":     defaultStr(q.Get("spx"), "/"),
		}
	case "tls":
		stream["tlsSettings"] = map[string]any{
			"serverName":  q.Get("sni"),
			"fingerprint": defaultStr(q.Get("fp"), "chrome"),
		}
	}
	switch netType {
	case "xhttp", "splithttp":
		xh := map[string]any{
			"path": defaultStr(q.Get("path"), "/"),
			"mode": defaultStr(q.Get("mode"), "auto"),
		}
		if host := q.Get("host"); host != "" {
			xh["host"] = host
		}
		stream["xhttpSettings"] = xh
	case "ws":
		ws := map[string]any{"path": defaultStr(q.Get("path"), "/")}
		if host := q.Get("host"); host != "" {
			ws["headers"] = map[string]string{"Host": host}
		}
		stream["wsSettings"] = ws
	}

	return map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "http-in",
				"listen":   "127.0.0.1",
				"port":     proxyPort,
				"protocol": "http",
				"settings": map[string]any{},
			},
			map[string]any{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     proxyPort + 1,
				"protocol": "socks",
				"settings": map[string]any{"udp": true},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": u.Hostname(),
							"port":    port,
							"users":   []any{user},
						},
					},
				},
				"streamSettings": stream,
			},
		},
	}
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}
