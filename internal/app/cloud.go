package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/netwatch"
)

var (
	cloudURLMu       sync.RWMutex
	cloudURL         = config.DefaultInfra().EffectiveCloudURL()
	platformOSMu     sync.RWMutex
	platformOS       string
	deviceNameMu     sync.RWMutex
	customDeviceName string

	errCloud         = errors.New("the Kirins;Gate cloud service didn't answer")
	ErrCloudDisabled = errors.New("cloud_url is not configured in config.yaml (infra.domain or infra.cloud_url)")
)

// SetDeviceName overrides the device name reported to cloud endpoints and telemetry
// (used on Android where os.Hostname() returns "localhost", e.g. from ro.product.model).
// Pass "" to restore the default os.Hostname() behavior.
func SetDeviceName(name string) {
	deviceNameMu.Lock()
	customDeviceName = strings.TrimSpace(name)
	deviceNameMu.Unlock()
}

// SetPlatformOS overrides the OS name reported to cloud endpoints and telemetry
// (for example "android" when cross-compiled with GOOS=linux GOARCH=arm64).
// Pass "" to restore the default runtime.GOOS value.
func SetPlatformOS(osName string) {
	platformOSMu.Lock()
	platformOS = strings.ToLower(strings.TrimSpace(osName))
	platformOSMu.Unlock()
}

// PlatformOS returns the active platform OS identifier (defaults to runtime.GOOS).
func PlatformOS() string {
	platformOSMu.RLock()
	v := platformOS
	platformOSMu.RUnlock()
	if v != "" {
		return v
	}
	return runtime.GOOS
}

// SetCloudURL updates the active self-hosted cloud API base URL at runtime.
func SetCloudURL(u string) {
	cloudURLMu.Lock()
	cloudURL = strings.TrimRight(strings.TrimSpace(u), "/")
	cloudURLMu.Unlock()
}

// GetCloudURL returns the currently configured cloud API base URL (empty if disabled).
func GetCloudURL() string {
	cloudURLMu.RLock()
	defer cloudURLMu.RUnlock()
	return cloudURL
}

func deviceName() string {
	deviceNameMu.RLock()
	custom := customDeviceName
	deviceNameMu.RUnlock()
	if custom != "" {
		return custom
	}
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return PlatformOS()
	}
	return strings.TrimSpace(h)
}

func cloudCall(ctx context.Context, method, path, secret string, body any, out any) error {
	base := GetCloudURL()
	if base == "" {
		return ErrCloudDisabled
	}
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-KirinsGate-Secret", secret)
	}
	resp, err := netwatch.HTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errCloud
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// ---- optional user count (only when user explicitly enables usage_ping AND sets cloud_url) ----

func pingDayPath() string { return filepath.Join(Dir(), "ping-day") }

func releaseVersion(v string) bool {
	return v != "" && strings.Trim(v, "0123456789.") == ""
}

func PingLoop(ctx context.Context, version string, enabled func() bool) {
	if !releaseVersion(version) {
		return
	}
	for {
		day := time.Now().UTC().Format("2006-01-02")
		last, _ := os.ReadFile(pingDayPath())
		if GetCloudURL() != "" && enabled() && strings.TrimSpace(string(last)) != day {
			c, cancel := context.WithTimeout(ctx, 20*time.Second)
			if cloudCall(c, "POST", "/ping", "", map[string]string{"v": version, "os": PlatformOS()}, nil) == nil {
				_ = os.WriteFile(pingDayPath(), []byte(day), 0o644)
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

// ---- Telegram alerts, remote control & profile sync ----

type alertMsg struct {
	Text     string   `json:"text"`
	Category string   `json:"category,omitempty"`
	Buttons  []string `json:"buttons,omitempty"`
	Silent   bool     `json:"silent,omitempty"`
	Device   string   `json:"device,omitempty"`
}

// RemoteCommand is an action triggered from Telegram inline buttons or the Web Remote Panel.
type RemoteCommand struct {
	ID      string `json:"id"`
	Action  string `json:"action"` // pause_15, pause_60, unpause, allow_ip, allow_country, check_now, profile:<name>
	Value   string `json:"value,omitempty"`
	Created int64  `json:"created,omitempty"`
}

// CloudProfile is the sanitized settings profile synced across user's devices (no IPs or local router MACs).
type CloudProfile struct {
	Apps             []string                `json:"apps"`
	Countries        []string                `json:"countries"`
	RuleProfiles     map[string][]string     `json:"rule_profiles,omitempty"` // profile -> countries only
	CloseApps        bool                    `json:"close_apps"`
	CheckIPv6        bool                    `json:"check_ipv6"`
	DNSCheck         string                  `json:"dns_check"`
	CheckTimezone    bool                    `json:"check_timezone"`
	FlushDNSOnChange bool                    `json:"flush_dns_on_change"`
	Device           string                  `json:"device,omitempty"`
	UpdatedAt        string                  `json:"updated_at,omitempty"`
}

// IPReputation is returned by the self-hosted /api/reputation endpoint (checked against local open blocklists).
type IPReputation struct {
	IP        string   `json:"ip"`
	Score     int      `json:"score"` // 0..100 (100 = clean residential)
	Level     string   `json:"level"` // good, warn, bad
	ASN       string   `json:"asn,omitempty"`
	Org       string   `json:"org,omitempty"`
	Country   string   `json:"country,omitempty"`
	Flags     []string `json:"flags,omitempty"` // tor, vpn, datacenter, spamhaus, proxy
	CheckedAt string   `json:"checked_at,omitempty"`
}

// Telegram links this Kirins;Gate instance to a chat with the user's self-hosted bot.
type Telegram struct {
	mu     sync.Mutex
	Secret string `json:"secret"`
	Linked bool   `json:"linked"`
	queue  chan alertMsg
}

var TG = loadTelegram()

func telegramPath() string { return filepath.Join(Dir(), "telegram.json") }

func loadTelegram() *Telegram {
	t := &Telegram{queue: make(chan alertMsg, 32)}
	if b, err := os.ReadFile(telegramPath()); err == nil {
		_ = json.Unmarshal(b, t)
	}
	go t.sender()
	return t
}

func (t *Telegram) save() {
	b, _ := json.Marshal(t)
	_ = os.WriteFile(telegramPath(), b, 0o600)
}

func (t *Telegram) secret() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Secret
}

func (t *Telegram) IsLinked() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Linked
}

// Link starts linking and returns the t.me deep link from the user's self-hosted bot.
func (t *Telegram) Link(ctx context.Context) (string, error) {
	if GetCloudURL() == "" {
		return "", ErrCloudDisabled
	}
	t.mu.Lock()
	if t.Secret == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		t.Secret = hex.EncodeToString(b)
		t.save()
	}
	secret := t.Secret
	t.mu.Unlock()
	var r struct {
		URL string `json:"url"`
	}
	if err := cloudCall(ctx, "POST", "/tg/link", secret, map[string]string{
		"device": deviceName(),
		"os":     PlatformOS(),
	}, &r); err != nil {
		return "", err
	}
	if !strings.HasPrefix(r.URL, "https://t.me/") {
		return "", errCloud
	}
	return r.URL, nil
}

func (t *Telegram) Refresh(ctx context.Context) bool {
	secret := t.secret()
	if secret == "" || GetCloudURL() == "" {
		return false
	}
	var r struct {
		Linked bool `json:"linked"`
	}
	if err := cloudCall(ctx, "GET", "/tg/status", secret, nil, &r); err != nil {
		return t.IsLinked()
	}
	t.mu.Lock()
	if t.Linked != r.Linked {
		t.Linked = r.Linked
		t.save()
	}
	t.mu.Unlock()
	return r.Linked
}

func (t *Telegram) Unlink(ctx context.Context) {
	t.mu.Lock()
	secret := t.Secret
	t.Secret, t.Linked = "", false
	t.save()
	t.mu.Unlock()
	if secret != "" && GetCloudURL() != "" {
		_ = cloudCall(ctx, "POST", "/tg/unlink", secret, map[string]string{}, nil)
	}
}

// Send queues a plain alert message.
func (t *Telegram) Send(text string) {
	t.SendAlert(text, "vpn", nil, false)
}

// SendAlert queues an alert with optional category, inline buttons, and silent mode.
func (t *Telegram) SendAlert(text, category string, buttons []string, silent bool) {
	if !t.IsLinked() || GetCloudURL() == "" {
		return
	}
	select {
	case t.queue <- alertMsg{
		Text:     text,
		Category: category,
		Buttons:  buttons,
		Silent:   silent,
		Device:   deviceName(),
	}:
	default:
	}
}

func (t *Telegram) sender() {
	for msg := range t.queue {
		secret := t.secret()
		for try := 0; try < 3 && secret != ""; try++ {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			err := cloudCall(ctx, "POST", "/tg/send", secret, msg, nil)
			cancel()
			if err == nil {
				break
			}
			time.Sleep(time.Duration(try+1) * 10 * time.Second)
		}
	}
}

// Heartbeat pushes device status (never IP addresses!) for the Telegram/Web remote and returns pending commands.
func (t *Telegram) Heartbeat(ctx context.Context, payload map[string]any) ([]RemoteCommand, error) {
	secret := t.secret()
	if secret == "" || !t.IsLinked() || GetCloudURL() == "" {
		return nil, nil
	}
	payload["device"] = deviceName()
	payload["os"] = PlatformOS()
	var resp struct {
		Commands []RemoteCommand `json:"commands"`
	}
	if err := cloudCall(ctx, "POST", "/tg/heartbeat", secret, payload, &resp); err != nil {
		return nil, err
	}
	return resp.Commands, nil
}

// SaveProfile uploads a sanitized config profile (no IPs or local networks) for multi-device transfer.
func (t *Telegram) SaveProfile(ctx context.Context, cfg *config.Config) error {
	secret := t.secret()
	if secret == "" || !t.IsLinked() || GetCloudURL() == "" {
		return nil
	}
	rp := map[string][]string{}
	for name, al := range cfg.RuleProfiles {
		if len(al.Countries) > 0 {
			rp[name] = append([]string(nil), al.Countries...)
		}
	}
	p := CloudProfile{
		Apps:             append([]string(nil), cfg.Apps...),
		Countries:        append([]string(nil), cfg.Allow.Countries...),
		RuleProfiles:     rp,
		CloseApps:        cfg.CloseApps,
		CheckIPv6:        cfg.CheckIPv6,
		DNSCheck:         cfg.DNSCheck,
		CheckTimezone:    cfg.CheckTimezone,
		FlushDNSOnChange: cfg.FlushDNSOnChange,
		Device:           deviceName(),
	}
	return cloudCall(ctx, "PUT", "/profile", secret, p, nil)
}

// FetchProfile downloads the latest sanitized profile stored for this Telegram account.
func (t *Telegram) FetchProfile(ctx context.Context) (*CloudProfile, error) {
	secret := t.secret()
	if secret == "" || !t.IsLinked() || GetCloudURL() == "" {
		return nil, ErrCloudDisabled
	}
	var p CloudProfile
	if err := cloudCall(ctx, "GET", "/profile", secret, nil, &p); err != nil {
		return nil, err
	}
	if len(p.Apps) == 0 && len(p.Countries) == 0 {
		return nil, nil
	}
	return &p, nil
}

// CheckIPReputation queries the user's self-hosted /api/reputation endpoint for an IP's risk score.
func CheckIPReputation(ctx context.Context, ip string) (*IPReputation, error) {
	if GetCloudURL() == "" {
		return nil, ErrCloudDisabled
	}
	var rep IPReputation
	q := "/reputation?ip=" + url.QueryEscape(strings.TrimSpace(ip))
	if err := cloudCall(ctx, "GET", q, TG.secret(), nil, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}
