package android

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/procs"
)

const (
	// MinAppUID is Android's FIRST_APPLICATION_UID (10000).
	// Root (0) and system UIDs (< 10000) must never be blocked or killed.
	MinAppUID = 10000

	// DefaultPackagesListPath is Android's authoritative package -> UID mapping file.
	DefaultPackagesListPath = "/data/system/packages.list"
)

// PresetPackages maps Kirins;Gate desktop preset IDs to their corresponding Android package names.
var PresetPackages = map[string][]string{
	"claude":     {"com.anthropic.claude"},
	"chatgpt":    {"com.openai.chatgpt"},
	"gemini":     {"com.google.android.apps.bard"},
	"perplexity": {"ai.perplexity.app.android"},
	"telegram":   {"org.telegram.messenger", "org.telegram.messenger.web"},
	"discord":    {"com.discord"},
	"slack":      {"com.Slack"},
	"zoom":       {"us.zoom.videomeetings"},
	"notion":     {"notion.id"},
	"chrome":     {"com.android.chrome"},
	"firefox":    {"org.mozilla.firefox"},
	"edge":       {"com.microsoft.emmx"},
	"brave":      {"com.brave.browser"},
	"yandex":     {"com.yandex.browser"},
}

// blockedSystemPackages are critical OS/Play Services packages that must NEVER be
// filtered into user-app targets, frozen, killed, or blocked via iptables.
var blockedSystemPackages = map[string]bool{
	"android":                        true,
	"system_server":                  true,
	"com.google.android.gms":         true,
	"com.google.android.gsf":         true,
	"com.android.systemui":           true,
	"com.android.phone":              true,
	"com.android.networkstack":       true,
	"com.android.providers.telephony": true,
	"com.android.se":                 true,
	"com.android.shell":              true,
}

// IsBlockedSystemPackage reports whether pkg is a protected Android system/GMS package.
func IsBlockedSystemPackage(pkg string) bool {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if p == "" {
		return true
	}
	if i := strings.IndexByte(p, ':'); i >= 0 {
		p = p[:i]
	}
	return blockedSystemPackages[p]
}

// IsPackageName reports whether s looks like an Android package name (e.g. "com.openai.chatgpt").
func IsPackageName(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 3 || !strings.Contains(s, ".") {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_':
		default:
			return false
		}
	}
	return true
}

// PackagesForPreset returns the Android package names mapped to a built-in preset ID.
func PackagesForPreset(id string) []string {
	pkgs := PresetPackages[strings.ToLower(strings.TrimSpace(id))]
	if len(pkgs) == 0 {
		return nil
	}
	return append([]string(nil), pkgs...)
}

// ParsePackagesList parses Android's `/data/system/packages.list` format:
//
//	<package_name> <uid> <debuggable> <data_dir> <seinfo> ...
//
// Strictly excludes root/system UIDs (< 10000) and critical system packages such as
// `com.google.android.gms`, `android`, and `system_server`.
func ParsePackagesList(r io.Reader) map[string]int {
	out := map[string]int{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		pkg := strings.TrimSpace(fields[0])
		if pkg == "" || strings.HasPrefix(pkg, "#") || IsBlockedSystemPackage(pkg) {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid < MinAppUID {
			continue
		}
		out[pkg] = uid
	}
	return out
}

// ReadPackagesList reads and parses `/data/system/packages.list` (or path if non-empty).
func ReadPackagesList(path string) (map[string]int, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultPackagesListPath
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParsePackagesList(f), nil
}

// LookupPackageUID looks up a package's UID in pkgUIDs with exact match first and
// case-insensitive fallback (needed because config.Apps lowercases entries like "com.Slack").
func LookupPackageUID(pkgUIDs map[string]int, pkg string) (uid int, canonical string, ok bool) {
	if pkgUIDs == nil || IsBlockedSystemPackage(pkg) {
		return 0, "", false
	}
	if u, exists := pkgUIDs[pkg]; exists && u >= MinAppUID {
		return u, pkg, true
	}
	lower := strings.ToLower(strings.TrimSpace(pkg))
	for k, u := range pkgUIDs {
		if u >= MinAppUID && !IsBlockedSystemPackage(k) && strings.ToLower(k) == lower {
			return u, k, true
		}
	}
	return 0, "", false
}

// PackagesForConfig resolves all protected Android package names from cfg.Apps
// (both built-in presets and direct dotted package names) and cfg.CustomApps.
func PackagesForConfig(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(pkg string) {
		pkg = strings.TrimSpace(pkg)
		if !IsPackageName(pkg) || IsBlockedSystemPackage(pkg) {
			return
		}
		key := strings.ToLower(pkg)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, pkg)
	}

	for _, id := range cfg.Apps {
		id = strings.TrimSpace(id)
		if pkgs := PackagesForPreset(id); len(pkgs) > 0 {
			for _, pkg := range pkgs {
				add(pkg)
			}
		} else if IsPackageName(id) {
			add(id)
		}
	}
	for _, ca := range cfg.CustomApps {
		for _, m := range ca.Match {
			m = strings.TrimSpace(m)
			if IsPackageName(m) {
				add(m)
			}
		}
	}
	return out
}

// Targets resolves cfg into Android process match rules for guard.Guard
// (registered via procs.SetTargetResolver(android.Targets)).
func Targets(cfg *config.Config) []procs.Target {
	if cfg == nil {
		return nil
	}
	var ts []procs.Target
	for _, rawID := range cfg.Apps {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if id == "" {
			continue
		}
		if pkgs := PackagesForPreset(id); len(pkgs) > 0 {
			name := id
			if p, ok := procs.PresetByID(id); ok {
				name = p.Name
			}
			ts = append(ts, procs.Target{
				ID:   id,
				Name: name,
				Rule: procs.Rule{Names: pkgs},
			})
			continue
		}
		if IsPackageName(rawID) && !IsBlockedSystemPackage(rawID) {
			ts = append(ts, procs.Target{
				ID:   id,
				Name: strings.TrimSpace(rawID),
				Rule: procs.Rule{Names: []string{strings.TrimSpace(rawID)}},
			})
		}
	}
	for _, ca := range cfg.CustomApps {
		var match []string
		for _, m := range ca.Match {
			m = strings.TrimSpace(m)
			if m == "" || IsBlockedSystemPackage(m) {
				continue
			}
			match = append(match, m)
		}
		if len(match) == 0 {
			continue
		}
		ts = append(ts, procs.Target{
			ID:   strings.ToLower(strings.TrimSpace(ca.Name)),
			Name: strings.TrimSpace(ca.Name),
			Rule: procs.ParseMatch(match),
		})
	}
	return ts
}

// GroupPackages maps each guard group key ("" for shared allow rules, or an app_rules key)
// to the Android package names belonging to that group.
func GroupPackages(cfg *config.Config) map[string][]string {
	out := map[string][]string{}
	if cfg == nil {
		return out
	}
	addTo := func(groupKey, pkg string) {
		pkg = strings.TrimSpace(pkg)
		if !IsPackageName(pkg) || IsBlockedSystemPackage(pkg) {
			return
		}
		lower := strings.ToLower(pkg)
		for _, existing := range out[groupKey] {
			if strings.ToLower(existing) == lower {
				return
			}
		}
		out[groupKey] = append(out[groupKey], pkg)
	}
	groupKeyFor := func(id string) string {
		if _, ok := cfg.AppRules[id]; ok {
			return id
		}
		return ""
	}

	for _, rawID := range cfg.Apps {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if id == "" {
			continue
		}
		gk := groupKeyFor(id)
		if pkgs := PackagesForPreset(id); len(pkgs) > 0 {
			for _, pkg := range pkgs {
				addTo(gk, pkg)
			}
		} else if IsPackageName(rawID) {
			addTo(gk, rawID)
		}
	}
	for _, ca := range cfg.CustomApps {
		gk := groupKeyFor(strings.ToLower(strings.TrimSpace(ca.Name)))
		for _, m := range ca.Match {
			if IsPackageName(m) {
				addTo(gk, m)
			}
		}
	}
	return out
}
