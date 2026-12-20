package android

import (
	"slices"
	"strings"
	"testing"

	"github.com/Kirin-110/kirinsgate/internal/config"
)

func TestParsePackagesListFiltersSystemAndGMS(t *testing.T) {
	sample := `
# comment line
android 1000 0 /data/system platform:privapp:targetSdkVersion=36
system_server 1000 0 /data/system platform
com.android.shell 2000 0 /data/user/0/com.android.shell platform
com.root.tool 0 0 /data/root platform
com.google.android.gms 10123 0 /data/user/0/com.google.android.gms default
com.google.android.gsf 10124 0 /data/user/0/com.google.android.gsf default
com.android.systemui 10125 0 /data/user/0/com.android.systemui platform
com.anthropic.claude 10201 0 /data/user/0/com.anthropic.claude default:targetSdkVersion=35
com.openai.chatgpt 10202 0 /data/user/0/com.openai.chatgpt default:targetSdkVersion=36
com.Slack 10203 0 /data/user/0/com.Slack default:targetSdkVersion=35
bad.line.missing.uid
bad.uid.pkg notanumber 0 /data/user/0/bad
`
	got := ParsePackagesList(strings.NewReader(sample))

	for _, forbidden := range []string{
		"android",
		"system_server",
		"com.android.shell",
		"com.root.tool",
		"com.google.android.gms",
		"com.google.android.gsf",
		"com.android.systemui",
		"bad.line.missing.uid",
		"bad.uid.pkg",
	} {
		if uid, ok := got[forbidden]; ok {
			t.Fatalf("forbidden package %q leaked into packages map with uid=%d", forbidden, uid)
		}
	}

	if got["com.anthropic.claude"] != 10201 {
		t.Fatalf("com.anthropic.claude uid = %d, want 10201", got["com.anthropic.claude"])
	}
	if got["com.openai.chatgpt"] != 10202 {
		t.Fatalf("com.openai.chatgpt uid = %d, want 10202", got["com.openai.chatgpt"])
	}
	if got["com.Slack"] != 10203 {
		t.Fatalf("com.Slack uid = %d, want 10203", got["com.Slack"])
	}

	// Case-insensitive lookup handles lowercased config.Apps entries like "com.slack".
	uid, canonical, ok := LookupPackageUID(got, "com.slack")
	if !ok || uid != 10203 || canonical != "com.Slack" {
		t.Fatalf("LookupPackageUID(com.slack) = (%d, %q, %v), want (10203, com.Slack, true)", uid, canonical, ok)
	}
}

func TestPackagesForConfigAndTargets(t *testing.T) {
	cfg := config.Default()
	cfg.Apps = []string{"claude", "chatgpt", "slack", "com.example.custom", "com.google.android.gms"}
	cfg.CustomApps = []config.CustomApp{
		{Name: "MyAI", Match: []string{"ai.custom.client", "com.google.android.gms"}},
	}

	pkgs := PackagesForConfig(cfg)
	want := []string{
		"com.anthropic.claude",
		"com.openai.chatgpt",
		"com.Slack",
		"com.example.custom",
		"ai.custom.client",
	}
	if !slices.Equal(pkgs, want) {
		t.Fatalf("PackagesForConfig = %v, want %v", pkgs, want)
	}

	tgts := Targets(cfg)
	if len(tgts) != 5 {
		t.Fatalf("len(Targets) = %d, want 5 (%+v)", len(tgts), tgts)
	}
	if tgts[0].ID != "claude" || !slices.Contains(tgts[0].Rule.Names, "com.anthropic.claude") {
		t.Fatalf("unexpected claude target: %+v", tgts[0])
	}
	if tgts[3].ID != "com.example.custom" || !slices.Contains(tgts[3].Rule.Names, "com.example.custom") {
		t.Fatalf("unexpected direct package target: %+v", tgts[3])
	}
}
