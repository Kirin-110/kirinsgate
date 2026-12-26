package procs

import (
	"fmt"
	"testing"

	"github.com/Kirin-110/kirinsgate/internal/config"
)

func TestRuleMatch(t *testing.T) {
	mac, _ := PresetByID("claude")
	cases := []struct {
		rule Rule
		p    Proc
		want bool
	}{
		{mac.Darwin, Proc{Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}, true},
		{mac.Darwin, Proc{Name: "Claude Helper (Renderer)", Path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)"}, true},
		{mac.Darwin, Proc{Name: "claude", Path: "/Users/u/.local/share/claude/versions/2.1.3"}, true},
		{mac.Darwin, Proc{Name: "node", Path: "/opt/homebrew/bin/node", Args: "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"}, true},
		{mac.Darwin, Proc{Name: "node", Path: "/opt/homebrew/bin/node", Args: "node server.js"}, false},
		{mac.Darwin, Proc{Name: "Safari", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, false},
		{mac.Windows, Proc{Name: "claude.exe", Path: `C:\Users\u\AppData\Local\AnthropicClaude\app-1.0\claude.exe`}, true},
		{mac.Windows, Proc{Name: "Claude.exe"}, true},
		{mac.Windows, Proc{Name: "claudette.exe"}, false},
		{ParseMatch([]string{"/MyApp.app/", "myapp.exe", "args:my-cli.js"}), Proc{Name: "MyApp.exe"}, true},
		{ParseMatch([]string{"/MyApp.app/"}), Proc{Name: "x", Path: "/Applications/MyApp.app/Contents/MacOS/x"}, true},
		{ParseMatch([]string{"args:my-cli.js"}), Proc{Name: "node", Args: "node /x/my-cli.js --flag"}, true},
		{ParseMatch([]string{`\Tools\`}), Proc{Name: "a.exe", Path: `C:\Tools\a.exe`}, true},
	}
	for i, c := range cases {
		if got := c.rule.Match(c.p); got != c.want {
			t.Errorf("case %d: Match(%+v) = %v", i, c.p, got)
		}
	}
}

func TestFilter(t *testing.T) {
	cfg := config.Default()
	cfg.Apps = []string{"claude", "nonexistent"}
	cfg.CustomApps = []config.CustomApp{{Name: "Tool", Match: []string{"tool"}}}
	all := []Proc{
		{PID: 10, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 11, Name: "tool"},
		{PID: 12, Name: "Safari"},
		{PID: 13, Name: "claude"}, // our own pid below
		{PID: 1, Name: "claude"},  // launchd/init is never touched
	}
	got := Filter(all, Targets(cfg), 13)
	if len(got) != 2 || got[0].PID != 10 || got[1].PID != 11 || got[1].App != "Tool" {
		t.Fatalf("Filter = %+v", got)
	}
	if names := AppNames(got); len(names) != 2 || names[0] != "Claude Code" {
		t.Fatalf("AppNames = %v", names)
	}
}

func TestPresetsComplete(t *testing.T) {
	seen := map[string]bool{}
	// Presets must stay grouped in order: desktop apps (0) -> CLI tools (1) -> browsers (2)
	// so tray menu separators stay aligned.
	group := 0
	for _, p := range Presets {
		if seen[p.ID] {
			t.Errorf("duplicate preset %s", p.ID)
		}
		seen[p.ID] = true
		if p.CLI && p.Browser {
			t.Errorf("preset %s has both CLI and Browser set", p.ID)
		}
		g := 0
		if p.CLI {
			g = 1
		} else if p.Browser {
			g = 2
		}
		if g < group {
			t.Errorf("preset %s (group %d) breaks Apps -> CLI -> Browsers order (after group %d)", p.ID, g, group)
		}
		group = g
		for _, osRule := range []struct {
			os   string
			rule Rule
		}{{"darwin", p.Darwin}, {"windows", p.Windows}, {"linux", p.Linux}} {
			r := osRule.rule
			if len(r.Names)+len(r.Paths)+len(r.Args) == 0 {
				t.Errorf("preset %s has an empty %s rule", p.ID, osRule.os)
			}
		}
	}
}

func TestCLIPresetsMatch(t *testing.T) {
	mustPreset := func(id string) Preset {
		t.Helper()
		p, ok := PresetByID(id)
		if !ok {
			t.Fatalf("missing preset %q", id)
		}
		if !p.CLI {
			t.Fatalf("preset %q must have CLI=true", id)
		}
		return p
	}

	// Verify top CLI presets and their display names.
	wantTop := []struct {
		id, name string
	}{
		{"claude", "Claude Code"},
		{"codex", "Codex CLI"},
		{"agy", "Antigravity CLI (agy)"},
	}
	var cliIDs []string
	for _, p := range Presets {
		if p.CLI {
			cliIDs = append(cliIDs, p.ID)
		}
	}
	for i, w := range wantTop {
		pr := mustPreset(w.id)
		if pr.Name != w.name {
			t.Errorf("preset %q Name = %q, want %q", w.id, pr.Name, w.name)
		}
		if i >= len(cliIDs) || cliIDs[i] != w.id {
			t.Errorf("CLI preset[%d] = %q, want %q", i, cliIDs[i], w.id)
		}
	}

	// Removed non-geo-blocked presets must no longer exist.
	for _, removed := range []string{"kimi", "qwen", "vibe", "goose", "openhands", "hermes", "plandex", "roocode", "llm", "mods", "sgpt", "aichat", "gh"} {
		if _, ok := PresetByID(removed); ok {
			t.Errorf("removed preset %q still present in Presets", removed)
		}
	}

	pos := []struct {
		id string
		os string
		p  Proc
	}{
		// Top AI Coding / Agent CLIs
		{"claude", "linux", Proc{Name: "claude", Path: "/usr/local/bin/claude"}},
		{"claude", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"}},
		{"claude", "darwin", Proc{Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}},
		{"claude", "windows", Proc{Name: "claude.exe", Path: `C:\Users\u\AppData\Local\AnthropicClaude\app-1.0\claude.exe`}},
		{"codex", "linux", Proc{Name: "codex"}},
		{"codex", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/@openai/codex/bin/codex.js"}},
		{"codex", "darwin", Proc{Name: "Codex", Path: "/Applications/Codex.app/Contents/MacOS/Codex"}},
		{"codex", "windows", Proc{Name: "codex.exe"}},
		{"agy", "linux", Proc{Name: "agy", Path: "/usr/bin/agy"}},
		{"agy", "darwin", Proc{Name: "agy", Path: "/usr/local/bin/agy"}},
		{"agy", "windows", Proc{Name: "agy.exe"}},
		{"gemini", "darwin", Proc{Name: "node", Args: "node /opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"}},
		{"copilot", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/@github/copilot/cli.js"}},
		{"cursor-agent", "linux", Proc{Name: "cursor-agent"}},
		{"cursor-agent", "linux", Proc{Name: "node", Path: "/home/u/.local/share/cursor-agent/versions/1.0/node", Args: "node /home/u/.local/share/cursor-agent/index.js"}},
		{"cursor-agent", "windows", Proc{Name: "node.exe", Path: `C:\Users\u\AppData\Local\cursor-agent\node.exe`}},
		{"opencode", "linux", Proc{Name: "opencode"}},
		{"aider", "linux", Proc{Name: "aider"}},
		{"aider", "linux", Proc{Name: "python3", Args: "python3 /home/u/.local/bin/aider --model sonnet"}},
		{"aider", "linux", Proc{Name: "uvx", Args: "uvx aider-chat"}},
		{"aider", "windows", Proc{Name: "aider.exe"}},
		{"amp", "linux", Proc{Name: "amp"}},
		{"amp", "darwin", Proc{Name: "node", Args: "node /usr/local/lib/node_modules/@sourcegraph/amp/bin/amp.js"}},
		{"pi", "linux", Proc{Name: "pi"}},
		{"pi", "linux", Proc{Name: "node", Args: "node /home/u/.npm/lib/node_modules/@mariozechner/pi-coding-agent/dist/cli.js"}},
		{"cline", "linux", Proc{Name: "cline"}},
		{"cline", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/cline/bin/cline.js"}},
		{"kilo", "linux", Proc{Name: "kilocode"}},
		{"kilo", "darwin", Proc{Name: "node", Args: "node /opt/homebrew/lib/node_modules/@kilocode/cli/bin.js"}},
		{"kiro", "linux", Proc{Name: "kiro-cli"}},
		{"kiro", "darwin", Proc{Name: "qchat"}},
		{"kiro", "windows", Proc{Name: "kiro.exe"}},
		{"droid", "linux", Proc{Name: "droid"}},
		{"droid", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/@factory/cli/bin/droid.js"}},
		{"auggie", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/@augmentcode/auggie/cli.js"}},
		{"crush", "linux", Proc{Name: "crush"}},
		// Cloud / Dev CLIs
		{"gcloud", "linux", Proc{Name: "python3", Args: "python3 /usr/lib/google-cloud-sdk/lib/gcloud.py auth login"}},
		{"gcloud", "windows", Proc{Name: "gcloud.exe"}},
		{"aws", "linux", Proc{Name: "aws"}},
		{"aws", "linux", Proc{Name: "python3", Args: "python3 -m awscli s3 ls"}},
		{"aws", "windows", Proc{Name: "aws.exe"}},
		{"wrangler", "linux", Proc{Name: "node", Args: "node /home/u/proj/node_modules/.bin/wrangler dev"}},
		{"vercel", "linux", Proc{Name: "node", Args: "node /usr/lib/node_modules/vercel/dist/index.js"}},
		{"supabase", "linux", Proc{Name: "supabase"}},
	}
	for _, tc := range pos {
		pr := mustPreset(tc.id)
		var r Rule
		switch tc.os {
		case "darwin":
			r = pr.Darwin
		case "windows":
			r = pr.Windows
		default:
			r = pr.Linux
		}
		if !r.Match(tc.p) {
			t.Errorf("preset %q (%s) failed to match %+v", tc.id, tc.os, tc.p)
		}
	}

	// Negative cases: ordinary processes and scripts must NOT match ANY CLI preset.
	neg := []Proc{
		{Name: "python", Path: "/usr/bin/python", Args: "python server.py"},
		{Name: "python3", Path: "/usr/bin/python3.12", Args: "python3 /home/u/work/my_llm_eval.py"},
		{Name: "python3", Path: "/usr/bin/python3", Args: "python3 /home/u/raider.py"},
		{Name: "node", Path: "/usr/bin/node", Args: "node index.js"},
		{Name: "node", Path: "/usr/bin/node", Args: "node /home/u/projects/api_client.js"},
		{Name: "node", Path: "/usr/bin/node", Args: "node /home/u/projects/recline/index.js"},
		{Name: "uv", Path: "/usr/bin/uv", Args: "uv run pytest"},
		{Name: "ping", Path: "/usr/bin/ping"},
		{Name: "ping.exe", Path: `C:\Windows\System32\ping.exe`},
		{Name: "bash", Path: "/bin/bash"},
		{Name: "curl", Path: "/usr/bin/curl"},
		{Name: "chromium", Path: "/usr/bin/chromium"},
		{Name: "antigravity", Path: "/usr/bin/antigravity"},
		{Name: "magy", Path: "/usr/bin/magy"},
		{Name: "magy.exe", Path: `C:\Tools\magy.exe`},
	}
	for _, pr := range Presets {
		if !pr.CLI {
			continue
		}
		for _, np := range neg {
			for _, osRule := range []struct {
				os   string
				rule Rule
			}{{"darwin", pr.Darwin}, {"windows", pr.Windows}, {"linux", pr.Linux}} {
				if osRule.rule.Match(np) {
					t.Errorf("CLI preset %q (%s) falsely matched %+v", pr.ID, osRule.os, np)
				}
			}
		}
	}
}

func TestIsInterpreter(t *testing.T) {
	for _, yes := range []string{"node", "node.exe", "python", "python3", "python3.12", "bun", "deno", "uv", "uvx", "uv.exe", "/usr/bin/uvx"} {
		if !isInterpreter(yes) {
			t.Errorf("isInterpreter(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{"bash", "curl", "claude", "aider", "gh", "ping"} {
		if isInterpreter(no) {
			t.Errorf("isInterpreter(%q) = true, want false", no)
		}
	}
}

func TestFilterIncludesChildren(t *testing.T) {
	cfg := config.Default()
	all := []Proc{
		{PID: 10, PPID: 1, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 20, PPID: 10, Name: "claude"},
		{PID: 30, PPID: 20, Name: "node", Args: "node mcp-server.js"},
		{PID: 31, PPID: 30, Name: "curl"},
		{PID: 40, PPID: 1, Name: "curl"},   // unrelated curl
		{PID: 50, PPID: 50, Name: "weird"}, // self-parented, must not loop
	}
	got := Filter(all, Targets(cfg), 999)
	var pids []int
	for _, p := range got {
		pids = append(pids, p.PID)
		if p.App != "Claude Code" {
			t.Errorf("pid %d labelled %q", p.PID, p.App)
		}
	}
	if fmt.Sprint(pids) != "[10 20 30 31]" {
		t.Fatalf("pids = %v", pids)
	}
}

// Kirins;Gate's own children (the panel window is Edge on Windows) are never
// frozen, even when that browser is protected.
func TestFilterSkipsOwnChildren(t *testing.T) {
	edge := Rule{Names: []string{"msedge"}}
	all := []Proc{
		{PID: 10, PPID: 1, Name: "kirinsgate.exe"},
		{PID: 11, PPID: 10, Name: "msedge.exe"}, // panel window
		{PID: 12, PPID: 11, Name: "msedge.exe"}, // its renderer
		{PID: 20, PPID: 1, Name: "msedge.exe"},  // the user's Edge
		{PID: 21, PPID: 20, Name: "msedge.exe"},
	}
	got := Filter(all, []Target{{ID: "edge", Name: "Edge", Rule: edge}}, 10)
	var pids []int
	for _, p := range got {
		pids = append(pids, p.PID)
	}
	if len(pids) != 2 || pids[0] != 20 || pids[1] != 21 {
		t.Fatalf("frozen %v, want [20 21]", pids)
	}
}
