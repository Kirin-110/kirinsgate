// Package procs finds the protected apps' processes and freezes, resumes and closes them.
package procs

import (
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/Kirin-110/kirinsgate/internal/config"
)

// Proc is one running process.
type Proc struct {
	PID   int
	PPID  int
	Start int64  // start time in OS units, 0 if unknown; actions skip a reused PID whose start differs
	Name  string // executable file name: "Claude", "claude.exe"
	Path  string // full executable path, may be empty if the OS hides it
	Args  string // command line, only collected for interpreters (node, python...)
	App   string // which protected app it belongs to (display name)
	AppID string // its preset id or lowercased custom name
}

// Rule matches processes of one app. See config template for the syntax.
type Rule struct {
	Names []string // exact executable name, case-insensitive, ".exe" optional
	Paths []string // substring of the executable path
	Args  []string // substring of the command line
}

type Preset struct {
	ID, Name string
	CLI      bool // terminal/CLI tool; listed separately between apps and browsers
	Browser  bool // frozen whole, with every tab; listed separately
	Darwin   Rule
	Windows  Rule
	Linux    Rule
}

func (p Preset) Rule() Rule {
	switch runtime.GOOS {
	case "darwin":
		return p.Darwin
	case "windows":
		return p.Windows
	default:
		return p.Linux
	}
}

// Presets are the apps people most often keep behind a VPN.
// Order matters for the tray menu separators: desktop apps → CLI tools → browsers.
var Presets = []Preset{
	{ID: "claude", Name: "Claude",
		Darwin:  Rule{Paths: []string{"/Claude.app/"}, Names: []string{"claude"}, Args: []string{"@anthropic-ai/claude-code"}},
		Windows: Rule{Names: []string{"claude"}, Paths: []string{`\AnthropicClaude\`}},
		Linux:   Rule{Names: []string{"claude"}, Args: []string{"@anthropic-ai/claude-code"}}},
	{ID: "chatgpt", Name: "ChatGPT",
		Darwin:  Rule{Paths: []string{"/ChatGPT.app/"}},
		Windows: Rule{Names: []string{"ChatGPT"}},
		Linux:   Rule{Names: []string{"chatgpt"}}},
	{ID: "codex", Name: "Codex",
		Darwin:  Rule{Paths: []string{"/Codex.app/"}, Names: []string{"codex"}, Args: []string{"@openai/codex"}},
		Windows: Rule{Names: []string{"codex"}},
		Linux:   Rule{Names: []string{"codex"}, Args: []string{"@openai/codex"}}},
	{ID: "cursor", Name: "Cursor",
		Darwin:  Rule{Paths: []string{"/Cursor.app/"}},
		Windows: Rule{Names: []string{"Cursor"}},
		Linux:   Rule{Names: []string{"cursor"}}},
	{ID: "windsurf", Name: "Windsurf",
		Darwin:  Rule{Paths: []string{"/Windsurf.app/"}},
		Windows: Rule{Names: []string{"Windsurf"}},
		Linux:   Rule{Names: []string{"windsurf"}}},
	{ID: "perplexity", Name: "Perplexity",
		Darwin:  Rule{Paths: []string{"/Perplexity.app/"}},
		Windows: Rule{Names: []string{"Perplexity"}},
		Linux:   Rule{Names: []string{"perplexity"}}},
	{ID: "vscode", Name: "Visual Studio Code",
		Darwin:  Rule{Paths: []string{"/Visual Studio Code.app/"}, Names: []string{"code"}},
		Windows: Rule{Names: []string{"Code"}, Paths: []string{`\Microsoft VS Code\`}},
		Linux:   Rule{Names: []string{"code"}, Paths: []string{"/usr/share/code/", "/opt/visual-studio-code/"}}},
	{ID: "antigravity", Name: "Antigravity",
		Darwin:  Rule{Paths: []string{"/Antigravity.app/"}, Names: []string{"antigravity"}},
		Windows: Rule{Names: []string{"Antigravity"}, Paths: []string{`\Antigravity\`}},
		Linux:   Rule{Names: []string{"antigravity"}, Paths: []string{"/antigravity/"}}},
	{ID: "telegram", Name: "Telegram",
		Darwin:  Rule{Paths: []string{"/Telegram.app/"}},
		Windows: Rule{Names: []string{"Telegram"}},
		Linux:   Rule{Names: []string{"telegram-desktop", "Telegram"}}},
	{ID: "discord", Name: "Discord",
		Darwin:  Rule{Paths: []string{"/Discord.app/"}},
		Windows: Rule{Names: []string{"Discord"}},
		Linux:   Rule{Names: []string{"Discord", "discord"}}},
	{ID: "slack", Name: "Slack",
		Darwin:  Rule{Paths: []string{"/Slack.app/"}},
		Windows: Rule{Names: []string{"slack"}},
		Linux:   Rule{Names: []string{"slack"}}},
	{ID: "zoom", Name: "Zoom",
		Darwin:  Rule{Paths: []string{"/zoom.us.app/"}},
		Windows: Rule{Names: []string{"Zoom"}},
		Linux:   Rule{Names: []string{"zoom"}}},
	{ID: "figma", Name: "Figma",
		Darwin:  Rule{Paths: []string{"/Figma.app/"}},
		Windows: Rule{Names: []string{"Figma"}},
		Linux:   Rule{Names: []string{"figma-linux", "figma"}}},
	{ID: "notion", Name: "Notion",
		Darwin:  Rule{Paths: []string{"/Notion.app/"}},
		Windows: Rule{Names: []string{"Notion"}},
		Linux:   Rule{Names: []string{"notion", "notion-app"}}},
	{ID: "steam", Name: "Steam",
		Darwin:  Rule{Paths: []string{"/Steam.app/"}, Names: []string{"steam_osx"}},
		Windows: Rule{Names: []string{"steam", "steamwebhelper"}},
		Linux:   Rule{Names: []string{"steam", "steamwebhelper"}}},

	// AI Coding / Agent CLIs.
	{ID: "copilot", Name: "GitHub Copilot", CLI: true,
		Darwin:  Rule{Names: []string{"copilot"}, Args: []string{"@github/copilot"}},
		Windows: Rule{Names: []string{"copilot"}, Args: []string{"@github/copilot", `@github\copilot`}},
		Linux:   Rule{Names: []string{"copilot"}, Args: []string{"@github/copilot"}}},
	{ID: "gemini", Name: "Gemini CLI", CLI: true,
		Darwin:  Rule{Names: []string{"gemini"}, Args: []string{"@google/gemini-cli"}},
		Windows: Rule{Names: []string{"gemini"}, Args: []string{"@google/gemini-cli", `@google\gemini-cli`}},
		Linux:   Rule{Names: []string{"gemini"}, Args: []string{"@google/gemini-cli"}}},
	{ID: "opencode", Name: "OpenCode", CLI: true,
		Darwin:  Rule{Names: []string{"opencode"}, Args: []string{"opencode-ai", "/opencode"}},
		Windows: Rule{Names: []string{"opencode", "OpenCode"}, Args: []string{"opencode-ai", `\opencode`, "/opencode"}},
		Linux:   Rule{Names: []string{"opencode"}, Args: []string{"opencode-ai", "/opencode"}}},
	{ID: "aider", Name: "Aider", CLI: true,
		Darwin:  Rule{Names: []string{"aider"}, Args: []string{"aider-chat", "/aider", "-m aider"}},
		Windows: Rule{Names: []string{"aider"}, Args: []string{"aider-chat", `\aider`, "/aider", "-m aider"}},
		Linux:   Rule{Names: []string{"aider"}, Args: []string{"aider-chat", "/aider", "-m aider"}}},
	{ID: "amp", Name: "Amp", CLI: true,
		Darwin:  Rule{Names: []string{"amp"}, Args: []string{"@sourcegraph/amp"}},
		Windows: Rule{Names: []string{"amp"}, Args: []string{"@sourcegraph/amp", `@sourcegraph\amp`}},
		Linux:   Rule{Names: []string{"amp"}, Args: []string{"@sourcegraph/amp"}}},
	{ID: "pi", Name: "Pi", CLI: true,
		Darwin:  Rule{Names: []string{"pi"}, Args: []string{"@mariozechner/pi-coding-agent", "pi-coding-agent"}},
		Windows: Rule{Names: []string{"pi"}, Args: []string{"@mariozechner/pi-coding-agent", `@mariozechner\pi-coding-agent`, "pi-coding-agent"}},
		Linux:   Rule{Names: []string{"pi"}, Args: []string{"@mariozechner/pi-coding-agent", "pi-coding-agent"}}},
	{ID: "cursor-agent", Name: "Cursor Agent", CLI: true,
		Darwin:  Rule{Names: []string{"cursor-agent"}, Paths: []string{"/cursor-agent/"}, Args: []string{"cursor-agent"}},
		Windows: Rule{Names: []string{"cursor-agent"}, Paths: []string{`\cursor-agent\`}, Args: []string{"cursor-agent"}},
		Linux:   Rule{Names: []string{"cursor-agent"}, Paths: []string{"/cursor-agent/"}, Args: []string{"cursor-agent"}}},
	{ID: "cline", Name: "Cline CLI", CLI: true,
		Darwin:  Rule{Names: []string{"cline"}, Args: []string{"/cline", "cline-cli"}},
		Windows: Rule{Names: []string{"cline"}, Args: []string{`\cline`, "/cline", "cline-cli"}},
		Linux:   Rule{Names: []string{"cline"}, Args: []string{"/cline", "cline-cli"}}},
	{ID: "kilo", Name: "Kilo Code", CLI: true,
		Darwin:  Rule{Names: []string{"kilocode", "kilo"}, Args: []string{"@kilocode/cli", "kilocode"}},
		Windows: Rule{Names: []string{"kilocode", "kilo"}, Args: []string{"@kilocode/cli", `@kilocode\cli`, "kilocode"}},
		Linux:   Rule{Names: []string{"kilocode", "kilo"}, Args: []string{"@kilocode/cli", "kilocode"}}},
	{ID: "qwen", Name: "Qwen Code", CLI: true,
		Darwin:  Rule{Names: []string{"qwen"}, Args: []string{"@qwen-code/qwen-code", "qwen-code"}},
		Windows: Rule{Names: []string{"qwen"}, Args: []string{"@qwen-code/qwen-code", `@qwen-code\qwen-code`, "qwen-code"}},
		Linux:   Rule{Names: []string{"qwen"}, Args: []string{"@qwen-code/qwen-code", "qwen-code"}}},
	{ID: "goose", Name: "Goose", CLI: true,
		Darwin:  Rule{Names: []string{"goose"}, Args: []string{"/goose"}},
		Windows: Rule{Names: []string{"goose"}, Args: []string{`\goose`, "/goose"}},
		Linux:   Rule{Names: []string{"goose"}, Args: []string{"/goose"}}},
	{ID: "kiro", Name: "Kiro CLI", CLI: true,
		Darwin:  Rule{Names: []string{"kiro-cli", "kiro", "qchat"}, Args: []string{"kiro-cli"}},
		Windows: Rule{Names: []string{"kiro-cli", "kiro", "qchat"}, Args: []string{"kiro-cli"}},
		Linux:   Rule{Names: []string{"kiro-cli", "kiro", "qchat"}, Args: []string{"kiro-cli"}}},
	{ID: "droid", Name: "Factory Droid", CLI: true,
		Darwin:  Rule{Names: []string{"droid"}, Args: []string{"@factory/cli", "factory-cli"}},
		Windows: Rule{Names: []string{"droid"}, Args: []string{"@factory/cli", `@factory\cli`, "factory-cli"}},
		Linux:   Rule{Names: []string{"droid"}, Args: []string{"@factory/cli", "factory-cli"}}},
	{ID: "kimi", Name: "Kimi CLI", CLI: true,
		Darwin:  Rule{Names: []string{"kimi"}, Args: []string{"kimi-cli", "/kimi"}},
		Windows: Rule{Names: []string{"kimi"}, Args: []string{"kimi-cli", `\kimi`, "/kimi"}},
		Linux:   Rule{Names: []string{"kimi"}, Args: []string{"kimi-cli", "/kimi"}}},
	{ID: "vibe", Name: "Mistral Vibe", CLI: true,
		Darwin:  Rule{Names: []string{"vibe", "mistral-vibe"}, Args: []string{"mistral-vibe"}},
		Windows: Rule{Names: []string{"vibe", "mistral-vibe"}, Args: []string{"mistral-vibe"}},
		Linux:   Rule{Names: []string{"vibe", "mistral-vibe"}, Args: []string{"mistral-vibe"}}},
	{ID: "crush", Name: "Crush", CLI: true,
		Darwin:  Rule{Names: []string{"crush"}, Args: []string{"/crush"}},
		Windows: Rule{Names: []string{"crush"}, Args: []string{`\crush`, "/crush"}},
		Linux:   Rule{Names: []string{"crush"}, Args: []string{"/crush"}}},
	{ID: "auggie", Name: "Auggie", CLI: true,
		Darwin:  Rule{Names: []string{"auggie"}, Args: []string{"@augmentcode/auggie"}},
		Windows: Rule{Names: []string{"auggie"}, Args: []string{"@augmentcode/auggie", `@augmentcode\auggie`}},
		Linux:   Rule{Names: []string{"auggie"}, Args: []string{"@augmentcode/auggie"}}},
	{ID: "openhands", Name: "OpenHands", CLI: true,
		Darwin:  Rule{Names: []string{"openhands"}, Args: []string{"/openhands", "openhands-ai", "-m openhands"}},
		Windows: Rule{Names: []string{"openhands"}, Args: []string{`\openhands`, "/openhands", "openhands-ai", "-m openhands"}},
		Linux:   Rule{Names: []string{"openhands"}, Args: []string{"/openhands", "openhands-ai", "-m openhands"}}},
	{ID: "hermes", Name: "Hermes Agent", CLI: true,
		Darwin:  Rule{Names: []string{"hermes"}, Args: []string{"hermes-agent", "/hermes"}},
		Windows: Rule{Names: []string{"hermes"}, Args: []string{"hermes-agent", `\hermes`, "/hermes"}},
		Linux:   Rule{Names: []string{"hermes"}, Args: []string{"hermes-agent", "/hermes"}}},
	{ID: "plandex", Name: "Plandex", CLI: true,
		Darwin:  Rule{Names: []string{"plandex"}, Args: []string{"/plandex"}},
		Windows: Rule{Names: []string{"plandex"}, Args: []string{`\plandex`, "/plandex"}},
		Linux:   Rule{Names: []string{"plandex"}, Args: []string{"/plandex"}}},
	{ID: "roocode", Name: "Roo Code", CLI: true,
		Darwin:  Rule{Names: []string{"roo", "roocode"}, Args: []string{"@roocode/cli", "roocode"}},
		Windows: Rule{Names: []string{"roo", "roocode"}, Args: []string{"@roocode/cli", `@roocode\cli`, "roocode"}},
		Linux:   Rule{Names: []string{"roo", "roocode"}, Args: []string{"@roocode/cli", "roocode"}}},
	{ID: "llm", Name: "LLM CLI", CLI: true,
		Darwin:  Rule{Names: []string{"llm"}, Args: []string{"/llm"}},
		Windows: Rule{Names: []string{"llm"}, Args: []string{`\llm`, "/llm"}},
		Linux:   Rule{Names: []string{"llm"}, Args: []string{"/llm"}}},
	{ID: "mods", Name: "Mods", CLI: true,
		Darwin:  Rule{Names: []string{"mods"}},
		Windows: Rule{Names: []string{"mods"}},
		Linux:   Rule{Names: []string{"mods"}}},
	{ID: "sgpt", Name: "ShellGPT", CLI: true,
		Darwin:  Rule{Names: []string{"sgpt"}, Args: []string{"shell-gpt", "/sgpt"}},
		Windows: Rule{Names: []string{"sgpt"}, Args: []string{"shell-gpt", `\sgpt`, "/sgpt"}},
		Linux:   Rule{Names: []string{"sgpt"}, Args: []string{"shell-gpt", "/sgpt"}}},
	{ID: "aichat", Name: "AIChat", CLI: true,
		Darwin:  Rule{Names: []string{"aichat"}},
		Windows: Rule{Names: []string{"aichat"}},
		Linux:   Rule{Names: []string{"aichat"}}},

	// Cloud / Dev CLIs.
	{ID: "gh", Name: "GitHub CLI", CLI: true,
		Darwin:  Rule{Names: []string{"gh"}},
		Windows: Rule{Names: []string{"gh"}},
		Linux:   Rule{Names: []string{"gh"}}},
	{ID: "wrangler", Name: "Wrangler", CLI: true,
		Darwin:  Rule{Names: []string{"wrangler"}, Args: []string{"/wrangler"}},
		Windows: Rule{Names: []string{"wrangler"}, Args: []string{`\wrangler`, "/wrangler"}},
		Linux:   Rule{Names: []string{"wrangler"}, Args: []string{"/wrangler"}}},
	{ID: "vercel", Name: "Vercel CLI", CLI: true,
		Darwin:  Rule{Names: []string{"vercel"}, Args: []string{"/vercel"}},
		Windows: Rule{Names: []string{"vercel"}, Args: []string{`\vercel`, "/vercel"}},
		Linux:   Rule{Names: []string{"vercel"}, Args: []string{"/vercel"}}},
	{ID: "supabase", Name: "Supabase CLI", CLI: true,
		Darwin:  Rule{Names: []string{"supabase"}, Args: []string{"/supabase"}},
		Windows: Rule{Names: []string{"supabase"}, Args: []string{`\supabase`, "/supabase"}},
		Linux:   Rule{Names: []string{"supabase"}, Args: []string{"/supabase"}}},
	{ID: "gcloud", Name: "Google Cloud CLI", CLI: true,
		Darwin:  Rule{Names: []string{"gcloud"}, Args: []string{"gcloud.py", "google-cloud-sdk", "/gcloud"}},
		Windows: Rule{Names: []string{"gcloud"}, Args: []string{"gcloud.py", "google-cloud-sdk", `\gcloud`, "/gcloud"}},
		Linux:   Rule{Names: []string{"gcloud"}, Args: []string{"gcloud.py", "google-cloud-sdk", "/gcloud"}}},
	{ID: "aws", Name: "AWS CLI", CLI: true,
		Darwin:  Rule{Names: []string{"aws"}, Args: []string{"awscli", "/aws"}},
		Windows: Rule{Names: []string{"aws"}, Args: []string{"awscli", `\aws`, "/aws"}},
		Linux:   Rule{Names: []string{"aws"}, Args: []string{"awscli", "/aws"}}},

	// Browsers, for AI used on the web.
	{ID: "chrome", Name: "Google Chrome", Browser: true,
		Darwin:  Rule{Paths: []string{"/Google Chrome.app/"}},
		Windows: Rule{Names: []string{"chrome"}},
		Linux:   Rule{Names: []string{"chrome", "google-chrome"}}},
	{ID: "yandex", Name: "Яндекс Браузер", Browser: true,
		Darwin:  Rule{Paths: []string{"/Yandex.app/"}},
		Windows: Rule{Paths: []string{`\Yandex\YandexBrowser\`}},
		Linux:   Rule{Paths: []string{"/opt/yandex/browser"}}},
	{ID: "edge", Name: "Microsoft Edge", Browser: true,
		Darwin:  Rule{Paths: []string{"/Microsoft Edge.app/"}},
		Windows: Rule{Names: []string{"msedge"}},
		Linux:   Rule{Names: []string{"msedge", "microsoft-edge"}}},
	{ID: "brave", Name: "Brave", Browser: true,
		Darwin:  Rule{Paths: []string{"/Brave Browser.app/"}},
		Windows: Rule{Names: []string{"brave"}},
		Linux:   Rule{Names: []string{"brave", "brave-browser"}}},
	{ID: "comet", Name: "Comet", Browser: true,
		Darwin:  Rule{Paths: []string{"/Comet.app/"}},
		Windows: Rule{Names: []string{"comet"}},
		Linux:   Rule{Names: []string{"comet"}}},
	{ID: "firefox", Name: "Firefox", Browser: true,
		Darwin:  Rule{Paths: []string{"/Firefox.app/"}},
		Windows: Rule{Names: []string{"firefox"}},
		Linux:   Rule{Names: []string{"firefox", "firefox-bin"}}},
}

func PresetByID(id string) (Preset, bool) {
	for _, p := range Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// ParseMatch turns the config syntax ("name", "/path/part/", "args:x") into a Rule.
func ParseMatch(items []string) Rule {
	var r Rule
	for _, s := range items {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case strings.HasPrefix(s, "args:"):
			r.Args = append(r.Args, strings.TrimPrefix(s, "args:"))
		case strings.ContainsAny(s, `/\`):
			r.Paths = append(r.Paths, s)
		default:
			r.Names = append(r.Names, s)
		}
	}
	return r
}

// NeedsArgs reports whether a rule can only match by command line.
func (r Rule) NeedsArgs() bool { return len(r.Args) > 0 }

func trimExe(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".exe") }

func (r Rule) Match(p Proc) bool {
	name := trimExe(p.Name)
	for _, n := range r.Names {
		if name == trimExe(n) {
			return true
		}
	}
	path := strings.ToLower(p.Path)
	for _, s := range r.Paths {
		if path != "" && strings.Contains(path, strings.ToLower(s)) {
			return true
		}
	}
	args := strings.ToLower(p.Args)
	for _, s := range r.Args {
		if args != "" && strings.Contains(args, strings.ToLower(s)) {
			return true
		}
	}
	return false
}

// Target is a named rule to look for.
type Target struct {
	ID   string // preset id, or a custom app's lowercased name (the key in app_rules)
	Name string
	Rule Rule
}

var (
	targetResolverMu sync.RWMutex
	targetResolver   func(*config.Config) []Target
)

// SetTargetResolver overrides how Targets resolves config apps into process match rules
// (used by the Android daemon to map presets and package names to Android packages).
// Pass nil to restore the default desktop preset resolver.
func SetTargetResolver(fn func(*config.Config) []Target) {
	targetResolverMu.Lock()
	targetResolver = fn
	targetResolverMu.Unlock()
}

// Targets builds the list of apps to protect from the config.
func Targets(c *config.Config) []Target {
	targetResolverMu.RLock()
	fn := targetResolver
	targetResolverMu.RUnlock()
	if fn != nil {
		return fn(c)
	}
	var ts []Target
	for _, id := range c.Apps {
		if p, ok := PresetByID(id); ok {
			ts = append(ts, Target{ID: p.ID, Name: p.Name, Rule: p.Rule()})
		}
	}
	for _, a := range c.CustomApps {
		ts = append(ts, Target{ID: strings.ToLower(a.Name), Name: a.Name, Rule: ParseMatch(a.Match)})
	}
	return ts
}

// Filter keeps the processes that belong to one of the targets and labels them.
// Children count too, whatever their name: Claude Code runs MCP servers, curl,
// git and shells, and those reach the network just as well as the app itself.
func Filter(all []Proc, ts []Target, self int) []Proc {
	children := map[int][]int{}
	byPID := make(map[int]Proc, len(all))
	for _, p := range all {
		byPID[p.PID] = p
		if p.PPID != p.PID {
			children[p.PPID] = append(children[p.PPID], p.PID)
		}
	}
	// Kirins;Gate's own children (the panel window: Edge on Windows) are never
	// frozen, even when the same app is protected.
	mine := map[int]bool{}
	if self > 1 {
		for q := []int{self}; len(q) > 0; q = q[1:] {
			if !mine[q[0]] {
				mine[q[0]] = true
				q = append(q, children[q[0]]...)
			}
		}
	}
	app := map[int]Target{}
	var queue []int
	for _, p := range all {
		if mine[p.PID] || p.PID <= 1 {
			continue
		}
		for _, t := range ts {
			if t.Rule.Match(p) {
				app[p.PID] = t
				queue = append(queue, p.PID)
				break
			}
		}
	}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, c := range children[pid] {
			if _, seen := app[c]; seen || mine[c] || c <= 1 {
				continue
			}
			app[c] = app[pid]
			queue = append(queue, c)
		}
	}
	out := make([]Proc, 0, len(app))
	for pid, t := range app {
		p := byPID[pid]
		p.App, p.AppID = t.Name, t.ID
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// AppNames lists distinct app names in processes, for messages like "Заморожено: Claude, Cursor".
func AppNames(ps []Proc) []string {
	seen := map[string]bool{}
	var names []string
	for _, p := range ps {
		if !seen[p.App] {
			seen[p.App] = true
			names = append(names, p.App)
		}
	}
	sort.Strings(names)
	return names
}

// isInterpreter: command lines are expensive to read, so only these get them.
func isInterpreter(name string) bool {
	base := trimExe(filepath.Base(name))
	switch base {
	case "node", "python", "python3", "bun", "deno", "uv", "uvx":
		return true
	}
	return strings.HasPrefix(base, "python3.")
}

// Controller is the OS-specific part.
type Controller interface {
	List() ([]Proc, error)
	Freeze(p Proc) error
	Resume(p Proc) error
	Close(p Proc) error // ask to quit (SIGTERM / WM_CLOSE); a frozen process is resumed first
	Kill(p Proc) error
}
