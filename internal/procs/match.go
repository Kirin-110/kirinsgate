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
	{ID: "copilot", Name: "GitHub Copilot",
		Darwin:  Rule{Names: []string{"copilot"}, Args: []string{"@github/copilot"}},
		Windows: Rule{Names: []string{"copilot"}},
		Linux:   Rule{Names: []string{"copilot"}, Args: []string{"@github/copilot"}}},
	{ID: "gemini", Name: "Gemini CLI",
		Darwin:  Rule{Names: []string{"gemini"}, Args: []string{"@google/gemini-cli"}},
		Windows: Rule{Names: []string{"gemini"}},
		Linux:   Rule{Names: []string{"gemini"}, Args: []string{"@google/gemini-cli"}}},
	{ID: "perplexity", Name: "Perplexity",
		Darwin:  Rule{Paths: []string{"/Perplexity.app/"}},
		Windows: Rule{Names: []string{"Perplexity"}},
		Linux:   Rule{Names: []string{"perplexity"}}},
	{ID: "vscode", Name: "Visual Studio Code",
		Windows: Rule{Names: []string{"Code"}, Paths: []string{`\Microsoft VS Code\`}},
		Linux:   Rule{Names: []string{"code"}, Paths: []string{"/usr/share/code/", "/opt/visual-studio-code/"}}},
	{ID: "antigravity", Name: "Antigravity",
		Windows: Rule{Names: []string{"Antigravity"}, Paths: []string{`\Antigravity\`}},
		Linux:   Rule{Names: []string{"antigravity"}, Paths: []string{"/antigravity/"}}},
	{ID: "opencode", Name: "OpenCode",
		Windows: Rule{Names: []string{"opencode", "OpenCode"}},
		Linux:   Rule{Names: []string{"opencode"}, Args: []string{"opencode"}}},
	{ID: "telegram", Name: "Telegram",
		Windows: Rule{Names: []string{"Telegram"}},
		Linux:   Rule{Names: []string{"telegram-desktop", "Telegram"}}},
	{ID: "discord", Name: "Discord",
		Windows: Rule{Names: []string{"Discord"}},
		Linux:   Rule{Names: []string{"Discord", "discord"}}},
	{ID: "slack", Name: "Slack",
		Windows: Rule{Names: []string{"slack"}},
		Linux:   Rule{Names: []string{"slack"}}},
	{ID: "zoom", Name: "Zoom",
		Windows: Rule{Names: []string{"Zoom"}},
		Linux:   Rule{Names: []string{"zoom"}}},
	{ID: "figma", Name: "Figma",
		Windows: Rule{Names: []string{"Figma"}},
		Linux:   Rule{Names: []string{"figma-linux", "figma"}}},
	{ID: "notion", Name: "Notion",
		Windows: Rule{Names: []string{"Notion"}},
		Linux:   Rule{Names: []string{"notion", "notion-app"}}},
	{ID: "steam", Name: "Steam",
		Windows: Rule{Names: []string{"steam", "steamwebhelper"}},
		Linux:   Rule{Names: []string{"steam", "steamwebhelper"}}},

	// Browsers, for AI used on the web.
	{ID: "chrome", Name: "Google Chrome", Browser: true,
		Windows: Rule{Names: []string{"chrome"}},
		Linux:   Rule{Names: []string{"chrome", "google-chrome"}}},
	{ID: "yandex", Name: "Яндекс Браузер", Browser: true,
		Windows: Rule{Paths: []string{`\Yandex\YandexBrowser\`}},
		Linux:   Rule{Paths: []string{"/opt/yandex/browser"}}},
	{ID: "edge", Name: "Microsoft Edge", Browser: true,
		Windows: Rule{Names: []string{"msedge"}},
		Linux:   Rule{Names: []string{"msedge", "microsoft-edge"}}},
	{ID: "brave", Name: "Brave", Browser: true,
		Windows: Rule{Names: []string{"brave"}},
		Linux:   Rule{Names: []string{"brave", "brave-browser"}}},
	{ID: "comet", Name: "Comet", Browser: true,
		Windows: Rule{Names: []string{"comet"}},
		Linux:   Rule{Names: []string{"comet"}}},
	{ID: "firefox", Name: "Firefox", Browser: true,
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
	switch trimExe(filepath.Base(name)) {
	case "node", "python", "python3", "bun", "deno":
		return true
	}
	return false
}

// Controller is the OS-specific part.
type Controller interface {
	List() ([]Proc, error)
	Freeze(p Proc) error
	Resume(p Proc) error
	Close(p Proc) error // ask to quit (SIGTERM / WM_CLOSE); a frozen process is resumed first
	Kill(p Proc) error
}
