// Package app holds the OS glue: where files live, logging, notifications,
// autostart, opening files and links, and the loop that drives the guard.
package app

import (
	"os"
	"path/filepath"
	"runtime"
)

// Dir is where Kirins;Gate keeps config.yaml, the log and the state file.
func Dir() string {
	if d := os.Getenv("KIRINSGATE_DIR"); d != "" {
		return d // a separate profile for development and screenshots
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	name := "KirinsGate"
	if runtime.GOOS == "linux" {
		name = "kirinsgate"
	}
	return filepath.Join(base, name)
}

func ConfigPath() string { return filepath.Join(Dir(), "config.yaml") }
func LogPath() string    { return filepath.Join(Dir(), "kirinsgate.log") }
func StatePath() string  { return filepath.Join(Dir(), "state.json") }
func LockPath() string   { return filepath.Join(Dir(), "kirinsgate.lock") }

const (
	RepoURL = "https://github.com/Kirin-110/kirinsgate"
	// StudioURL is Kirins;Gate's page on the studio site; the tag tells it the visit came from the app.
	StudioURL   = "https://github.com/Kirin-110/kirinsgate"
	TelegramURL = "https://github.com/Kirin-110/kirinsgate/issues"
)
