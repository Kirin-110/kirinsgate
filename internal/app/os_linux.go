package app

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func startDetached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func Notify(title, body string) {
	_ = startDetached("notify-send", "-a", "Kirins;Gate", title, body)
}

func OpenFile(path string) error { return startDetached("xdg-open", path) }
func OpenURL(u string) error     { return startDetached("xdg-open", u) }
func Reveal(path string) error   { return startDetached("xdg-open", filepath.Dir(path)) }

func SystemLanguage() string { return langFromEnv() }

func desktopFile() string {
	base, _ := os.UserConfigDir()
	return filepath.Join(base, "autostart", "kirinsgate.desktop")
}

func AutostartEnabled() bool {
	_, err := os.Stat(desktopFile())
	return err == nil
}

func SetAutostart(on bool) error {
	if !on {
		return os.Remove(desktopFile())
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(desktopFile()), 0o755); err != nil {
		return err
	}
	return os.WriteFile(desktopFile(), []byte(fmt.Sprintf(
		"[Desktop Entry]\nType=Application\nName=Kirins;Gate\nExec=%q\nX-GNOME-Autostart-enabled=true\n", exe)), 0o644)
}
