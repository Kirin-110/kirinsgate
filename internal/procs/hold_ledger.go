package procs

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Kirin-110/kirinsgate/internal/config"
)

// HoldLedger records processes frozen by the fail-closed supervisor during a daemon crash,
// so the restarted daemon (or final shutdown) always knows exactly which PIDs were held.
type HoldLedger struct {
	Procs []Proc `json:"procs"`
}

// FreezeTargets immediately freezes all currently running processes matching cfg and records them in ledgerPath.
func FreezeTargets(cfg *config.Config, self int, ledgerPath string) []Proc {
	ctrl := New()
	all, err := ctrl.List()
	if err != nil {
		return nil
	}
	list := Filter(all, Targets(cfg), self)
	var held []Proc
	for _, p := range list {
		if ctrl.Freeze(p) == nil {
			held = append(held, p)
		}
	}
	if ledgerPath != "" && len(held) > 0 {
		_ = os.MkdirAll(filepath.Dir(ledgerPath), 0o755)
		b, _ := json.Marshal(HoldLedger{Procs: held})
		_ = os.WriteFile(ledgerPath, b, 0o600)
	}
	return held
}

// TakeLedger reads and deletes ledgerPath, returning any processes previously frozen
// by the fail-closed supervisor so the restarted daemon can adopt and resume them cleanly.
func TakeLedger(ledgerPath string) []Proc {
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		return nil
	}
	_ = os.Remove(ledgerPath)
	var l HoldLedger
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	return l.Procs
}

// ReleaseLedger resumes any processes saved in ledgerPath and removes the ledger file.
func ReleaseLedger(ledgerPath string) {
	held := TakeLedger(ledgerPath)
	if len(held) == 0 {
		return
	}
	ctrl := New()
	for _, p := range held {
		_ = ctrl.Resume(p)
	}
}

// SaveCanaryRecord persists the active canary process identity so a future restart
// can resume an orphaned frozen canary and let it exit cleanly.
func SaveCanaryRecord(path string, p Proc) {
	if path == "" || p.PID <= 1 {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	b, _ := json.Marshal(p)
	_ = os.WriteFile(path, b, 0o600)
}

// ClearCanaryRecord removes the persisted canary record file.
func ClearCanaryRecord(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

// ReleaseStaleCanary resumes any previously recorded canary process (verifying its
// start time via Resume) and deletes the record file so an orphaned frozen canary wakes
// up, observes stdin EOF / dead parent, and exits cleanly.
func ReleaseStaleCanary(path string) {
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = os.Remove(path)
	var p Proc
	if json.Unmarshal(b, &p) != nil || p.PID <= 1 {
		return
	}
	_ = New().Resume(p)
}
