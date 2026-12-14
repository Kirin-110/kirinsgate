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
