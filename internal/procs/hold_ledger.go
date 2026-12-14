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

// ReleaseLedger resumes any processes saved in ledgerPath and removes the ledger file.
func ReleaseLedger(ledgerPath string) {
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		return
	}
	var l HoldLedger
	if json.Unmarshal(b, &l) == nil {
		ctrl := New()
		for _, p := range l.Procs {
			_ = ctrl.Resume(p)
		}
	}
	_ = os.Remove(ledgerPath)
}
