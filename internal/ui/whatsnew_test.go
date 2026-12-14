package ui

import (
	"os"
	"testing"

	"github.com/Kirin-110/kirinsgate/internal/app"
)

func TestWhatsNew(t *testing.T) {
	t.Setenv("KIRINSGATE_DIR", t.TempDir())

	// Fresh install: nothing is "new", and the version is remembered.
	if v, _ := newWhatsNew("0.1.0").get(); v != "" {
		t.Fatalf("fresh install shows %q", v)
	}
	if v, _ := newWhatsNew("0.1.0").get(); v != "" {
		t.Fatal("seen version shown again")
	}

	// An update from a version that didn't remember anything: state.json exists.
	_ = os.Remove(seenPath())
	_ = os.WriteFile(app.StatePath(), []byte("{}"), 0o644)
	w := newWhatsNew("0.1.0")
	if v, notes := w.get(); v != "0.1.0" || len(notes) == 0 {
		t.Fatalf("after update: %q %d notes", v, len(notes))
	}
	w.dismiss()
	if v, _ := newWhatsNew("0.1.0").get(); v != "" {
		t.Fatal("dismissed notes came back")
	}

	// A dev build has no changelog section and shows nothing.
	if v, _ := newWhatsNew("dev").get(); v != "" {
		t.Fatal("dev build shows notes")
	}
}
