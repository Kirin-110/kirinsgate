package ui

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"strings"
	"testing"
	"time"

	"github.com/Kirin-110/kirinsgate/internal/config"
	"github.com/Kirin-110/kirinsgate/internal/guard"
)

func TestMessagesComplete(t *testing.T) {
	for k := range msgs["ru"] {
		if msgs["en"][k] == "" {
			t.Errorf("en is missing %q", k)
		}
	}
	for k := range msgs["en"] {
		if msgs["ru"][k] == "" {
			t.Errorf("ru is missing %q", k)
		}
	}
}

func TestEveryEventHasText(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		Lang = lang
		for k := guard.EvAutoAllowed; k <= guard.EvAllowedCountry; k++ {
			e := guard.Event{At: time.Now(), Kind: k, IP: "1.2.3.4", Country: "NL", Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true}
			line := EventLine(e)
			if len(line) < 12 {
				t.Errorf("%s: empty history line for kind %d", lang, k)
			}
			if title, body, ok := Notification(e); ok && (title == "" || body == "") {
				t.Errorf("%s: empty notification for kind %d", lang, k)
			}
		}
	}
	Lang = "ru"
}

func TestCountry(t *testing.T) {
	Lang = "ru"
	useFlags = true
	if got := Country("NL"); got != "🇳🇱 Нидерланды" {
		t.Errorf("ru: %q", got)
	}
	Lang = "en"
	useFlags = false
	if got := Country("DE"); got != "Germany (DE)" {
		t.Errorf("en/windows: %q", got)
	}
	Lang, useFlags = "ru", true
}

func TestStatusLine(t *testing.T) {
	Lang = "ru"
	s := guard.Snapshot{Status: guard.Suspect, Reason: guard.IPNotAllowed, GraceLeft: 17 * time.Second, Config: config.Default()}
	if got := StatusLine(s); got != "IP не разрешён: заморожено, закрою через 17 с" {
		t.Errorf("%q", got)
	}
}

func TestUnconfirmedReasonSplit(t *testing.T) {
	t.Cleanup(func() { Lang = "ru" })
	cfg := config.Default()

	// RU: too few replies vs conflicting addresses
	Lang = "ru"
	snapFew := guard.Snapshot{Status: guard.Suspect, Reason: guard.Unconfirmed, GraceLeft: 15 * time.Second, Config: cfg}
	snapConflict := guard.Snapshot{Status: guard.Suspect, Reason: guard.Unconfirmed, Others: []string{"95.24.1.1"}, GraceLeft: 15 * time.Second, Config: cfg}
	if got := StatusLine(snapFew); got != "IP не подтверждён (мало ответов): заморожено, закрою через 15 с" {
		t.Fatalf("ru few StatusLine = %q", got)
	}
	if got := StatusLine(snapConflict); got != "IP не подтверждён (разные адреса): заморожено, закрою через 15 с" {
		t.Fatalf("ru conflict StatusLine = %q", got)
	}
	if got := reasonText(guard.Unconfirmed, nil); got != "IP не подтверждён (мало ответов)" {
		t.Fatalf("ru few reasonText = %q", got)
	}
	if got := reasonText(guard.Unconfirmed, []string{"95.24.1.1"}); got != "IP не подтверждён (разные адреса)" {
		t.Fatalf("ru conflict reasonText = %q", got)
	}
	evFew := guard.Event{At: time.Now(), Kind: guard.EvFrozen, Reason: guard.Unconfirmed, IP: "64.137.54.87", Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true}
	evConflict := guard.Event{At: time.Now(), Kind: guard.EvFrozen, Reason: guard.Unconfirmed, IP: "64.137.54.87", Others: []string{"95.24.1.1"}, Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true}
	if got := EventLine(evFew); !strings.Contains(got, "IP не подтверждён (мало ответов)") {
		t.Fatalf("ru few EventLine = %q", got)
	}
	if got := EventLine(evConflict); !strings.Contains(got, "IP не подтверждён (разные адреса)") {
		t.Fatalf("ru conflict EventLine = %q", got)
	}
	if _, body, ok := Notification(evFew); !ok || !strings.Contains(body, "мало ответов") {
		t.Fatalf("ru few Notification = %q (%v)", body, ok)
	}
	if _, body, ok := Notification(evConflict); !ok || !strings.Contains(body, "разные адреса") {
		t.Fatalf("ru conflict Notification = %q (%v)", body, ok)
	}

	// EN: too few replies vs conflicting addresses
	Lang = "en"
	if got := StatusLine(snapFew); got != "IP unconfirmed (too few replies): frozen, closing in 15s" {
		t.Fatalf("en few StatusLine = %q", got)
	}
	if got := StatusLine(snapConflict); got != "IP unconfirmed (conflicting addresses): frozen, closing in 15s" {
		t.Fatalf("en conflict StatusLine = %q", got)
	}
	if got := reasonText(guard.Unconfirmed, nil); got != "IP unconfirmed (too few replies)" {
		t.Fatalf("en few reasonText = %q", got)
	}
	if got := reasonText(guard.Unconfirmed, []string{"95.24.1.1"}); got != "IP unconfirmed (conflicting addresses)" {
		t.Fatalf("en conflict reasonText = %q", got)
	}
	snapBlockedFew := guard.Snapshot{Status: guard.Blocked, Reason: guard.Unconfirmed, Config: cfg}
	snapBlockedConflict := guard.Snapshot{Status: guard.Blocked, Reason: guard.Unconfirmed, Others: []string{"95.24.1.1"}, Config: cfg}
	if got := StatusLine(snapBlockedFew); got != "Blocked: IP unconfirmed (too few replies)" {
		t.Fatalf("en few blocked StatusLine = %q", got)
	}
	if got := StatusLine(snapBlockedConflict); got != "Blocked: IP unconfirmed (conflicting addresses)" {
		t.Fatalf("en conflict blocked StatusLine = %q", got)
	}
	if _, body, ok := Notification(evFew); !ok || !strings.Contains(body, "too few replies") {
		t.Fatalf("en few Notification = %q (%v)", body, ok)
	}
	if _, body, ok := Notification(evConflict); !ok || !strings.Contains(body, "different addresses") {
		t.Fatalf("en conflict Notification = %q (%v)", body, ok)
	}
}

func TestICO(t *testing.T) {
	ico := ICO(Badge(Green, "NL", 16), Badge(Red, "", 32))
	var hdr [3]uint16
	binary.Read(bytes.NewReader(ico), binary.LittleEndian, &hdr)
	if hdr[1] != 1 || hdr[2] != 2 {
		t.Fatalf("bad ico header %v", hdr)
	}
	off := binary.LittleEndian.Uint32(ico[6+12 : 6+16])
	if _, err := png.Decode(bytes.NewReader(ico[off:])); err != nil {
		t.Fatalf("first image is not a PNG: %v", err)
	}
	if _, err := png.Decode(bytes.NewReader(Dot(Amber))); err != nil {
		t.Fatal(err)
	}
}

func TestTelegramTextHasNoAddresses(t *testing.T) {
	e := guard.Event{Kind: guard.EvFrozen, Reason: guard.IPNotAllowed, IP: "95.24.1.1", Country: "DE", Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true}
	msg, ok := TelegramText(e)
	if !ok || strings.Contains(msg, "95.24") || !strings.HasPrefix(msg, "🟠") {
		t.Fatalf("%q", msg)
	}
	if _, ok := TelegramText(guard.Event{Kind: guard.EvAutoAllowed, IP: "1.2.3.4", Notify: true}); ok {
		t.Fatal("first-run event sent to Telegram")
	}
}

func TestTooltipFor(t *testing.T) {
	Lang = "en"
	cfg := config.Default()
	s := guard.Snapshot{Status: guard.OK, IP: "1.2.3.4", Country: "NL", Config: cfg}
	tip := tooltipFor(s)
	if !strings.Contains(tip, "1.2.3.4") || !strings.Contains(tip, "Netherlands") {
		t.Fatalf("unexpected tooltip: %q", tip)
	}
	cfgIcon := config.Default()
	cfgIcon.MenuBar = "icon"
	sIcon := guard.Snapshot{Status: guard.OK, IP: "1.2.3.4", Country: "NL", Config: cfgIcon}
	if strings.Contains(tooltipFor(sIcon), "1.2.3.4") {
		t.Fatalf("icon-only tooltip should omit IP: %q", tooltipFor(sIcon))
	}
	Lang = "ru"
}

func TestPopoverJSHandshakeEmbedded(t *testing.T) {
	b, err := panelFiles.ReadFile("panel/pop.js")
	if err != nil {
		t.Fatalf("read embedded pop.js: %v", err)
	}
	src := string(b)
	for _, want := range []string{`op: "ready"`, `op: "reload"`, `op: "fallback"`, `r.status === 401`} {
		if !strings.Contains(src, want) {
			t.Fatalf("pop.js missing %q", want)
		}
	}
}
