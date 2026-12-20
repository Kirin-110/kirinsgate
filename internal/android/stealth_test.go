package android

import (
	"encoding/json"
	"encoding/xml"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestStealthCatalogAndBuildProfileJitter(t *testing.T) {
	required := []string{
		"LV", "LT", "EE", "FI", "DE", "NL", "US", "GB", "SG", "JP",
		"CA", "FR", "SE", "NO", "CH", "PL", "CZ", "AT", "ES", "IT",
		"AU", "KR", "HK", "TR", "UA", "KZ",
	}
	if len(CountryCatalog) < len(required) {
		t.Fatalf("CountryCatalog len = %d, want >= %d", len(CountryCatalog), len(required))
	}
	for _, cc := range required {
		cp, ok := CountryCatalog[cc]
		if !ok {
			t.Fatalf("missing country %s in CountryCatalog", cc)
		}
		if cp.Timezone == "" || cp.Locale == "" || cp.MCC == "" || cp.MNC == "" || cp.OperatorName == "" {
			t.Fatalf("incomplete country profile for %s: %+v", cc, cp)
		}
	}

	flags := DefaultStealthFlags()
	prof, ok := BuildStealthProfile("lv", flags, []string{"com.anthropic.claude", "com.google.android.gms"})
	if !ok {
		t.Fatal("BuildStealthProfile(lv) returned ok=false")
	}
	base := CountryCatalog["LV"]
	if prof.Country != "LV" || prof.Timezone != "Europe/Riga" || prof.MCC != "247" {
		t.Fatalf("unexpected LV profile: %+v", prof)
	}
	if math.Abs(prof.Lat-base.Lat) > maxCoordJitterDeg+1e-6 || math.Abs(prof.Lon-base.Lon) > maxCoordJitterDeg+1e-6 {
		t.Fatalf("coords (%f, %f) exceed ±%f jitter around (%f, %f)", prof.Lat, prof.Lon, maxCoordJitterDeg, base.Lat, base.Lon)
	}
	if len(prof.ProtectedPackages) != 1 || prof.ProtectedPackages[0] != "com.anthropic.claude" {
		t.Fatalf("expected GMS stripped from ProtectedPackages, got %v", prof.ProtectedPackages)
	}
	if _, ok := BuildStealthProfile("ZZ", flags, nil); ok {
		t.Fatal("expected unknown country ZZ to return ok=false")
	}
}

func TestWriteProfileJSONAndSharedPrefsXML(t *testing.T) {
	dataDir := t.TempDir()
	missingPrefs := filepath.Join(t.TempDir(), "nonexistent", "kg_stealth.xml")

	prof, _ := BuildStealthProfile("DE", DefaultStealthFlags(), []string{"com.openai.chatgpt"})

	// 1. Missing shared_prefs parent dir must succeed without error (APK not installed yet).
	if err := WriteProfile(dataDir, missingPrefs, prof); err != nil {
		t.Fatalf("WriteProfile with missing shared_prefs dir failed: %v", err)
	}
	rawJSON, err := os.ReadFile(filepath.Join(dataDir, stealthProfileFilename))
	if err != nil {
		t.Fatalf("expected stealth-profile.json: %v", err)
	}
	var parsed StealthProfile
	if err := json.Unmarshal(rawJSON, &parsed); err != nil || parsed.Country != "DE" {
		t.Fatalf("invalid stealth-profile.json: err=%v parsed=%+v", err, parsed)
	}
	if _, err := os.Stat(missingPrefs); !os.IsNotExist(err) {
		t.Fatal("shared_prefs XML should not be created when parent dir is missing")
	}

	// 2. Existing shared_prefs dir must produce valid Android SharedPreferences XML with mode 0644.
	prefsDir := t.TempDir()
	prefsPath := filepath.Join(prefsDir, "kg_stealth.xml")
	if err := WriteProfile(dataDir, prefsPath, prof); err != nil {
		t.Fatalf("WriteProfile with existing shared_prefs dir failed: %v", err)
	}
	st, err := os.Stat(prefsPath)
	if err != nil {
		t.Fatalf("stat shared_prefs XML: %v", err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("shared_prefs mode = %o, want 0644", st.Mode().Perm())
	}
	xmlBytes, err := os.ReadFile(prefsPath)
	if err != nil {
		t.Fatalf("read shared_prefs XML: %v", err)
	}
	var xmlMap struct {
		XMLName xml.Name `xml:"map"`
		Strings []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"string"`
		Bools []struct {
			Name  string `xml:"name,attr"`
			Value bool   `xml:"value,attr"`
		} `xml:"boolean"`
	}
	if err := xml.Unmarshal(xmlBytes, &xmlMap); err != nil {
		t.Fatalf("shared_prefs XML is not well-formed: %v\n%s", err, string(xmlBytes))
	}
	strVals := map[string]string{}
	for _, s := range xmlMap.Strings {
		strVals[s.Name] = s.Value
	}
	if strVals["country"] != "DE" || strVals["timezone"] != "Europe/Berlin" || strVals["protected_packages"] != "com.openai.chatgpt" {
		t.Fatalf("unexpected XML string entries: %+v", strVals)
	}
	if len(xmlMap.Bools) != 7 {
		t.Fatalf("expected 7 boolean stealth flags in XML, got %d", len(xmlMap.Bools))
	}
}
