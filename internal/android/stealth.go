package android

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultSharedPrefsPath is the SELinux-safe SharedPreferences XML path read by
	// Stage 2's LSPosed module via XSharedPreferences("com.kirinsgate.android", "stealth_profile").
	DefaultSharedPrefsPath = "/data/user/0/com.kirinsgate.android/shared_prefs/stealth_profile.xml"

	stealthProfileFilename = "stealth-profile.json"
	stealthFlagsFilename   = "stealth-flags.json"
	maxCoordJitterDeg      = 0.015
)

// CountryProfile holds realistic locale, timezone, city coordinates, and mobile carrier
// metadata for a VPN exit country.
type CountryProfile struct {
	Country      string  `json:"country"`
	Timezone     string  `json:"timezone"`
	Locale       string  `json:"locale"`
	Lat          float64 `json:"lat"`
	Lon          float64 `json:"lon"`
	MCC          string  `json:"mcc"`
	MNC          string  `json:"mnc"`
	OperatorName string  `json:"operator_name"`
}

// CountryCatalog contains 26 built-in VPN country profiles.
var CountryCatalog = map[string]CountryProfile{
	"LV": {Country: "LV", Timezone: "Europe/Riga", Locale: "lv_LV", Lat: 56.9496, Lon: 24.1052, MCC: "247", MNC: "01", OperatorName: "LMT"},
	"LT": {Country: "LT", Timezone: "Europe/Vilnius", Locale: "lt_LT", Lat: 54.6872, Lon: 25.2797, MCC: "246", MNC: "01", OperatorName: "Telia LT"},
	"EE": {Country: "EE", Timezone: "Europe/Tallinn", Locale: "et_EE", Lat: 59.4370, Lon: 24.7536, MCC: "248", MNC: "01", OperatorName: "Telia EE"},
	"FI": {Country: "FI", Timezone: "Europe/Helsinki", Locale: "fi_FI", Lat: 60.1699, Lon: 24.9384, MCC: "244", MNC: "05", OperatorName: "Elisa"},
	"DE": {Country: "DE", Timezone: "Europe/Berlin", Locale: "de_DE", Lat: 52.5200, Lon: 13.4050, MCC: "262", MNC: "01", OperatorName: "Telekom.de"},
	"NL": {Country: "NL", Timezone: "Europe/Amsterdam", Locale: "nl_NL", Lat: 52.3676, Lon: 4.9041, MCC: "204", MNC: "08", OperatorName: "KPN"},
	"US": {Country: "US", Timezone: "America/New_York", Locale: "en_US", Lat: 40.7128, Lon: -74.0060, MCC: "310", MNC: "260", OperatorName: "T-Mobile"},
	"GB": {Country: "GB", Timezone: "Europe/London", Locale: "en_GB", Lat: 51.5074, Lon: -0.1278, MCC: "234", MNC: "30", OperatorName: "EE"},
	"SG": {Country: "SG", Timezone: "Asia/Singapore", Locale: "en_SG", Lat: 1.3521, Lon: 103.8198, MCC: "525", MNC: "01", OperatorName: "Singtel"},
	"JP": {Country: "JP", Timezone: "Asia/Tokyo", Locale: "ja_JP", Lat: 35.6762, Lon: 139.6503, MCC: "440", MNC: "10", OperatorName: "NTT DOCOMO"},
	"CA": {Country: "CA", Timezone: "America/Toronto", Locale: "en_CA", Lat: 43.6532, Lon: -79.3832, MCC: "302", MNC: "720", OperatorName: "Rogers"},
	"FR": {Country: "FR", Timezone: "Europe/Paris", Locale: "fr_FR", Lat: 48.8566, Lon: 2.3522, MCC: "208", MNC: "01", OperatorName: "Orange F"},
	"SE": {Country: "SE", Timezone: "Europe/Stockholm", Locale: "sv_SE", Lat: 59.3293, Lon: 18.0686, MCC: "240", MNC: "01", OperatorName: "Telia S"},
	"NO": {Country: "NO", Timezone: "Europe/Oslo", Locale: "nb_NO", Lat: 59.9139, Lon: 10.7522, MCC: "242", MNC: "01", OperatorName: "Telenor"},
	"CH": {Country: "CH", Timezone: "Europe/Zurich", Locale: "de_CH", Lat: 47.3769, Lon: 8.5417, MCC: "228", MNC: "01", OperatorName: "Swisscom"},
	"PL": {Country: "PL", Timezone: "Europe/Warsaw", Locale: "pl_PL", Lat: 52.2297, Lon: 21.0122, MCC: "260", MNC: "01", OperatorName: "Plus"},
	"CZ": {Country: "CZ", Timezone: "Europe/Prague", Locale: "cs_CZ", Lat: 50.0755, Lon: 14.4378, MCC: "230", MNC: "01", OperatorName: "T-Mobile CZ"},
	"AT": {Country: "AT", Timezone: "Europe/Vienna", Locale: "de_AT", Lat: 48.2082, Lon: 16.3738, MCC: "232", MNC: "01", OperatorName: "A1"},
	"ES": {Country: "ES", Timezone: "Europe/Madrid", Locale: "es_ES", Lat: 40.4168, Lon: -3.7038, MCC: "214", MNC: "07", OperatorName: "Movistar"},
	"IT": {Country: "IT", Timezone: "Europe/Rome", Locale: "it_IT", Lat: 41.9028, Lon: 12.4964, MCC: "222", MNC: "01", OperatorName: "TIM"},
	"AU": {Country: "AU", Timezone: "Australia/Sydney", Locale: "en_AU", Lat: -33.8688, Lon: 151.2093, MCC: "505", MNC: "01", OperatorName: "Telstra"},
	"KR": {Country: "KR", Timezone: "Asia/Seoul", Locale: "ko_KR", Lat: 37.5665, Lon: 126.9780, MCC: "450", MNC: "05", OperatorName: "SKTelecom"},
	"HK": {Country: "HK", Timezone: "Asia/Hong_Kong", Locale: "zh_HK", Lat: 22.3193, Lon: 114.1694, MCC: "454", MNC: "00", OperatorName: "CSL"},
	"TR": {Country: "TR", Timezone: "Europe/Istanbul", Locale: "tr_TR", Lat: 41.0082, Lon: 28.9784, MCC: "286", MNC: "01", OperatorName: "Turkcell"},
	"UA": {Country: "UA", Timezone: "Europe/Kyiv", Locale: "uk_UA", Lat: 50.4501, Lon: 30.5234, MCC: "255", MNC: "01", OperatorName: "Vodafone UA"},
	"KZ": {Country: "KZ", Timezone: "Asia/Almaty", Locale: "kk_KZ", Lat: 43.2220, Lon: 76.8512, MCC: "401", MNC: "01", OperatorName: "Beeline KZ"},
}

// StealthFlags toggles the 7 mobile leak spoofing groups in Stage 2's LSPosed module.
type StealthFlags struct {
	Telephony  bool `json:"telephony"`
	Wifi       bool `json:"wifi"`
	Location   bool `json:"location"`
	TimeLocale bool `json:"time_locale"`
	Network    bool `json:"network"`
	Bluetooth  bool `json:"bluetooth"`
	Identity   bool `json:"identity"`
}

// DefaultStealthFlags returns the recommended stealth toggle defaults.
func DefaultStealthFlags() StealthFlags {
	return StealthFlags{
		Telephony:  true,
		Wifi:       true,
		Location:   true,
		TimeLocale: true,
		Network:    true,
		Bluetooth:  true,
		Identity:   false,
	}
}

// StealthProfile is the synchronized profile written by Layer 1 (root daemon) and
// consumed by Layer 2 (LSPosed module via XSharedPreferences).
type StealthProfile struct {
	Country           string       `json:"country"`
	Timezone          string       `json:"timezone"`
	Locale            string       `json:"locale"`
	Lat               float64      `json:"lat"`
	Lon               float64      `json:"lon"`
	MCC               string       `json:"mcc"`
	MNC               string       `json:"mnc"`
	OperatorName      string       `json:"operator_name"`
	Flags             StealthFlags `json:"flags"`
	ProtectedPackages []string     `json:"protected_packages"`
	UpdatedAt         string       `json:"updated_at"`
}

// BuildStealthProfile constructs a StealthProfile for the given 2-letter ISO country code
// with subtle coordinate micro-jitter within ±0.015° (~1.5 km) around the city center.
// Returns (profile, false) if country is not in CountryCatalog.
func BuildStealthProfile(country string, flags StealthFlags, protectedPkgs []string) (StealthProfile, bool) {
	cc := strings.ToUpper(strings.TrimSpace(country))
	base, ok := CountryCatalog[cc]
	if !ok {
		return StealthProfile{}, false
	}
	dLat := randomJitter(maxCoordJitterDeg)
	dLon := randomJitter(maxCoordJitterDeg)

	pkgs := make([]string, 0, len(protectedPkgs))
	for _, pkg := range protectedPkgs {
		if IsPackageName(pkg) && !IsBlockedSystemPackage(pkg) {
			pkgs = append(pkgs, pkg)
		}
	}
	return StealthProfile{
		Country:           base.Country,
		Timezone:          base.Timezone,
		Locale:            base.Locale,
		Lat:               roundCoord(base.Lat + dLat),
		Lon:               roundCoord(base.Lon + dLon),
		MCC:               base.MCC,
		MNC:               base.MNC,
		OperatorName:      base.OperatorName,
		Flags:             flags,
		ProtectedPackages: pkgs,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
	}, true
}

func randomJitter(maxDeg float64) float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	// Map uint64 uniformly into [-1.0, +1.0] then scale by maxDeg.
	u := float64(binary.LittleEndian.Uint64(b[:])>>11) / float64(uint64(1)<<53) // [0, 1)
	return (u*2.0 - 1.0) * maxDeg
}

func roundCoord(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

// LoadStealthFlags loads saved stealth flags from dataDir, or returns DefaultStealthFlags().
func LoadStealthFlags(dataDir string) StealthFlags {
	f := DefaultStealthFlags()
	if strings.TrimSpace(dataDir) == "" {
		return f
	}
	b, err := os.ReadFile(filepath.Join(dataDir, stealthFlagsFilename))
	if err != nil {
		return f
	}
	_ = json.Unmarshal(b, &f)
	return f
}

// SaveStealthFlags atomically saves stealth flags into dataDir.
func SaveStealthFlags(dataDir string, flags StealthFlags) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(flags, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(dataDir, stealthFlagsFilename)
	return atomicWriteFile(p, append(b, '\n'), 0o644)
}

// WriteProfile atomically writes stealth-profile.json into dataDir and, if sharedPrefsPath
// is non-empty and its parent directory already exists (Stage 2 APK installed), atomically
// writes Android SharedPreferences XML with mode 0644 for XSharedPreferences.
func WriteProfile(dataDir, sharedPrefsPath string, p StealthProfile) error {
	if p.UpdatedAt == "" {
		p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if p.ProtectedPackages == nil {
		p.ProtectedPackages = []string{}
	}
	rawJSON, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if strings.TrimSpace(dataDir) != "" {
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			return err
		}
		jsonPath := filepath.Join(dataDir, stealthProfileFilename)
		if err := atomicWriteFile(jsonPath, append(rawJSON, '\n'), 0o644); err != nil {
			return err
		}
	}

	sharedPrefsPath = strings.TrimSpace(sharedPrefsPath)
	if sharedPrefsPath == "" {
		return nil
	}
	parent := filepath.Dir(sharedPrefsPath)
	st, err := os.Stat(parent)
	if err != nil || !st.IsDir() {
		// Stage 2 APK is not installed yet — not an error.
		return nil
	}
	compactJSON, err := json.Marshal(p)
	if err != nil {
		return err
	}
	xmlData, err := renderSharedPrefsXML(p, string(compactJSON))
	if err != nil {
		return err
	}
	return atomicWriteFile(sharedPrefsPath, xmlData, 0o644)
}

func renderSharedPrefsXML(p StealthProfile, compactJSON string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n")

	writeStr := func(name, val string) error {
		buf.WriteString("    <string name=\"")
		if err := xml.EscapeText(&buf, []byte(name)); err != nil {
			return err
		}
		buf.WriteString("\">")
		if err := xml.EscapeText(&buf, []byte(val)); err != nil {
			return err
		}
		buf.WriteString("</string>\n")
		return nil
	}
	writeBool := func(name string, val bool) {
		fmt.Fprintf(&buf, "    <boolean name=%q value=\"%t\" />\n", name, val)
	}

	strFields := [][2]string{
		{"country", p.Country},
		{"timezone", p.Timezone},
		{"locale", p.Locale},
		{"lat", fmt.Sprintf("%.6f", p.Lat)},
		{"lon", fmt.Sprintf("%.6f", p.Lon)},
		{"mcc", p.MCC},
		{"mnc", p.MNC},
		{"operator_name", p.OperatorName},
		{"updated_at", p.UpdatedAt},
		{"protected_packages", strings.Join(p.ProtectedPackages, ",")},
		{"profile_json", compactJSON},
	}
	for _, kv := range strFields {
		if err := writeStr(kv[0], kv[1]); err != nil {
			return nil, err
		}
	}

	writeBool("flag_telephony", p.Flags.Telephony)
	writeBool("flag_wifi", p.Flags.Wifi)
	writeBool("flag_location", p.Flags.Location)
	writeBool("flag_time_locale", p.Flags.TimeLocale)
	writeBool("flag_network", p.Flags.Network)
	writeBool("flag_bluetooth", p.Flags.Bluetooth)
	writeBool("flag_identity", p.Flags.Identity)

	buf.WriteString("</map>\n")
	return buf.Bytes(), nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	return os.Rename(tmp, path)
}
