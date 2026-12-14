//go:build windows

package tzcheck

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

var windowsToIANA = map[string]string{
	"Russian Standard Time":       "Europe/Moscow",
	"Kaliningrad Standard Time":   "Europe/Kaliningrad",
	"Russia Time Zone 3":          "Europe/Samara",
	"Ekaterinburg Standard Time":  "Asia/Yekaterinburg",
	"N. Central Asia Standard Time": "Asia/Novosibirsk",
	"North Asia Standard Time":    "Asia/Krasnoyarsk",
	"Vladivostok Standard Time":   "Asia/Vladivostok",
	"Belarus Standard Time":       "Europe/Minsk",
	"FLE Standard Time":           "Europe/Kyiv",
	"West Asia Standard Time":     "Asia/Tashkent",
	"W. Europe Standard Time":     "Europe/Berlin",
	"Central Europe Standard Time": "Europe/Budapest",
	"Central European Standard Time": "Europe/Warsaw",
	"Romance Standard Time":       "Europe/Paris",
	"GMT Standard Time":           "Europe/London",
	"GTB Standard Time":           "Europe/Bucharest",
	"Turkey Standard Time":        "Europe/Istanbul",
	"Arabian Standard Time":       "Asia/Dubai",
	"Israel Standard Time":        "Asia/Jerusalem",
	"Singapore Standard Time":     "Asia/Singapore",
	"Tokyo Standard Time":         "Asia/Tokyo",
	"Korea Standard Time":         "Asia/Seoul",
	"China Standard Time":         "Asia/Shanghai",
	"Eastern Standard Time":       "America/New_York",
	"Central Standard Time":       "America/Chicago",
	"Mountain Standard Time":      "America/Denver",
	"Pacific Standard Time":       "America/Los_Angeles",
	"AUS Eastern Standard Time":   "Australia/Sydney",
}

// SystemZone reads the active Windows timezone from the registry (picks up live changes).
func SystemZone() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	name, _, err := k.GetStringValue("TimeZoneKeyName")
	if err != nil {
		return ""
	}
	name = strings.TrimSpace(name)
	if iana, ok := windowsToIANA[name]; ok {
		return iana
	}
	return name
}
