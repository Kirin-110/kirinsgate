package tzcheck

import "strings"

// Status describes whether the system timezone matches the VPN IP's country.
type Status struct {
	Zone        string `json:"zone"`
	ZoneCountry string `json:"zone_country"`
	IPCountry   string `json:"ip_country"`
	Mismatch    bool   `json:"mismatch"`
}

// Check compares the current OS timezone with the IP's ISO-3166 country code.
func Check(ipCountry string) Status {
	zone := SystemZone()
	ipCC := strings.ToUpper(strings.TrimSpace(ipCountry))
	zCC := CountryForZone(zone)
	st := Status{
		Zone:        zone,
		ZoneCountry: zCC,
		IPCountry:   ipCC,
	}
	if zCC != "" && ipCC != "" && zCC != ipCC {
		st.Mismatch = true
	}
	return st
}

// CountryForZone maps common IANA timezones to ISO-3166 alpha-2 country codes.
func CountryForZone(zone string) string {
	zone = strings.TrimSpace(zone)
	if cc, ok := ianaToCountry[zone]; ok {
		return cc
	}
	return ""
}

var ianaToCountry = map[string]string{
	"Europe/Moscow": "RU", "Europe/Kaliningrad": "RU", "Europe/Samara": "RU",
	"Asia/Yekaterinburg": "RU", "Asia/Omsk": "RU", "Asia/Novosibirsk": "RU",
	"Asia/Krasnoyarsk": "RU", "Asia/Irkutsk": "RU", "Asia/Yakutsk": "RU",
	"Asia/Vladivostok": "RU", "Asia/Magadan": "RU", "Asia/Kamchatka": "RU",
	"Europe/Minsk": "BY", "Europe/Kyiv": "UA", "Europe/Kiev": "UA",
	"Asia/Almaty": "KZ", "Asia/Aqtobe": "KZ", "Asia/Tashkent": "UZ",
	"Asia/Tbilisi": "GE", "Asia/Yerevan": "AM", "Asia/Baku": "AZ",
	"Europe/Amsterdam": "NL", "Europe/Berlin": "DE", "Europe/Frankfurt": "DE",
	"Europe/London": "GB", "Europe/Paris": "FR", "Europe/Madrid": "ES",
	"Europe/Rome": "IT", "Europe/Warsaw": "PL", "Europe/Prague": "CZ",
	"Europe/Vienna": "AT", "Europe/Zurich": "CH", "Europe/Brussels": "BE",
	"Europe/Stockholm": "SE", "Europe/Oslo": "NO", "Europe/Helsinki": "FI",
	"Europe/Copenhagen": "DK", "Europe/Dublin": "IE", "Europe/Lisbon": "PT",
	"Europe/Athens": "GR", "Europe/Bucharest": "RO", "Europe/Sofia": "BG",
	"Europe/Budapest": "HU", "Europe/Belgrade": "RS", "Europe/Zagreb": "HR",
	"Europe/Tallinn": "EE", "Europe/Riga": "LV", "Europe/Vilnius": "LT",
	"Europe/Istanbul": "TR", "Asia/Dubai": "AE", "Asia/Jerusalem": "IL",
	"Asia/Singapore": "SG", "Asia/Tokyo": "JP", "Asia/Seoul": "KR",
	"Asia/Hong_Kong": "HK", "Asia/Taipei": "TW", "Asia/Shanghai": "CN",
	"Asia/Bangkok": "TH", "Asia/Ho_Chi_Minh": "VN", "Asia/Jakarta": "ID",
	"Asia/Kolkata": "IN", "Australia/Sydney": "AU", "Australia/Melbourne": "AU",
	"Pacific/Auckland": "NZ",
	"America/New_York": "US", "America/Chicago": "US", "America/Denver": "US",
	"America/Los_Angeles": "US", "America/Phoenix": "US", "America/Anchorage": "US",
	"Pacific/Honolulu": "US", "America/Toronto": "CA", "America/Vancouver": "CA",
	"America/Montreal": "CA", "America/Mexico_City": "MX", "America/Sao_Paulo": "BR",
	"America/Argentina/Buenos_Aires": "AR", "America/Santiago": "CL",
}
