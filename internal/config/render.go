package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CommentLang picks the language of the comments in config.yaml ("ru" or "en").
var CommentLang = "ru"

type tpl struct {
	rules, profiles, trusted, dns, dnsBlocked, homeCountry, infra string
	header, apps, appsList, custom, allow, ips, countries, ping,
	freeze, sleep, offline, closeApps, grace, closeT, interval, services, agree, ipv6, services6,
	flushDNS, aiRoutes, tz, menubar, theme, update, autoUpdate, lang, notify, remote, repWatch, telemetry, canary string
}

var templates = map[string]tpl{
	"ru": {
		rules:    "# Свои правила для отдельных приложений вместо общих allow.",
		profiles: "# Именованные профили правил (переключаются в один клик в панели и боте).",
		trusted:  "# Доверенные сети: здесь приложения работают без проверки IP (по MAC роутера).",
		dns:         "# Утечка DNS: warn - гибрид (предупредить), block - гибрид (заморозить), strict - строгий (страна DNS = стране VPN), off - не проверять.",
		dnsBlocked:  "# Страны DNS, которые считаются утечкой в гибридных режимах (warn/block), если не разрешены в allow.countries.",
		homeCountry: "# Домашняя страна (код ISO 3166-1 alpha-2) для гибридной защиты DNS; определяется автоматически или калибровкой.",
		infra: "# Собственная интернет-инфраструктура (self-hosting).\n" +
			"# Достаточно указать domain (желательно не в зоне .ru) и при желании свои имена поддоменов.\n" +
			"# Любой явный URL (cloud_url, update_url, dns_check_host, geo_services, stun_servers) имеет приоритет.",
		header: "# Kirins;Gate - настройки. Сохраните файл, изменения подхватятся автоматически.\n" +
			"# Документация: https://github.com/Kirin-110/kirinsgate",
		apps:       "# Какие приложения защищать (встроенные пресеты).",
		appsList:   "# Полный список пресетов и правил поиска - в панели «Приложения».",
		custom:     "# Свои приложения (name + match: имя файла, часть пути или args:подстрока).",
		allow:      "# Разрешённые адреса и страны. Подходит хоть что-то одно - значит можно.",
		ips:        "# IP или подсети CIDR: \"64.137.54.87\", \"64.137.54.0/24\"",
		countries:  "# Коды стран (ISO 3166-1 alpha-2): NL, DE, US.",
		freeze:     "# Замораживать приложения при смене сети до проверки IP.",
		sleep:      "# Замораживать приложения перед сном компьютера и отпускать после проверки IP при пробуждении.",
		offline:    "# Замораживать приложения при потере интернета.",
		closeApps:  "# Закрывать приложения после истечения grace. Если false - держать на паузе до возврата VPN.",
		grace:      "# Время ожидания разрешённого IP перед закрытием (если close_apps: true).",
		closeT:     "# Сколько ждать корректного завершения приложения перед принудительным закрытием.",
		interval:   "# Интервал проверки внешнего IP, когда всё в порядке (минимум 3s).",
		services:   "# Сервисы проверки внешнего IPv4 (если задан infra.domain, ваш поддомен добавляется автоматически).",
		agree:      "# Минимальное число сервисов, подтверждающих IP.",
		ipv6:       "# Проверять внешний IPv6.",
		services6:  "# Сервисы проверки внешнего IPv6.",
		flushDNS:   "# Очищать системный DNS-кэш при смене сети.",
		aiRoutes:   "# Проверять маршруты до ИИ-сервисов и прокси CLI (split-routing).",
		tz:         "# Предупреждать, если часовой пояс системы не совпадает со страной IP.",
		menubar:    "# Что показывать у значка: ip, country, icon.",
		theme:      "# Тема панели: system, light, dark.",
		update:     "# Проверять обновления.",
		autoUpdate: "# Автообновление во время простоя (auto_update_hour: -1 = в любое время, 0..23 = выбранный час).",
		ping:       "# Анонимный счётчик установок на вашем сервере: off или on.",
		lang:       "# Язык интерфейса: auto, ru, en.",
		notify:     "# Показывать системные уведомления.",
		remote:     "# Удалённый пульт и команды через ваш Telegram-бот (если настроен infra.cloud_url / infra.domain).",
		repWatch:   "# Проверять репутацию IP через ваш сервер (Tor/VPN/Datacenter/Spamhaus).",
		telemetry:  "# Отправлять диагностическую статистику проблем (без сырых IP) на ваш сервер.",
		canary:     "# Встроенный тихий канареечный процесс для самопроверки заморозки и утечек IP.",
	},
	"en": {
		rules:    "# Per-app rules overriding the shared allow list.",
		profiles: "# Named rule profiles (one-click switching in panel and Telegram remote).",
		trusted:  "# Trusted local networks (matched by router MAC): apps run without IP checks.",
		dns:         "# DNS leak handling: warn (hybrid warn), block (hybrid freeze), strict (DNS country must match VPN exit), or off.",
		dnsBlocked:  "# DNS resolver countries treated as a leak in hybrid modes (warn/block) unless allowed in allow.countries.",
		homeCountry: "# Home country (2-letter ISO code) for hybrid DNS leak detection; auto-detected or calibrated without VPN.",
		infra: "# Self-hosted infrastructure settings.\n" +
			"# Set infra.domain (preferably non-.ru for split-tunneling) and customize subdomain names as desired.\n" +
			"# Any explicit field (cloud_url, update_url, dns_check_host, geo_services, stun_servers) overrides derived URLs.",
		header: "# Kirins;Gate configuration. Save to reload automatically.\n" +
			"# Docs: https://github.com/Kirin-110/kirinsgate",
		apps:       "# Built-in app presets to protect.",
		appsList:   "# See the Apps page in the panel for full preset matching rules.",
		custom:     "# Custom apps (name + match: executable name, path substring, or args:substring).",
		allow:      "# Shared allow-list. Matching any one entry permits apps to run.",
		ips:        "# IPs or CIDR subnets: \"64.137.54.87\", \"64.137.54.0/24\"",
		countries:  "# 2-letter country codes: NL, DE, US.",
		freeze:     "# Freeze apps immediately on network changes while IP is verified.",
		sleep:      "# Freeze apps before system sleep/suspend and resume only after wake IP check.",
		offline:    "# Freeze apps when offline.",
		closeApps:  "# Close apps after grace expires. Set false to keep them paused until VPN returns.",
		grace:      "# Grace period waiting for an allowed IP before closing (when close_apps: true).",
		closeT:     "# Wait time for graceful quit before force-killing.",
		interval:   "# Public IP re-check interval while OK (minimum 3s).",
		services:   "# Public IPv4 check endpoints (your infra.domain IP subdomain is prepended automatically).",
		agree:      "# Minimum agreeing IP services required to trust an IP.",
		ipv6:       "# Also check public IPv6 for leaks.",
		services6:  "# Public IPv6 check endpoints.",
		flushDNS:   "# Flush OS DNS cache on network changes.",
		aiRoutes:   "# Check direct vs proxy routes to AI services (split-routing protection).",
		tz:         "# Warn when system timezone does not match the IP's country.",
		menubar:    "# Tray tooltip / label: ip, country, icon.",
		theme:      "# Panel theme: system, light, dark.",
		update:     "# Check for updates.",
		autoUpdate: "# Install signed updates while idle (auto_update_hour: -1 = anytime, 0..23 = preferred hour).",
		ping:       "# Optional anonymous daily ping to your configured server: off or on.",
		lang:       "# UI language: auto, ru, en.",
		notify:     "# Show desktop notifications.",
		remote:     "# Remote control and interactive buttons via your Telegram bot.",
		repWatch:   "# Check VPN IP reputation via your self-hosted API (Tor/VPN/Datacenter/Spamhaus).",
		telemetry:  "# Send diagnostic problem telemetry (no raw IPs) to your self-hosted server.",
		canary:     "# Built-in quiet canary child process to self-test freezing and IP leak windows.",
	},
}

func list(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n  - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

func indentList(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n    - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

func indent3(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n      - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

func renderAllowMap(b *strings.Builder, m map[string]Allow) {
	if len(m) == 0 {
		b.WriteString(" {}")
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := m[k]
		fmt.Fprintf(b, "\n  %s:\n    ips:%s\n    countries:%s", strconv.Quote(k), indent3(a.IPs), indent3(a.Countries))
	}
}

// Render writes the config as commented YAML.
func Render(c *Config) string {
	t, ok := templates[CommentLang]
	if !ok {
		t = templates["en"]
	}
	var custom strings.Builder
	if len(c.CustomApps) == 0 {
		custom.WriteString(" []")
	}
	for _, a := range c.CustomApps {
		fmt.Fprintf(&custom, "\n  - name: %s\n    match:", strconv.Quote(a.Name))
		custom.WriteString(indentList(a.Match))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n", t.header)
	fmt.Fprintf(&b, "%s\n%s\napps:%s\n\n", t.apps, t.appsList, list(c.Apps))
	fmt.Fprintf(&b, "favorites:%s\n\n", list(c.Favorites))
	fmt.Fprintf(&b, "%s\ncustom_apps:%s\n\n", t.custom, custom.String())
	fmt.Fprintf(&b, "%s\nallow:\n  %s\n  ips:%s\n  %s\n  countries:%s\n\n",
		t.allow, t.ips, indentList(c.Allow.IPs), strings.ReplaceAll(t.countries, "\n", "\n  "), indentList(c.Allow.Countries))
	fmt.Fprintf(&b, "%s\napp_rules:", t.rules)
	renderAllowMap(&b, c.AppRules)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\nactive_profile: %s\nrule_profiles:", t.profiles, strconv.Quote(c.ActiveProfile))
	renderAllowMap(&b, c.RuleProfiles)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\ntrusted_networks:", t.trusted)
	if len(c.TrustedNetworks) == 0 {
		b.WriteString(" []")
	}
	for _, n := range c.TrustedNetworks {
		fmt.Fprintf(&b, "\n  - name: %s\n    id: %s", strconv.Quote(n.Name), strconv.Quote(n.ID))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\nfreeze_on_network_change: %t\n\n", t.freeze, c.FreezeOnNetworkChange)
	fmt.Fprintf(&b, "%s\nfreeze_on_sleep: %t\n\n", t.sleep, c.FreezeOnSleep)
	fmt.Fprintf(&b, "%s\nblock_when_offline: %t\n\n", t.offline, c.BlockWhenOffline)
	fmt.Fprintf(&b, "%s\nclose_apps: %t\n\n", t.closeApps, c.CloseApps)
	fmt.Fprintf(&b, "%s\ngrace: %s\n\n", t.grace, c.Grace)
	fmt.Fprintf(&b, "%s\nclose_timeout: %s\n\n", t.closeT, c.CloseTimeout)
	fmt.Fprintf(&b, "%s\ncheck_interval: %s\n\n", t.interval, c.CheckInterval)
	fmt.Fprintf(&b, "%s\nip_services:%s\n\n", t.services, list(c.IPServices))
	fmt.Fprintf(&b, "%s\nmin_agree: %d\n\n", t.agree, c.MinAgree)
	fmt.Fprintf(&b, "%s\ncheck_ipv6: %t\n\n", t.ipv6, c.CheckIPv6)
	fmt.Fprintf(&b, "%s\ndns_check: %s\n\n", t.dns, c.DNSCheck)
	fmt.Fprintf(&b, "%s\ndns_blocked_countries:%s\n\n", t.dnsBlocked, list(c.DNSBlockedCountries))
	fmt.Fprintf(&b, "%s\nhome_country: %s\n\n", t.homeCountry, strconv.Quote(c.HomeCountry))
	fmt.Fprintf(&b, "%s\nflush_dns_on_change: %t\n\n", t.flushDNS, c.FlushDNSOnChange)
	fmt.Fprintf(&b, "%s\ncheck_ai_routes: %t\n\n", t.aiRoutes, c.CheckAIRoutes)
	fmt.Fprintf(&b, "%s\ncheck_timezone: %t\n\n", t.tz, c.CheckTimezone)
	fmt.Fprintf(&b, "%s\nipv6_services:%s\n\n", t.services6, list(c.IPv6Services))
	fmt.Fprintf(&b, "%s\nmenubar: %s\n\n", t.menubar, c.MenuBar)
	fmt.Fprintf(&b, "%s\ntheme: %s\n\n", t.theme, c.Theme)
	fmt.Fprintf(&b, "%s\nupdate_check: %t\n", t.update, c.UpdateCheck)
	fmt.Fprintf(&b, "%s\nauto_update: %t\nauto_update_hour: %d\n\n", t.autoUpdate, c.AutoUpdate, c.AutoUpdateHour)
	fmt.Fprintf(&b, "%s\nusage_ping: %s\n\n", t.ping, c.UsagePing)
	fmt.Fprintf(&b, "%s\nlanguage: %s\n\n", t.lang, c.Language)
	fmt.Fprintf(&b, "%s\nnotifications: %t\n\n", t.notify, c.Notifications)
	fmt.Fprintf(&b, "%s\nremote_control: %t\n\n", t.remote, c.RemoteControl)
	fmt.Fprintf(&b, "%s\nip_reputation_watch: %t\n\n", t.repWatch, c.IPReputationWatch)
	fmt.Fprintf(&b, "%s\ntelemetry: %t\n\n", t.telemetry, c.Telemetry)
	fmt.Fprintf(&b, "%s\ncanary: %t\n\n", t.canary, c.Canary)

	fmt.Fprintf(&b, "%s\ninfra:\n", t.infra)
	fmt.Fprintf(&b, "  domain: %s\n", strconv.Quote(c.Infra.Domain))
	fmt.Fprintf(&b, "  subdomains:\n")
	fmt.Fprintf(&b, "    app: %s\n", strconv.Quote(c.Infra.Subdomains.App))
	fmt.Fprintf(&b, "    dns: %s\n", strconv.Quote(c.Infra.Subdomains.DNS))
	fmt.Fprintf(&b, "  https_port: %d\n", c.Infra.HTTPSPort)
	fmt.Fprintf(&b, "  stun_port: %d\n", c.Infra.STUNPort)
	fmt.Fprintf(&b, "  cloud_url: %s\n", strconv.Quote(c.Infra.CloudURL))
	fmt.Fprintf(&b, "  update_url: %s\n", strconv.Quote(c.Infra.UpdateURL))
	fmt.Fprintf(&b, "  update_pubkey: %s\n", strconv.Quote(c.Infra.UpdatePubKey))
	fmt.Fprintf(&b, "  dns_check_host: %s\n", strconv.Quote(c.Infra.DNSCheckHost))
	if c.Infra.TelemetryToken != "" {
		fmt.Fprintf(&b, "  telemetry_token: %s\n", strconv.Quote(c.Infra.TelemetryToken))
	}
	fmt.Fprintf(&b, "  geo_services:%s\n", indentList(c.Infra.GeoServices))
	fmt.Fprintf(&b, "  stun_servers:%s\n", indentList(c.Infra.STUNServers))
	return b.String()
}
