package com.kirinsgate.android.model

data class PanelCredentials(
    val url: String,
    val token: String
)

data class HealthInfo(
    val ok: Boolean,
    val version: String,
    val os: String
)

data class StealthFlags(
    val telephony: Boolean = true,
    val wifi: Boolean = true,
    val location: Boolean = true,
    val timeLocale: Boolean = true,
    val network: Boolean = true,
    val bluetooth: Boolean = true,
    val identity: Boolean = false
)

data class StealthProfile(
    val country: String = "",
    val timezone: String = "",
    val locale: String = "",
    val lat: Double = 0.0,
    val lon: Double = 0.0,
    val mcc: String = "",
    val mnc: String = "",
    val operatorName: String = "",
    val flags: StealthFlags = StealthFlags(),
    val protectedPackages: List<String> = emptyList(),
    val updatedAt: String = ""
) {
    fun isValid(): Boolean = country.length == 2 && timezone.isNotBlank() && locale.isNotBlank()
}

data class PackageStatus(
    val packageName: String,
    val uid: Int,
    val installed: Boolean,
    val running: Boolean,
    val status: String,
    val blockedV4: Boolean,
    val blockedV6: Boolean
)

data class FirewallStatus(
    val blockedV4Uids: List<Int> = emptyList(),
    val blockedV6Uids: List<Int> = emptyList()
)

data class AllowRules(
    val ips: List<String> = emptyList(),
    val countries: List<String> = emptyList()
)

data class DaemonSettings(
    val dnsCheck: String = "warn",
    val dnsBlockedCountries: List<String> = emptyList(),
    val defaultDnsBlockedCountries: List<String> = emptyList(),
    val homeCountry: String = "",
    val checkIpv6: Boolean = true,
    val closeApps: Boolean = true,
    val freezeOnNetworkChange: Boolean = true,
    val blockWhenOffline: Boolean = true,
    val graceSeconds: Int = 20,
    val checkIntervalSeconds: Int = 5,
    val telemetry: Boolean = false,
    val canary: Boolean = false
)

data class InfraStatus(
    val domain: String = "",
    val telemetryTokenSet: Boolean = false,
    val effectiveCloud: String = "",
    val effectiveDns: String = ""
)

data class SessionCounters(
    val freezes: Int = 0,
    val saves: Int = 0,
    val blocks: Int = 0,
    val killed: Int = 0,
    val frozenSeconds: Double = 0.0
)

data class DaemonState(
    val os: String = "android",
    val version: String = "",
    val status: String = "starting",
    val reason: String = "",
    val graceLeft: Int = 0,
    val paused: Boolean = false,
    val pausedUntil: String = "",
    val offline: Boolean = false,
    val checking: Boolean = false,
    val allowedNow: Boolean = false,
    val ip: String = "",
    val country: String = "",
    val ip6: String = "",
    val country6: String = "",
    val dns: String = "",
    val dnsCountry: String = "",
    val dnsLeak: Boolean = false,
    val network: String = "",
    val allow: AllowRules = AllowRules(),
    val apps: List<String> = emptyList(),
    val packages: List<PackageStatus> = emptyList(),
    val firewall: FirewallStatus = FirewallStatus(),
    val stealthProfile: StealthProfile? = null,
    val stealthFlags: StealthFlags = StealthFlags(),
    val settings: DaemonSettings = DaemonSettings(),
    val infra: InfraStatus = InfraStatus(),
    val canaryEnabled: Boolean = false,
    val canaryFrozen: Boolean = false,
    val sessionCounters: SessionCounters = SessionCounters(),
    val totalCounters: SessionCounters = SessionCounters()
)

data class CalibrateResult(
    val ok: Boolean,
    val vpnStillOn: Boolean = false,
    val error: String = "",
    val message: String = "",
    val detectedCountry: String = "",
    val homeCountry: String = "",
    val dnsCountry: String = "",
    val dnsCheck: String = "",
    val dnsBlockedCountries: List<String> = emptyList(),
    val ipv6Detected: Boolean = false
)

data class ActionResult(
    val ok: Boolean,
    val error: String = "",
    val rawJson: String = ""
)

data class AppPreset(
    val id: String,
    val label: String,
    val packageName: String,
    val category: String
)

object AndroidPresets {
    val all: List<AppPreset> = listOf(
        AppPreset("claude", "Claude", "com.anthropic.claude", "AI"),
        AppPreset("chatgpt", "ChatGPT", "com.openai.chatgpt", "AI"),
        AppPreset("gemini", "Gemini", "com.google.android.apps.bard", "AI"),
        AppPreset("perplexity", "Perplexity", "ai.perplexity.app.android", "AI"),
        AppPreset("telegram", "Telegram", "org.telegram.messenger", "Messaging"),
        AppPreset("discord", "Discord", "com.discord", "Messaging"),
        AppPreset("slack", "Slack", "com.Slack", "Messaging"),
        AppPreset("zoom", "Zoom", "us.zoom.videomeetings", "Messaging"),
        AppPreset("notion", "Notion", "notion.id", "Productivity"),
        AppPreset("chrome", "Chrome", "com.android.chrome", "Browsers"),
        AppPreset("firefox", "Firefox", "org.mozilla.firefox", "Browsers"),
        AppPreset("edge", "Edge", "com.microsoft.emmx", "Browsers"),
        AppPreset("brave", "Brave", "com.brave.browser", "Browsers"),
        AppPreset("yandex", "Yandex Browser", "com.yandex.browser", "Browsers")
    )
}
