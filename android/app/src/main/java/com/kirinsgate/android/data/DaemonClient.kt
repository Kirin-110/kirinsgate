package com.kirinsgate.android.data

import com.kirinsgate.android.model.ActionResult
import com.kirinsgate.android.model.AllowRules
import com.kirinsgate.android.model.CalibrateResult
import com.kirinsgate.android.model.DaemonSettings
import com.kirinsgate.android.model.DaemonState
import com.kirinsgate.android.model.FirewallStatus
import com.kirinsgate.android.model.HealthInfo
import com.kirinsgate.android.model.InfraStatus
import com.kirinsgate.android.model.PackageStatus
import com.kirinsgate.android.model.PanelCredentials
import com.kirinsgate.android.model.SessionCounters
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.model.StealthProfile
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

interface HttpTransport {
    fun request(
        method: String,
        url: String,
        token: String?,
        body: String?,
        timeoutMs: Int
    ): Pair<Int, String>
}

object DefaultHttpTransport : HttpTransport {
    override fun request(
        method: String,
        url: String,
        token: String?,
        body: String?,
        timeoutMs: Int
    ): Pair<Int, String> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            useCaches = false
            setRequestProperty("Accept", "application/json")
            if (!token.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer $token")
            }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            return code to text
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Pure Kotlin HTTP client for the local Kirins;Gate root daemon (`127.0.0.1:47835`).
 * All JSON serialization/parsing lives in companion helpers for 100% JVM unit testability.
 */
class DaemonClient(
    private val transport: HttpTransport = DefaultHttpTransport
) {
    fun health(baseUrl: String = DEFAULT_BASE_URL): Result<HealthInfo> = runCatching {
        val (code, text) = transport.request(
            method = "GET",
            url = "${baseUrl.trimEnd('/')}/api/health",
            token = null,
            body = null,
            timeoutMs = 3000
        )
        if (code != 200) throw IOException("health HTTP $code")
        parseHealth(text)
    }

    fun getState(creds: PanelCredentials): Result<DaemonState> = runCatching {
        val (code, text) = transport.request(
            method = "GET",
            url = "${creds.url.trimEnd('/')}/api/state",
            token = creds.token,
            body = null,
            timeoutMs = 5000
        )
        if (code == 401) throw SecurityException("Unauthorized (token stale)")
        if (code != 200) throw IOException("state HTTP $code: ${text.take(200)}")
        parseState(text)
    }

    fun pause(creds: PanelCredentials, minutes: Int): Result<ActionResult> =
        postAction(creds, buildPausePayload(minutes))

    fun unpause(creds: PanelCredentials): Result<ActionResult> =
        postAction(creds, buildSimpleOpPayload("unpause"))

    fun checkNow(creds: PanelCredentials): Result<ActionResult> =
        postAction(creds, buildSimpleOpPayload("check_now"))

    fun allowCurrentIp(creds: PanelCredentials, explicitIp: String = ""): Result<ActionResult> =
        postAction(creds, buildValueOpPayload("allow_current_ip", explicitIp))

    fun allowCurrentCountry(creds: PanelCredentials, explicitCountry: String = ""): Result<ActionResult> =
        postAction(creds, buildValueOpPayload("allow_current_country", explicitCountry))

    fun togglePackage(creds: PanelCredentials, pkgOrPreset: String): Result<ActionResult> =
        postAction(creds, buildTogglePackagePayload(pkgOrPreset))

    fun setPackages(creds: PanelCredentials, packages: List<String>): Result<ActionResult> =
        postAction(creds, buildSetPackagesPayload(packages))

    fun setDnsCheck(creds: PanelCredentials, mode: String): Result<ActionResult> =
        postAction(creds, buildValueOpPayload("set_dns_check", mode))

    fun setDnsBlockedCountries(creds: PanelCredentials, countries: List<String>): Result<ActionResult> =
        postAction(creds, buildSetDnsBlockedCountriesPayload(countries))

    fun resetDnsBlockedCountries(creds: PanelCredentials): Result<ActionResult> =
        postAction(creds, buildSimpleOpPayload("reset_dns_blocked_countries"))

    fun setHomeCountry(creds: PanelCredentials, country: String): Result<ActionResult> =
        postAction(creds, buildValueOpPayload("set_home_country", country))

    fun setStealthFlags(creds: PanelCredentials, flags: StealthFlags): Result<ActionResult> =
        postAction(creds, buildSetStealthFlagsPayload(flags))

    fun reportHookFailure(
        creds: PanelCredentials,
        packageName: String,
        hook: String,
        sdkInt: Int,
        error: String,
        severity: String = "warn"
    ): Result<ActionResult> = postAction(
        creds,
        buildReportHookFailurePayload(packageName, hook, sdkInt, error, severity)
    )

    fun calibrateDns(creds: PanelCredentials): Result<CalibrateResult> = runCatching {
        val (code, text) = transport.request(
            method = "POST",
            url = "${creds.url.trimEnd('/')}/api/do",
            token = creds.token,
            body = buildSimpleOpPayload("calibrate_dns"),
            timeoutMs = 20000
        )
        if (code == 401) throw SecurityException("Unauthorized (token stale)")
        if (code != 200 && text.isBlank()) throw IOException("calibrate_dns HTTP $code")
        parseCalibrateResult(text)
    }

    private fun postAction(creds: PanelCredentials, payload: String): Result<ActionResult> = runCatching {
        val (code, text) = transport.request(
            method = "POST",
            url = "${creds.url.trimEnd('/')}/api/do",
            token = creds.token,
            body = payload,
            timeoutMs = 8000
        )
        if (code == 401) throw SecurityException("Unauthorized (token stale)")
        val parsed = parseActionResult(text, code == 200)
        if (!parsed.ok && code != 200) {
            throw IOException(parsed.error.ifBlank { "HTTP $code" })
        }
        parsed
    }

    companion object {
        const val DEFAULT_BASE_URL = "http://127.0.0.1:47835"

        fun buildSimpleOpPayload(op: String): String =
            JSONObject().put("op", op).toString()

        fun buildPausePayload(minutes: Int): String =
            JSONObject().put("op", "pause").put("minutes", minutes).toString()

        fun buildValueOpPayload(op: String, value: String): String =
            JSONObject().put("op", op).apply {
                if (value.isNotBlank() || op == "set_home_country") {
                    put("value", value)
                }
            }.toString()

        fun buildTogglePackagePayload(pkgOrPreset: String): String =
            JSONObject().put("op", "toggle_package").put("package", pkgOrPreset).toString()

        fun buildSetPackagesPayload(packages: List<String>): String =
            JSONObject().put("op", "set_packages").put("packages", JSONArray(packages)).toString()

        fun buildSetDnsBlockedCountriesPayload(countries: List<String>): String =
            JSONObject().put("op", "set_dns_blocked_countries").put("countries", JSONArray(countries)).toString()

        fun buildSetStealthFlagsPayload(flags: StealthFlags): String =
            JSONObject()
                .put("op", "set_stealth_flags")
                .put("flags", encodeStealthFlags(flags))
                .toString()

        fun buildReportHookFailurePayload(
            packageName: String,
            hook: String,
            sdkInt: Int,
            error: String,
            severity: String = "warn"
        ): String = JSONObject()
            .put("op", "report_hook_failure")
            .put("package", packageName)
            .put("hook", hook)
            .put("sdk_int", sdkInt)
            .put("error", error)
            .put("severity", severity)
            .toString()

        fun encodeStealthFlags(flags: StealthFlags): JSONObject = JSONObject()
            .put("telephony", flags.telephony)
            .put("wifi", flags.wifi)
            .put("location", flags.location)
            .put("time_locale", flags.timeLocale)
            .put("network", flags.network)
            .put("bluetooth", flags.bluetooth)
            .put("identity", flags.identity)

        fun parseHealth(raw: String): HealthInfo {
            val obj = JSONObject(raw)
            return HealthInfo(
                ok = obj.optBoolean("ok", false),
                version = obj.optString("version", ""),
                os = obj.optString("os", "")
            )
        }

        fun parseActionResult(raw: String, defaultOk: Boolean): ActionResult {
            if (raw.isBlank()) return ActionResult(ok = defaultOk)
            val obj = JSONObject(raw)
            return ActionResult(
                ok = obj.optBoolean("ok", defaultOk),
                error = obj.optString("error", ""),
                rawJson = raw
            )
        }

        fun parseCalibrateResult(raw: String): CalibrateResult {
            val obj = JSONObject(raw)
            return CalibrateResult(
                ok = obj.optBoolean("ok", false),
                vpnStillOn = obj.optBoolean("vpn_still_on", false),
                error = obj.optString("error", ""),
                message = obj.optString("message", ""),
                detectedCountry = obj.optString("detected_country", ""),
                homeCountry = obj.optString("home_country", ""),
                dnsCountry = obj.optString("dns_country", ""),
                dnsCheck = obj.optString("dns_check", ""),
                dnsBlockedCountries = obj.optJSONArray("dns_blocked_countries").toStringList(),
                ipv6Detected = obj.optBoolean("ipv6_detected", false)
            )
        }

        fun parseStealthFlags(obj: JSONObject?): StealthFlags {
            if (obj == null) return StealthFlags()
            return StealthFlags(
                telephony = obj.optBoolean("telephony", true),
                wifi = obj.optBoolean("wifi", true),
                location = obj.optBoolean("location", true),
                timeLocale = obj.optBoolean("time_locale", true),
                network = obj.optBoolean("network", true),
                bluetooth = obj.optBoolean("bluetooth", true),
                identity = obj.optBoolean("identity", false)
            )
        }

        fun parseStealthProfile(obj: JSONObject?): StealthProfile? {
            if (obj == null) return null
            val country = obj.optString("country", "").trim().uppercase()
            if (country.isEmpty()) return null
            return StealthProfile(
                country = country,
                timezone = obj.optString("timezone", ""),
                locale = obj.optString("locale", ""),
                lat = obj.optDouble("lat", 0.0),
                lon = obj.optDouble("lon", 0.0),
                mcc = obj.optString("mcc", ""),
                mnc = obj.optString("mnc", ""),
                operatorName = obj.optString("operator_name", ""),
                flags = parseStealthFlags(obj.optJSONObject("flags")),
                protectedPackages = obj.optJSONArray("protected_packages").toStringList(),
                updatedAt = obj.optString("updated_at", "")
            )
        }

        fun parseState(raw: String): DaemonState {
            val obj = JSONObject(raw)
            val allowObj = obj.optJSONObject("allow")
            val fwObj = obj.optJSONObject("firewall")
            val settingsObj = obj.optJSONObject("settings")
            val infraObj = obj.optJSONObject("infra")
            val infraCfg = infraObj?.optJSONObject("config")
            val canaryObj = obj.optJSONObject("canary")
            val statsObj = obj.optJSONObject("stats")

            val pkgsArr = obj.optJSONArray("packages")
            val pkgs = buildList {
                if (pkgsArr != null) {
                    for (i in 0 until pkgsArr.length()) {
                        val item = pkgsArr.optJSONObject(i) ?: continue
                        add(
                            PackageStatus(
                                packageName = item.optString("package", ""),
                                uid = item.optInt("uid", 0),
                                installed = item.optBoolean("installed", false),
                                running = item.optBoolean("running", false),
                                status = item.optString("status", ""),
                                blockedV4 = item.optBoolean("blocked_v4", false),
                                blockedV6 = item.optBoolean("blocked_v6", false)
                            )
                        )
                    }
                }
            }

            return DaemonState(
                os = obj.optString("os", "android"),
                version = obj.optString("version", ""),
                status = obj.optString("status", "starting"),
                reason = obj.optString("reason", ""),
                graceLeft = obj.optInt("grace_left", 0),
                paused = obj.optBoolean("paused", false),
                pausedUntil = obj.optString("paused_until", ""),
                offline = obj.optBoolean("offline", false),
                checking = obj.optBoolean("checking", false),
                allowedNow = obj.optBoolean("allowed_now", false),
                ip = obj.optString("ip", ""),
                country = obj.optString("country", ""),
                ip6 = obj.optString("ip6", ""),
                country6 = obj.optString("country6", ""),
                dns = obj.optString("dns", ""),
                dnsCountry = obj.optString("dns_country", ""),
                dnsLeak = obj.optBoolean("dns_leak", false),
                network = obj.optString("network", ""),
                allow = AllowRules(
                    ips = allowObj?.optJSONArray("ips").toStringList(),
                    countries = allowObj?.optJSONArray("countries").toStringList()
                ),
                apps = obj.optJSONArray("apps").toStringList(),
                packages = pkgs,
                firewall = FirewallStatus(
                    blockedV4Uids = fwObj?.optJSONArray("blocked_v4_uids").toIntList(),
                    blockedV6Uids = fwObj?.optJSONArray("blocked_v6_uids").toIntList()
                ),
                stealthProfile = parseStealthProfile(obj.optJSONObject("stealth_profile")),
                stealthFlags = parseStealthFlags(obj.optJSONObject("stealth_flags")),
                settings = DaemonSettings(
                    dnsCheck = settingsObj?.optString("dns_check", "warn") ?: "warn",
                    dnsBlockedCountries = settingsObj?.optJSONArray("dns_blocked_countries").toStringList(),
                    defaultDnsBlockedCountries = settingsObj?.optJSONArray("default_dns_blocked_countries").toStringList(),
                    homeCountry = settingsObj?.optString("home_country", "") ?: "",
                    checkIpv6 = settingsObj?.optBoolean("check_ipv6", true) ?: true,
                    closeApps = settingsObj?.optBoolean("close_apps", true) ?: true,
                    freezeOnNetworkChange = settingsObj?.optBoolean("freeze_on_network_change", true) ?: true,
                    blockWhenOffline = settingsObj?.optBoolean("block_when_offline", true) ?: true,
                    graceSeconds = settingsObj?.optInt("grace", 20) ?: 20,
                    checkIntervalSeconds = settingsObj?.optInt("check_interval", 5) ?: 5,
                    telemetry = settingsObj?.optBoolean("telemetry", false) ?: false,
                    canary = settingsObj?.optBoolean("canary", false) ?: false
                ),
                infra = InfraStatus(
                    domain = infraCfg?.optString("domain", "") ?: "",
                    telemetryTokenSet = infraObj?.optBoolean("telemetry_token_set", false) ?: false,
                    effectiveCloud = infraObj?.optString("effective_cloud", "") ?: "",
                    effectiveDns = infraObj?.optString("effective_dns", "") ?: ""
                ),
                canaryEnabled = canaryObj?.optBoolean("enabled", false) ?: false,
                canaryFrozen = canaryObj?.optBoolean("frozen", false) ?: false,
                sessionCounters = parseCounters(statsObj?.optJSONObject("session")),
                totalCounters = parseCounters(statsObj?.optJSONObject("total"))
            )
        }

        private fun parseCounters(obj: JSONObject?): SessionCounters {
            if (obj == null) return SessionCounters()
            return SessionCounters(
                freezes = obj.optInt("Freezes", obj.optInt("freezes", 0)),
                saves = obj.optInt("Saves", obj.optInt("saves", 0)),
                blocks = obj.optInt("Blocks", obj.optInt("blocks", 0)),
                killed = obj.optInt("Killed", obj.optInt("killed", 0)),
                frozenSeconds = obj.optDouble("FrozenSeconds", obj.optDouble("frozen_seconds", 0.0))
            )
        }

        private fun JSONArray?.toStringList(): List<String> {
            if (this == null) return emptyList()
            return List(length()) { optString(it, "") }.filter { it.isNotBlank() }
        }

        private fun JSONArray?.toIntList(): List<Int> {
            if (this == null) return emptyList()
            return List(length()) { optInt(it, 0) }.filter { it > 0 }
        }
    }
}
