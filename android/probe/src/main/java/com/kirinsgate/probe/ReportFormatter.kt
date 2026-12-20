package com.kirinsgate.probe

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

data class DeviceHeader(
    val probeVersion: String,
    val androidRelease: String,
    val sdkInt: Int,
    val model: String,
    val currentPid: Int,
    val generatedAtIso: String = ProbeLogStore.nowUtcIso()
)

data class Layer1Summary(
    val networkProbeCount: Int,
    val uniqueIps: List<String>,
    val uniqueCountries: List<String>,
    val blockedOrErrorCount: Int,
    val freezeGapCount: Int,
    val freezeGapDurationsMs: List<Long>,
    val distinctPids: List<Int>,
    val processStartCount: Int
)

/**
 * Pure Kotlin Markdown & filename formatter for Probe test reports (100% JVM unit-testable).
 */
object ReportFormatter {
    private val FILE_TS_FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss", Locale.US).withZone(ZoneOffset.UTC)

    fun reportFileName(now: Instant = Instant.now()): String =
        "kirinsgate-probe-report-${FILE_TS_FMT.format(now)}.md"

    fun jsonlFileName(now: Instant = Instant.now()): String =
        "kirinsgate-probe-${FILE_TS_FMT.format(now)}.jsonl"

    fun summarizeLayer1(entries: List<ProbeLogEntry>): Layer1Summary {
        var probes = 0
        var blockedOrErr = 0
        val ips = linkedSetOf<String>()
        val countries = linkedSetOf<String>()
        val gaps = mutableListOf<Long>()
        val pids = linkedSetOf<Int>()
        var starts = 0

        for (e in entries) {
            if (e.pid > 0) pids.add(e.pid)
            when (e.type) {
                "process_started" -> starts++
                "freeze_gap_detected" -> {
                    val gap = e.data.optLong("gap_ms", 0L)
                    if (gap > 0L) gaps.add(gap)
                }
                "network_probe" -> {
                    probes++
                    collectNetMetrics(e.data, ips, countries)?.let { if (it) blockedOrErr++ }
                }
                "sensor_snapshot" -> {
                    val net = e.data.optJSONObject("network")
                    if (net != null) {
                        probes++
                        collectNetMetrics(net, ips, countries)?.let { if (it) blockedOrErr++ }
                    }
                }
            }
        }

        return Layer1Summary(
            networkProbeCount = probes,
            uniqueIps = ips.toList(),
            uniqueCountries = countries.toList(),
            blockedOrErrorCount = blockedOrErr,
            freezeGapCount = gaps.size,
            freezeGapDurationsMs = gaps,
            distinctPids = pids.toList(),
            processStartCount = starts
        )
    }

    private fun collectNetMetrics(
        net: org.json.JSONObject,
        ips: MutableSet<String>,
        countries: MutableSet<String>
    ): Boolean? {
        val v4 = net.optString("ipv4", "").trim()
        val v6 = net.optString("ipv6", "").trim()
        val cc = net.optString("country", "").trim().uppercase(Locale.US)
        val err = net.optString("err", "").trim()
        val blocked = net.optBoolean("blocked", false) || (v4.isEmpty() && err.isNotEmpty())
        if (v4.isNotEmpty()) ips.add(v4)
        if (v6.isNotEmpty()) ips.add(v6)
        if (cc.isNotEmpty()) countries.add(cc)
        return blocked
    }

    fun formatMarkdown(
        header: DeviceHeader,
        latestSnapshot: ProbeSnapshot?,
        entries: List<ProbeLogEntry>,
        tailLimit: Int = 100
    ): String {
        val l1 = summarizeLayer1(entries)
        val sb = StringBuilder(4096)

        sb.appendLine("# Kirins;Gate Probe Diagnostic Report")
        sb.appendLine()
        sb.appendLine("- **Generated (UTC):** `${header.generatedAtIso}`")
        sb.appendLine("- **Probe Version:** `${header.probeVersion}` (`com.kirinsgate.probe`)")
        sb.appendLine("- **Device:** `${header.model}` · Android `${header.androidRelease}` (API `${header.sdkInt}`)")
        sb.appendLine("- **Current PID:** `${header.currentPid}`")
        sb.appendLine("- **Total Log Entries:** `${entries.size}`")
        sb.appendLine()

        sb.appendLine("## Layer 1 Summary (Kill-Switch: iptables DROP / SIGSTOP / force-stop)")
        sb.appendLine()
        sb.appendLine("| Metric | Value |")
        sb.appendLine("| --- | --- |")
        sb.appendLine("| Network Probes | ${l1.networkProbeCount} |")
        sb.appendLine("| Observed Countries | ${if (l1.uniqueCountries.isEmpty()) "—" else l1.uniqueCountries.joinToString(", ")} |")
        sb.appendLine("| Observed IPs | ${if (l1.uniqueIps.isEmpty()) "—" else l1.uniqueIps.joinToString(", ")} |")
        sb.appendLine("| Blocked / Failed Probes (`iptables DROP`) | ${l1.blockedOrErrorCount} |")
        sb.appendLine("| Freeze Gaps (`SIGSTOP` > 2500ms) | ${l1.freezeGapCount} ${if (l1.freezeGapDurationsMs.isEmpty()) "" else "(${l1.freezeGapDurationsMs.joinToString("ms, ")}ms)"} |")
        sb.appendLine("| Process Restarts (`process_started`) | ${l1.processStartCount} (PIDs: ${if (l1.distinctPids.isEmpty()) "—" else l1.distinctPids.joinToString(", ")}) |")
        sb.appendLine()

        sb.appendLine("## Layer 2 Summary (7 LSPosed Stealth Vectors + WebView)")
        sb.appendLine()
        if (latestSnapshot == null) {
            sb.appendLine("_No full sensor snapshot captured yet. Run **Full Test** inside Kirins;Gate Probe._")
        } else {
            sb.appendLine("Snapshot UTC: `${latestSnapshot.timestampIso}`")
            sb.appendLine()
            sb.appendLine("| Vector | Observed Values | Assessment |")
            sb.appendLine("| --- | --- | --- |")

            val net = latestSnapshot.network
            sb.appendLine(
                "| 0. Network / IP | v4=`${net.ipv4.ifBlank { "-" }}` (${net.country.ifBlank { "-" }}), v6=`${net.ipv6.ifBlank { "-" }}`, org=`${net.org.ifBlank { "-" }}`, err=`${net.err.ifBlank { "-" }}` | ${if (net.blocked) "BLOCKED" else "REACHABLE"} |"
            )

            val tel = latestSnapshot.telephony
            val telAssess = if (tel.cellInfoCount == 0) "cellInfo=0 (clean)" else "cellInfo=${tel.cellInfoCount}"
            sb.appendLine(
                "| 1. Telephony / SIM | sim=`${tel.simCountryIso}`/`${tel.simOperator}` (`${tel.simOperatorName}`), net=`${tel.networkCountryIso}`/`${tel.networkOperator}` (`${tel.networkOperatorName}`), subs=${tel.subscriptions.size} | $telAssess |"
            )

            val wifi = latestSnapshot.wifi
            val wifiAssess = if (wifi.scanResultsCount == 0 && wifi.bssid == "02:00:00:00:00:00") {
                "PASS (scanResults=0, sanitized BSSID)"
            } else {
                "scanResults=${wifi.scanResultsCount}"
            }
            sb.appendLine(
                "| 2. Wi-Fi | ssid=`${wifi.ssid}`, bssid=`${wifi.bssid}`, scanResults=${wifi.scanResultsCount} | $wifiAssess |"
            )

            val loc = latestSnapshot.location
            val locCoords = if (loc.lat != null && loc.lon != null) {
                String.format(Locale.US, "%.5f, %.5f (%s)", loc.lat, loc.lon, loc.provider)
            } else {
                loc.note.ifBlank { "none" }
            }
            val locAssess = when (loc.isMock) {
                false -> "PASS (isMock=false)"
                true -> "WARN (isMock=true)"
                null -> "n/a"
            }
            sb.appendLine("| 3. Location | $locCoords | $locAssess |")

            val tl = latestSnapshot.timeLocale
            val wv = latestSnapshot.webView
            val tzMatch = wv.jsTimezone.isNotBlank() && wv.jsTimezone == tl.javaTimezone
            val tzAssess = when {
                wv.err.isNotBlank() -> "WebView err: ${wv.err}"
                tzMatch -> "PASS (WebView TZ == Java TZ)"
                wv.jsTimezone.isBlank() -> "WebView not run"
                else -> "MISMATCH (Java=${tl.javaTimezone} vs JS=${wv.jsTimezone})"
            }
            sb.appendLine(
                "| 4. TimeZone & Locale | Java=`${tl.javaTimezone}` (off=${tl.offsetMin}m, loc=`${tl.javaLocale}`), WebView=`${wv.jsTimezone}` (`${wv.navigatorLanguage}`) | $tzAssess |"
            )

            val ni = latestSnapshot.networkIface
            val niAssess = if (!ni.hasTransportVpn) "PASS (hasTransportVpn=false)" else "VPN_FLAG_VISIBLE (hasTransportVpn=true)"
            sb.appendLine(
                "| 5. Network Interfaces & VPN | ifaces=${ni.interfaces.keys.joinToString(", ").ifBlank { "none" }}, hasTransportVpn=${ni.hasTransportVpn} | $niAssess |"
            )

            val ble = latestSnapshot.ble
            val bleAssess = if (ble.devicesFound == 0) "PASS (0 BLE devices)" else "${ble.devicesFound} devices (${ble.status})"
            sb.appendLine("| 6. Bluetooth / BLE | status=`${ble.status}`, devices=${ble.devicesFound}, dur=${ble.durationMs}ms | $bleAssess |")

            val id = latestSnapshot.identity
            val idAssess = if (id.changedFromBaseline) "ISOLATED (changed vs baseline)" else "baseline"
            sb.appendLine("| 7. Identity | android_id=`${id.androidId.ifBlank { "-" }}` (changed=${id.changedFromBaseline}) | $idAssess |")
        }

        sb.appendLine()
        val tail = if (entries.size > tailLimit) entries.subList(entries.size - tailLimit, entries.size) else entries
        sb.appendLine("## Recent Log Tail (last ${tail.size} JSONL entries)")
        sb.appendLine()
        sb.appendLine("```jsonl")
        for (e in tail) {
            sb.appendLine(e.rawLine)
        }
        sb.appendLine("```")
        return sb.toString()
    }
}
