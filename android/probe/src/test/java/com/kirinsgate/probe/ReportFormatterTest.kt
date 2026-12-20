package com.kirinsgate.probe

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class ReportFormatterTest {

    @Test
    fun summarizesLayer1AndFormatsCompleteMarkdownReport() {
        val e1 = ProbeLogEntry(
            ts = "2026-12-20T12:00:00Z",
            type = "process_started",
            pid = 4100,
            data = JSONObject().put("version", "0.2.0"),
            rawLine = """{"ts":"2026-12-20T12:00:00Z","type":"process_started","pid":4100,"data":{"version":"0.2.0"}}"""
        )
        val e2 = ProbeLogEntry(
            ts = "2026-12-20T12:00:05Z",
            type = "network_probe",
            pid = 4100,
            data = NetworkProbeResult(ipv4 = "91.197.3.10", country = "LV", latencyMs = 120).toJson(),
            rawLine = """{"ts":"2026-12-20T12:00:05Z","type":"network_probe","pid":4100,"data":{"ipv4":"91.197.3.10","country":"LV"}}"""
        )
        val e3 = ProbeLogEntry(
            ts = "2026-12-20T12:00:10Z",
            type = "freeze_gap_detected",
            pid = 4100,
            data = JSONObject().put("seq", 8).put("gap_ms", 6420L),
            rawLine = """{"ts":"2026-12-20T12:00:10Z","type":"freeze_gap_detected","pid":4100,"data":{"seq":8,"gap_ms":6420}}"""
        )
        val e4 = ProbeLogEntry(
            ts = "2026-12-20T12:00:15Z",
            type = "network_probe",
            pid = 4100,
            data = NetworkProbeResult(err = "SocketTimeoutException: connect timed out", latencyMs = 4000).toJson(),
            rawLine = """{"ts":"2026-12-20T12:00:15Z","type":"network_probe","pid":4100,"data":{"err":"SocketTimeoutException","blocked":true}}"""
        )
        val e5 = ProbeLogEntry(
            ts = "2026-12-20T12:01:00Z",
            type = "process_started",
            pid = 5200,
            data = JSONObject().put("version", "0.2.0"),
            rawLine = """{"ts":"2026-12-20T12:01:00Z","type":"process_started","pid":5200,"data":{"version":"0.2.0"}}"""
        )

        val entries = listOf(e1, e2, e3, e4, e5)
        val summary = ReportFormatter.summarizeLayer1(entries)

        assertEquals(2, summary.networkProbeCount)
        assertEquals(listOf("91.197.3.10"), summary.uniqueIps)
        assertEquals(listOf("LV"), summary.uniqueCountries)
        assertEquals(1, summary.blockedOrErrorCount)
        assertEquals(1, summary.freezeGapCount)
        assertEquals(listOf(6420L), summary.freezeGapDurationsMs)
        assertEquals(2, summary.processStartCount)
        assertEquals(listOf(4100, 5200), summary.distinctPids)

        val snap = ProbeSnapshot(
            timestampIso = "2026-12-20T12:01:05Z",
            network = NetworkProbeResult(ipv4 = "91.197.3.10", country = "LV", org = "AS12345"),
            telephony = TelephonyProbeResult(simCountryIso = "lv", simOperator = "24701", simOperatorName = "LMT", cellInfoCount = 0),
            wifi = WifiProbeResult(ssid = "<unknown ssid>", bssid = "02:00:00:00:00:00", scanResultsCount = 0),
            location = LocationProbeResult(provider = "fused", lat = 56.951, lon = 24.101, isMock = false, hasPermission = true),
            timeLocale = TimeLocaleProbeResult(javaTimezone = "Europe/Riga", offsetMin = 120, javaLocale = "lv-LV"),
            webView = WebViewProbeResult(jsTimezone = "Europe/Riga", navigatorLanguage = "lv-LV", jsTimezoneOffsetMin = -120),
            networkIface = NetworkIfaceProbeResult(interfaces = mapOf("tun0" to listOf("10.0.0.2")), hasTransportVpn = false),
            ble = BleProbeResult(devicesFound = 0, status = "0_devices_or_suppressed", durationMs = 2005),
            identity = IdentityProbeResult(androidId = "1234567890abcdef", baselineAndroidId = "fedcba0987654321", changedFromBaseline = true)
        )

        val md = ReportFormatter.formatMarkdown(
            header = DeviceHeader("0.2.0 (200)", "16", 36, "Pixel 9", 5200, "2026-12-20T12:01:10Z"),
            latestSnapshot = snap,
            entries = entries
        )

        assertTrue(md.contains("# Kirins;Gate Probe Diagnostic Report"))
        assertTrue(md.contains("PASS (isMock=false)"))
        assertTrue(md.contains("PASS (scanResults=0, sanitized BSSID)"))
        assertTrue(md.contains("PASS (WebView TZ == Java TZ)"))
        assertTrue(md.contains("PASS (hasTransportVpn=false)"))
        assertTrue(md.contains("6420ms"))
        assertTrue(md.contains("4100, 5200"))
        assertTrue(md.contains("```jsonl"))

        val fixedInstant = Instant.parse("2026-12-20T12:34:56Z")
        assertEquals("kirinsgate-probe-report-20261220-123456.md", ReportFormatter.reportFileName(fixedInstant))
        assertEquals("kirinsgate-probe-20261220-123456.jsonl", ReportFormatter.jsonlFileName(fixedInstant))
    }
}
