package com.kirinsgate.probe

import org.json.JSONArray
import org.json.JSONObject

data class NetworkProbeResult(
    val ipv4: String = "",
    val ipv6: String = "",
    val country: String = "",
    val org: String = "",
    val err: String = "",
    val latencyMs: Long = 0L
) {
    val blocked: Boolean get() = ipv4.isBlank() && err.isNotBlank()

    fun toJson(): JSONObject = JSONObject()
        .put("ipv4", ipv4)
        .put("ipv6", ipv6)
        .put("country", country)
        .put("org", org)
        .put("err", err)
        .put("latency_ms", latencyMs)
        .put("blocked", blocked)
}

data class SubscriptionProbeItem(
    val countryIso: String = "",
    val mcc: String = "",
    val mnc: String = "",
    val carrierName: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("country_iso", countryIso)
        .put("mcc", mcc)
        .put("mnc", mnc)
        .put("carrier_name", carrierName)
}

data class TelephonyProbeResult(
    val simCountryIso: String = "",
    val networkCountryIso: String = "",
    val simOperator: String = "",
    val networkOperator: String = "",
    val simOperatorName: String = "",
    val networkOperatorName: String = "",
    val cellInfoCount: Int = -1,
    val subscriptions: List<SubscriptionProbeItem> = emptyList(),
    val note: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("sim_country_iso", simCountryIso)
        .put("network_country_iso", networkCountryIso)
        .put("sim_operator", simOperator)
        .put("network_operator", networkOperator)
        .put("sim_operator_name", simOperatorName)
        .put("network_operator_name", networkOperatorName)
        .put("cell_info_count", cellInfoCount)
        .put("subscriptions", JSONArray(subscriptions.map { it.toJson() }))
        .put("note", note)
}

data class WifiProbeResult(
    val ssid: String = "",
    val bssid: String = "",
    val scanResultsCount: Int = -1,
    val note: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("ssid", ssid)
        .put("bssid", bssid)
        .put("scan_results_count", scanResultsCount)
        .put("note", note)
}

data class LocationProbeResult(
    val provider: String = "",
    val lat: Double? = null,
    val lon: Double? = null,
    val isMock: Boolean? = null,
    val hasPermission: Boolean = false,
    val note: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("provider", provider)
        .put("lat", lat ?: JSONObject.NULL)
        .put("lon", lon ?: JSONObject.NULL)
        .put("is_mock", isMock ?: JSONObject.NULL)
        .put("has_permission", hasPermission)
        .put("note", note)
}

data class TimeLocaleProbeResult(
    val javaTimezone: String = "",
    val offsetMin: Int = 0,
    val javaLocale: String = "",
    val configLocales: List<String> = emptyList()
) {
    fun toJson(): JSONObject = JSONObject()
        .put("java_timezone", javaTimezone)
        .put("offset_min", offsetMin)
        .put("java_locale", javaLocale)
        .put("config_locales", JSONArray(configLocales))
}

data class WebViewProbeResult(
    val jsTimezone: String = "",
    val navigatorLanguage: String = "",
    val jsTimezoneOffsetMin: Int? = null,
    val err: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("js_timezone", jsTimezone)
        .put("navigator_language", navigatorLanguage)
        .put("js_timezone_offset_min", jsTimezoneOffsetMin ?: JSONObject.NULL)
        .put("err", err)
}

data class NetworkIfaceProbeResult(
    val interfaces: Map<String, List<String>> = emptyMap(),
    val hasTransportVpn: Boolean = false,
    val note: String = ""
) {
    fun toJson(): JSONObject {
        val ifObj = JSONObject()
        interfaces.forEach { (name, addrs) -> ifObj.put(name, JSONArray(addrs)) }
        return JSONObject()
            .put("interfaces", ifObj)
            .put("has_transport_vpn", hasTransportVpn)
            .put("note", note)
    }
}

data class BleProbeResult(
    val devicesFound: Int = 0,
    val status: String = "not_run",
    val durationMs: Long = 0L
) {
    fun toJson(): JSONObject = JSONObject()
        .put("devices_found", devicesFound)
        .put("status", status)
        .put("duration_ms", durationMs)
}

data class IdentityProbeResult(
    val androidId: String = "",
    val baselineAndroidId: String = "",
    val changedFromBaseline: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject()
        .put("android_id", androidId)
        .put("baseline_android_id", baselineAndroidId)
        .put("changed_from_baseline", changedFromBaseline)
}

data class ProbeSnapshot(
    val timestampIso: String,
    val network: NetworkProbeResult = NetworkProbeResult(),
    val telephony: TelephonyProbeResult = TelephonyProbeResult(),
    val wifi: WifiProbeResult = WifiProbeResult(),
    val location: LocationProbeResult = LocationProbeResult(),
    val timeLocale: TimeLocaleProbeResult = TimeLocaleProbeResult(),
    val webView: WebViewProbeResult = WebViewProbeResult(),
    val networkIface: NetworkIfaceProbeResult = NetworkIfaceProbeResult(),
    val ble: BleProbeResult = BleProbeResult(),
    val identity: IdentityProbeResult = IdentityProbeResult()
) {
    fun toJson(): JSONObject = JSONObject()
        .put("ts", timestampIso)
        .put("network", network.toJson())
        .put("telephony", telephony.toJson())
        .put("wifi", wifi.toJson())
        .put("location", location.toJson())
        .put("time_locale", timeLocale.toJson())
        .put("webview", webView.toJson())
        .put("network_iface", networkIface.toJson())
        .put("ble", ble.toJson())
        .put("identity", identity.toJson())
}

data class ProbeLogEntry(
    val ts: String,
    val type: String,
    val pid: Int,
    val data: JSONObject,
    val rawLine: String
)

data class LogFileStats(
    val entryCount: Int,
    val fileBytes: Long,
    val path: String
)
