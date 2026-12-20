package com.kirinsgate.probe

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.webkit.WebView
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.NetworkInterface
import java.net.URL
import java.util.Collections
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.resume

/**
 * Collects live diagnostics across Layer 1 (IPv4/IPv6 reachability) and all 7 Layer 2
 * mobile sensor/radio vectors. Every call is wrapped in `runCatching` so denied
 * permissions or Android 16/17 API differences never crash the probe app.
 */
object ProbeCollectors {
    private const val URL_IPV4 = "https://api.ipify.org"
    private const val URL_IPV6 = "https://api6.ipify.org"
    private const val URL_IPINFO = "https://ipinfo.io/json"
    private const val HTTP_TIMEOUT_MS = 4000
    private const val BASELINE_PREFS = "probe_baseline"
    private const val KEY_BASELINE_ANDROID_ID = "baseline_android_id"

    suspend fun collectNetwork(): NetworkProbeResult = coroutineScope {
        val start = System.currentTimeMillis()
        val v4Deferred = async(Dispatchers.IO) { fetchPlainText(URL_IPV4) }
        val v6Deferred = async(Dispatchers.IO) { fetchPlainText(URL_IPV6) }
        val infoDeferred = async(Dispatchers.IO) { fetchPlainText(URL_IPINFO) }

        val v4Res = v4Deferred.await()
        val v6Res = v6Deferred.await()
        val infoRes = infoDeferred.await()
        val latency = (System.currentTimeMillis() - start).coerceAtLeast(0L)

        var ipv4 = v4Res.getOrDefault("").trim()
        val ipv6 = v6Res.getOrDefault("").trim()
        var country = ""
        var org = ""

        infoRes.getOrNull()?.let { body ->
            runCatching {
                val obj = JSONObject(body)
                if (ipv4.isBlank()) ipv4 = obj.optString("ip", "").trim()
                country = obj.optString("country", "").trim().uppercase(Locale.US)
                org = obj.optString("org", "").trim()
            }
        }

        val err = when {
            ipv4.isNotBlank() -> ""
            v4Res.isFailure -> v4Res.exceptionOrNull()?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty()}" }.orEmpty()
            infoRes.isFailure -> infoRes.exceptionOrNull()?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty()}" }.orEmpty()
            else -> "empty response"
        }.take(200)

        NetworkProbeResult(
            ipv4 = ipv4,
            ipv6 = ipv6,
            country = country,
            org = org,
            err = err,
            latencyMs = latency
        )
    }

    private fun fetchPlainText(urlStr: String): Result<String> = runCatching {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = HTTP_TIMEOUT_MS
            readTimeout = HTTP_TIMEOUT_MS
            useCaches = false
            setRequestProperty("Connection", "close")
            setRequestProperty("User-Agent", "curl/8.7.1")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    @SuppressLint("MissingPermission")
    fun collectTelephony(context: Context): TelephonyProbeResult {
        val notes = mutableListOf<String>()
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return TelephonyProbeResult(note = "TelephonyManager unavailable")

        val simCountry = runCatching { tm.simCountryIso.orEmpty() }.getOrElse { notes += "simCountry:${it.javaClass.simpleName}"; "" }
        val netCountry = runCatching { tm.networkCountryIso.orEmpty() }.getOrElse { notes += "netCountry:${it.javaClass.simpleName}"; "" }
        val simOp = runCatching { tm.simOperator.orEmpty() }.getOrElse { "" }
        val netOp = runCatching { tm.networkOperator.orEmpty() }.getOrElse { "" }
        val simOpName = runCatching { tm.simOperatorName.orEmpty() }.getOrElse { "" }
        val netOpName = runCatching { tm.networkOperatorName.orEmpty() }.getOrElse { "" }

        val hasFineLoc = hasPerm(context, Manifest.permission.ACCESS_FINE_LOCATION)
        val cellCount = if (hasFineLoc) {
            runCatching { tm.allCellInfo?.size ?: 0 }.getOrElse { notes += "cellInfo:${it.javaClass.simpleName}"; -1 }
        } else {
            notes += "cellInfo:no_location_perm"
            -1
        }

        val subs = mutableListOf<SubscriptionProbeItem>()
        if (hasPerm(context, Manifest.permission.READ_PHONE_STATE)) {
            runCatching {
                val sm = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as? SubscriptionManager
                sm?.activeSubscriptionInfoList.orEmpty().forEach { info ->
                    subs.add(
                        SubscriptionProbeItem(
                            countryIso = info.countryIso.orEmpty(),
                            mcc = info.mccString.orEmpty(),
                            mnc = info.mncString.orEmpty(),
                            carrierName = info.carrierName?.toString().orEmpty()
                        )
                    )
                }
            }.onFailure { notes += "subs:${it.javaClass.simpleName}" }
        } else {
            notes += "subs:no_phone_perm"
        }

        return TelephonyProbeResult(
            simCountryIso = simCountry,
            networkCountryIso = netCountry,
            simOperator = simOp,
            networkOperator = netOp,
            simOperatorName = simOpName,
            networkOperatorName = netOpName,
            cellInfoCount = cellCount,
            subscriptions = subs,
            note = notes.joinToString("; ")
        )
    }

    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    fun collectWifi(context: Context): WifiProbeResult {
        val notes = mutableListOf<String>()
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return WifiProbeResult(note = "WifiManager unavailable")

        var ssid = ""
        var bssid = ""
        runCatching {
            val info = wm.connectionInfo
            ssid = info?.ssid.orEmpty()
            bssid = info?.bssid.orEmpty()
        }.onFailure { notes += "connInfo:${it.javaClass.simpleName}" }

        val scanCount = runCatching {
            wm.scanResults?.size ?: 0
        }.getOrElse {
            notes += "scan:${it.javaClass.simpleName}"
            -1
        }

        return WifiProbeResult(
            ssid = ssid,
            bssid = bssid,
            scanResultsCount = scanCount,
            note = notes.joinToString("; ")
        )
    }

    @SuppressLint("MissingPermission")
    fun collectLocation(context: Context): LocationProbeResult {
        val hasFine = hasPerm(context, Manifest.permission.ACCESS_FINE_LOCATION)
        val hasCoarse = hasPerm(context, Manifest.permission.ACCESS_COARSE_LOCATION)
        if (!hasFine && !hasCoarse) {
            return LocationProbeResult(hasPermission = false, note = "no_location_permission")
        }
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return LocationProbeResult(hasPermission = true, note = "LocationManager unavailable")

        val providers = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.FUSED_PROVIDER)
        var best: Location? = null
        val notes = mutableListOf<String>()
        for (prov in providers) {
            val loc = runCatching { lm.getLastKnownLocation(prov) }.getOrElse {
                notes += "$prov:${it.javaClass.simpleName}"
                null
            }
            if (loc != null) {
                best = loc
                break
            }
        }
        if (best == null) {
            return LocationProbeResult(
                hasPermission = true,
                note = notes.ifEmpty { listOf("no_last_known_location") }.joinToString("; ")
            )
        }
        val isMock = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                best.isMock
            } else {
                @Suppress("DEPRECATION")
                best.isFromMockProvider
            }
        }.getOrNull()

        return LocationProbeResult(
            provider = best.provider.orEmpty(),
            lat = best.latitude,
            lon = best.longitude,
            isMock = isMock,
            hasPermission = true,
            note = notes.joinToString("; ")
        )
    }

    fun collectTimeLocale(context: Context): TimeLocaleProbeResult {
        val tz = runCatching { TimeZone.getDefault() }.getOrElse { TimeZone.getTimeZone("UTC") }
        val offsetMin = tz.getOffset(System.currentTimeMillis()) / 60_000
        val javaLocale = runCatching { Locale.getDefault().toLanguageTag() }.getOrDefault("")
        val cfgLocales = runCatching {
            val list = context.resources.configuration.locales
            List(list.size()) { list[it].toLanguageTag() }
        }.getOrDefault(emptyList())

        return TimeLocaleProbeResult(
            javaTimezone = tz.id,
            offsetMin = offsetMin,
            javaLocale = javaLocale,
            configLocales = cfgLocales
        )
    }

    suspend fun collectWebViewJs(context: Context): WebViewProbeResult = withContext(Dispatchers.Main) {
        val result = withTimeoutOrNull(4000L) {
            suspendCancellableCoroutine<WebViewProbeResult> { cont ->
                val webView = runCatching { WebView(context) }.getOrElse { err ->
                    if (cont.isActive) {
                        cont.resume(WebViewProbeResult(err = "${err.javaClass.simpleName}: ${err.message.orEmpty()}"))
                    }
                    return@suspendCancellableCoroutine
                }
                cont.invokeOnCancellation { runCatching { webView.destroy() } }
                runCatching {
                    @SuppressLint("SetJavaScriptEnabled")
                    webView.settings.javaScriptEnabled = true
                    val script = "(function(){return JSON.stringify({tz:Intl.DateTimeFormat().resolvedOptions().timeZone,lang:navigator.language,offset:new Date().getTimezoneOffset()});})();"
                    webView.evaluateJavascript(script) { raw ->
                        runCatching { webView.destroy() }
                        val parsed = parseWebViewEvalResult(raw)
                        if (cont.isActive) cont.resume(parsed)
                    }
                }.onFailure { err ->
                    runCatching { webView.destroy() }
                    if (cont.isActive) {
                        cont.resume(WebViewProbeResult(err = "${err.javaClass.simpleName}: ${err.message.orEmpty()}"))
                    }
                }
            }
        }
        result ?: WebViewProbeResult(err = "webview_timeout")
    }

    private fun parseWebViewEvalResult(raw: String?): WebViewProbeResult {
        if (raw.isNullOrBlank() || raw == "null") {
            return WebViewProbeResult(err = "empty_js_result")
        }
        return runCatching {
            // evaluateJavascript returns a JSON-quoted string literal, e.g. "{\"tz\":\"Europe/Riga\",...}"
            val unquoted = if (raw.startsWith("\"")) JSONObject("{\"v\":$raw}").getString("v") else raw
            val obj = JSONObject(unquoted)
            WebViewProbeResult(
                jsTimezone = obj.optString("tz", ""),
                navigatorLanguage = obj.optString("lang", ""),
                jsTimezoneOffsetMin = if (obj.has("offset")) obj.optInt("offset") else null
            )
        }.getOrElse { err ->
            WebViewProbeResult(err = "parse_error: ${err.message.orEmpty()}")
        }
    }

    fun collectNetworkInterfaces(context: Context): NetworkIfaceProbeResult {
        val notes = mutableListOf<String>()
        val ifMap = linkedMapOf<String, List<String>>()
        runCatching {
            val ifaces = Collections.list(NetworkInterface.getNetworkInterfaces() ?: Collections.emptyEnumeration())
            for (ni in ifaces) {
                if (ni.isLoopback) continue
                val addrs = Collections.list(ni.inetAddresses ?: Collections.emptyEnumeration())
                    .mapNotNull { it.hostAddress?.substringBefore('%') }
                    .filter { it.isNotBlank() }
                if (addrs.isNotEmpty()) {
                    ifMap[ni.name] = addrs
                }
            }
        }.onFailure { notes += "ifaces:${it.javaClass.simpleName}" }

        val hasVpn = runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            val caps = if (active != null) cm.getNetworkCapabilities(active) else null
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }.getOrElse {
            notes += "vpnCap:${it.javaClass.simpleName}"
            false
        }

        return NetworkIfaceProbeResult(
            interfaces = ifMap,
            hasTransportVpn = hasVpn,
            note = notes.joinToString("; ")
        )
    }

    @SuppressLint("MissingPermission")
    suspend fun collectBleScan(context: Context, durationMs: Long = 2000L): BleProbeResult {
        val start = System.currentTimeMillis()
        if (!hasPerm(context, Manifest.permission.BLUETOOTH_SCAN)) {
            return BleProbeResult(0, "no_permission", 0L)
        }
        val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = bm?.adapter ?: return BleProbeResult(0, "unsupported", 0L)
        if (!adapter.isEnabled) {
            return BleProbeResult(0, "disabled", 0L)
        }
        val scanner = adapter.bluetoothLeScanner ?: return BleProbeResult(0, "scanner_unavailable", 0L)

        val seen = ConcurrentHashMap.newKeySet<String>()
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult?) {
                result?.device?.address?.let { seen.add(it) }
            }

            override fun onBatchScanResults(results: MutableList<ScanResult>?) {
                results?.forEach { r -> r.device?.address?.let { seen.add(it) } }
            }
        }

        val started = runCatching { scanner.startScan(callback) }
        if (started.isFailure) {
            return BleProbeResult(
                devicesFound = 0,
                status = "error:${started.exceptionOrNull()?.javaClass?.simpleName.orEmpty()}",
                durationMs = System.currentTimeMillis() - start
            )
        }
        try {
            delay(durationMs)
        } finally {
            runCatching { scanner.stopScan(callback) }
        }
        val elapsed = (System.currentTimeMillis() - start).coerceAtLeast(0L)
        val status = if (seen.isEmpty()) "0_devices_or_suppressed" else "found"
        return BleProbeResult(devicesFound = seen.size, status = status, durationMs = elapsed)
    }

    @SuppressLint("HardwareIds")
    fun collectIdentity(context: Context): IdentityProbeResult {
        val currentId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
        }.getOrDefault("")

        val prefs = context.getSharedPreferences(BASELINE_PREFS, Context.MODE_PRIVATE)
        var baseline = prefs.getString(KEY_BASELINE_ANDROID_ID, "").orEmpty()
        if (baseline.isEmpty() && currentId.isNotEmpty()) {
            baseline = currentId
            prefs.edit().putString(KEY_BASELINE_ANDROID_ID, baseline).apply()
        }
        val changed = baseline.isNotEmpty() && currentId.isNotEmpty() && baseline != currentId
        return IdentityProbeResult(
            androidId = currentId,
            baselineAndroidId = baseline,
            changedFromBaseline = changed
        )
    }

    private fun hasPerm(context: Context, permission: String): Boolean =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED
}
