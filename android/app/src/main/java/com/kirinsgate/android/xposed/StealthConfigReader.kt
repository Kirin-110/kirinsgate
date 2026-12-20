package com.kirinsgate.android.xposed

import com.kirinsgate.android.data.DaemonClient
import com.kirinsgate.android.data.StealthPrefsStore
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XSharedPreferences
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Loads the active [StealthProfile] for scoped LSPosed hooks:
 * 1. Tries `XSharedPreferences("com.kirinsgate.android", "stealth_profile")` first.
 * 2. If `XSharedPreferences` is empty/unreadable (e.g. SELinux `u:object_r:unlabeled:s0`
 *    on Android 16 + Zygisk Next + LSPosed), falls back to the daemon's read-only loopback
 *    endpoint `GET http://127.0.0.1:47835/api/stealth-profile` via raw [LoopbackHttp].
 *
 * Uses a 5-second cache and non-blocking background refresh for loopback mode so active
 * hooks never stall UI threads while still picking up VPN country switches live.
 */
class StealthConfigReader(
    private val reloadIntervalMs: Long = DEFAULT_RELOAD_INTERVAL_MS,
    private val nowProvider: () -> Long = System::currentTimeMillis,
    private val rawLoader: () -> Map<String, Any?>? = ::loadFromXSharedPreferences,
    private val loopbackLoader: () -> String? = ::loadFromLoopbackSocket
) {
    @Volatile
    private var lastLoadedAt: Long = 0L

    @Volatile
    private var cachedProfile: StealthProfile? = null

    @Volatile
    var lastSource: String = SOURCE_NONE
        private set

    private val bgRefreshInFlight = AtomicBoolean(false)

    fun current(forceReload: Boolean = false): StealthProfile? {
        val now = nowProvider()
        if (!forceReload && lastLoadedAt > 0L && (now - lastLoadedAt) < reloadIntervalMs) {
            return cachedProfile
        }

        // When already running in loopback mode with a valid cached profile, refresh
        // asynchronously so sensor/UI calls never wait on socket I/O.
        if (!forceReload && lastSource == SOURCE_LOOPBACK && cachedProfile != null) {
            triggerBackgroundLoopbackRefresh()
            return cachedProfile
        }

        return reloadSync(now)
    }

    private fun reloadSync(now: Long): StealthProfile? {
        // If we haven't already locked into loopback fallback, try XSharedPreferences first.
        if (lastSource != SOURCE_LOOPBACK) {
            val raw = runCatching { rawLoader() }.getOrNull()
            val fromPrefs = if (raw != null) parseFromMap(raw) else null
            if (fromPrefs != null && fromPrefs.isValid()) {
                cachedProfile = fromPrefs
                lastLoadedAt = now
                lastSource = SOURCE_XSHAREDPREFS
                return fromPrefs
            }
        }

        // Fallback (or primary when XSharedPreferences is SELinux-blocked): loopback raw socket.
        val body = runCatching { loopbackLoader() }.getOrNull()
        val fromLoopback = if (!body.isNullOrBlank()) parseFromJson(body) else null
        if (fromLoopback != null && fromLoopback.isValid()) {
            cachedProfile = fromLoopback
            lastLoadedAt = now
            lastSource = SOURCE_LOOPBACK
            return fromLoopback
        }

        lastLoadedAt = now
        return cachedProfile
    }

    private fun triggerBackgroundLoopbackRefresh() {
        if (!bgRefreshInFlight.compareAndSet(false, true)) return
        val t = Thread({
            try {
                val body = runCatching { loopbackLoader() }.getOrNull()
                val parsed = if (!body.isNullOrBlank()) parseFromJson(body) else null
                if (parsed != null && parsed.isValid()) {
                    cachedProfile = parsed
                    lastSource = SOURCE_LOOPBACK
                }
                lastLoadedAt = nowProvider()
            } catch (_: Throwable) {
                // Keep last known good profile.
            } finally {
                bgRefreshInFlight.set(false)
            }
        }, "kg-stealth-refresh").apply {
            isDaemon = true
        }
        t.start()
    }

    companion object {
        const val DEFAULT_RELOAD_INTERVAL_MS = 5_000L
        const val SOURCE_NONE = "none"
        const val SOURCE_XSHAREDPREFS = "xsharedprefs"
        const val SOURCE_LOOPBACK = "loopback"

        @Volatile
        private var xPrefs: XSharedPreferences? = null

        private fun loadFromXSharedPreferences(): Map<String, Any?>? {
            val prefs = xPrefs ?: XSharedPreferences(
                StealthPrefsStore.MODULE_PACKAGE,
                StealthPrefsStore.PREFS_NAME
            ).also {
                it.makeWorldReadable()
                xPrefs = it
            }
            prefs.reload()
            val all = prefs.all
            if (all.isNullOrEmpty()) return null
            return all
        }

        private fun loadFromLoopbackSocket(): String? = LoopbackHttp.getOffMainThread(
            host = LoopbackHttp.DEFAULT_HOST,
            port = LoopbackHttp.DEFAULT_PORT,
            path = "/api/stealth-profile",
            timeoutMs = LoopbackHttp.DEFAULT_TIMEOUT_MS
        )

        fun parseFromJson(rawJson: String): StealthProfile? {
            val trimmed = rawJson.trim()
            if (trimmed.isEmpty() || trimmed == "{}") return null
            return runCatching {
                val parsed = DaemonClient.parseStealthProfile(JSONObject(trimmed))
                parsed?.copy(
                    protectedPackages = parsed.protectedPackages.filterNot {
                        HookGuardrails.isBlockedPackage(it)
                    }
                )
            }.getOrNull()
        }

        fun parseFromMap(values: Map<String, Any?>): StealthProfile? {
            val country = (values[StealthPrefsStore.KEY_COUNTRY] as? String)?.trim()?.uppercase().orEmpty()
            val timezone = (values[StealthPrefsStore.KEY_TIMEZONE] as? String)?.trim().orEmpty()
            val locale = (values[StealthPrefsStore.KEY_LOCALE] as? String)?.trim().orEmpty()

            if (country.length == 2 && timezone.isNotEmpty() && locale.isNotEmpty()) {
                val lat = parseDoubleValue(values[StealthPrefsStore.KEY_LAT])
                val lon = parseDoubleValue(values[StealthPrefsStore.KEY_LON])
                val pkgsRaw = (values[StealthPrefsStore.KEY_PROTECTED_PACKAGES] as? String).orEmpty()
                val pkgs = pkgsRaw.split(',')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !HookGuardrails.isBlockedPackage(it) }
                val flags = StealthFlags(
                    telephony = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_TELEPHONY], true),
                    wifi = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_WIFI], true),
                    location = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_LOCATION], true),
                    timeLocale = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_TIME_LOCALE], true),
                    network = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_NETWORK], true),
                    bluetooth = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_BLUETOOTH], true),
                    identity = parseBoolValue(values[StealthPrefsStore.KEY_FLAG_IDENTITY], false)
                )
                return StealthProfile(
                    country = country,
                    timezone = timezone,
                    locale = locale,
                    lat = lat,
                    lon = lon,
                    mcc = (values[StealthPrefsStore.KEY_MCC] as? String)?.trim().orEmpty(),
                    mnc = (values[StealthPrefsStore.KEY_MNC] as? String)?.trim().orEmpty(),
                    operatorName = (values[StealthPrefsStore.KEY_OPERATOR_NAME] as? String)?.trim().orEmpty(),
                    flags = flags,
                    protectedPackages = pkgs,
                    updatedAt = (values[StealthPrefsStore.KEY_UPDATED_AT] as? String)?.trim().orEmpty()
                )
            }

            val jsonStr = (values[StealthPrefsStore.KEY_PROFILE_JSON] as? String)?.trim().orEmpty()
            if (jsonStr.isNotEmpty()) {
                return parseFromJson(jsonStr)
            }
            return null
        }

        private fun parseDoubleValue(v: Any?): Double = when (v) {
            is Number -> v.toDouble()
            is String -> v.trim().toDoubleOrNull() ?: 0.0
            else -> 0.0
        }

        private fun parseBoolValue(v: Any?, defaultValue: Boolean): Boolean = when (v) {
            is Boolean -> v
            is String -> v.trim().equals("true", ignoreCase = true)
            else -> defaultValue
        }
    }
}
