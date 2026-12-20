package com.kirinsgate.android.xposed

import com.kirinsgate.android.data.DaemonClient
import com.kirinsgate.android.data.StealthPrefsStore
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XSharedPreferences
import org.json.JSONObject

/**
 * SELinux-safe reader for `XSharedPreferences("com.kirinsgate.android", "stealth_profile")`.
 * Protected apps never touch `/data/adb/`.
 */
class StealthConfigReader(
    private val reloadIntervalMs: Long = 3_000L,
    private val nowProvider: () -> Long = System::currentTimeMillis,
    private val rawLoader: () -> Map<String, Any?>? = ::loadFromXSharedPreferences
) {
    @Volatile
    private var lastLoadedAt: Long = 0L

    @Volatile
    private var cachedProfile: StealthProfile? = null

    fun current(forceReload: Boolean = false): StealthProfile? {
        val now = nowProvider()
        if (!forceReload && lastLoadedAt > 0L && (now - lastLoadedAt) < reloadIntervalMs) {
            return cachedProfile
        }
        val raw = runCatching { rawLoader() }.getOrNull()
        val parsed = if (raw != null) parseFromMap(raw) else null
        cachedProfile = parsed
        lastLoadedAt = now
        return parsed
    }

    companion object {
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

        fun parseFromMap(values: Map<String, Any?>): StealthProfile? {
            // Prefer flat keys (identical to internal/android/stealth.go XML), falling back to profile_json.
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
                return runCatching {
                    val parsed = DaemonClient.parseStealthProfile(JSONObject(jsonStr))
                    parsed?.copy(
                        protectedPackages = parsed.protectedPackages.filterNot {
                            HookGuardrails.isBlockedPackage(it)
                        }
                    )
                }.getOrNull()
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
