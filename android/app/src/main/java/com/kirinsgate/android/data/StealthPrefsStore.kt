package com.kirinsgate.android.data

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.model.StealthProfile
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Writes the synchronized stealth profile into Kirins;Gate's own SharedPreferences
 * (`stealth_profile`) using `MODE_WORLD_READABLE` when LSPosed is active (falling back
 * safely to `MODE_PRIVATE` otherwise).
 *
 * Keys match `internal/android/stealth.go` 1-to-1 so `XSharedPreferences("com.kirinsgate.android", "stealth_profile")`
 * works seamlessly and SELinux-safely inside hooked apps without ever touching `/data/adb/`.
 */
object StealthPrefsStore {
    const val MODULE_PACKAGE = "com.kirinsgate.android"
    const val PREFS_NAME = "stealth_profile"

    const val KEY_COUNTRY = "country"
    const val KEY_TIMEZONE = "timezone"
    const val KEY_LOCALE = "locale"
    const val KEY_LAT = "lat"
    const val KEY_LON = "lon"
    const val KEY_MCC = "mcc"
    const val KEY_MNC = "mnc"
    const val KEY_OPERATOR_NAME = "operator_name"
    const val KEY_UPDATED_AT = "updated_at"
    const val KEY_PROTECTED_PACKAGES = "protected_packages"
    const val KEY_PROFILE_JSON = "profile_json"

    const val KEY_FLAG_TELEPHONY = "flag_telephony"
    const val KEY_FLAG_WIFI = "flag_wifi"
    const val KEY_FLAG_LOCATION = "flag_location"
    const val KEY_FLAG_TIME_LOCALE = "flag_time_locale"
    const val KEY_FLAG_NETWORK = "flag_network"
    const val KEY_FLAG_BLUETOOTH = "flag_bluetooth"
    const val KEY_FLAG_IDENTITY = "flag_identity"

    @Suppress("DEPRECATION")
    @SuppressLint("WorldReadableFiles")
    private fun openPrefs(context: Context): SharedPreferences {
        return runCatching {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_WORLD_READABLE)
        }.getOrElse {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        }
    }

    fun writeProfile(context: Context, profile: StealthProfile): Boolean {
        return runCatching {
            val prefs = openPrefs(context)
            prefs.edit()
                .putString(KEY_COUNTRY, profile.country)
                .putString(KEY_TIMEZONE, profile.timezone)
                .putString(KEY_LOCALE, profile.locale)
                .putString(KEY_LAT, String.format(Locale.US, "%.6f", profile.lat))
                .putString(KEY_LON, String.format(Locale.US, "%.6f", profile.lon))
                .putString(KEY_MCC, profile.mcc)
                .putString(KEY_MNC, profile.mnc)
                .putString(KEY_OPERATOR_NAME, profile.operatorName)
                .putString(KEY_UPDATED_AT, profile.updatedAt)
                .putString(KEY_PROTECTED_PACKAGES, profile.protectedPackages.joinToString(","))
                .putString(KEY_PROFILE_JSON, encodeProfileJson(profile))
                .putBoolean(KEY_FLAG_TELEPHONY, profile.flags.telephony)
                .putBoolean(KEY_FLAG_WIFI, profile.flags.wifi)
                .putBoolean(KEY_FLAG_LOCATION, profile.flags.location)
                .putBoolean(KEY_FLAG_TIME_LOCALE, profile.flags.timeLocale)
                .putBoolean(KEY_FLAG_NETWORK, profile.flags.network)
                .putBoolean(KEY_FLAG_BLUETOOTH, profile.flags.bluetooth)
                .putBoolean(KEY_FLAG_IDENTITY, profile.flags.identity)
                .commit()
        }.getOrDefault(false)
    }

    fun writeFlagsOnly(context: Context, flags: StealthFlags): Boolean {
        return runCatching {
            val prefs = openPrefs(context)
            prefs.edit()
                .putBoolean(KEY_FLAG_TELEPHONY, flags.telephony)
                .putBoolean(KEY_FLAG_WIFI, flags.wifi)
                .putBoolean(KEY_FLAG_LOCATION, flags.location)
                .putBoolean(KEY_FLAG_TIME_LOCALE, flags.timeLocale)
                .putBoolean(KEY_FLAG_NETWORK, flags.network)
                .putBoolean(KEY_FLAG_BLUETOOTH, flags.bluetooth)
                .putBoolean(KEY_FLAG_IDENTITY, flags.identity)
                .commit()
        }.getOrDefault(false)
    }

    fun encodeProfileJson(profile: StealthProfile): String = JSONObject()
        .put("country", profile.country)
        .put("timezone", profile.timezone)
        .put("locale", profile.locale)
        .put("lat", profile.lat)
        .put("lon", profile.lon)
        .put("mcc", profile.mcc)
        .put("mnc", profile.mnc)
        .put("operator_name", profile.operatorName)
        .put("flags", DaemonClient.encodeStealthFlags(profile.flags))
        .put("protected_packages", JSONArray(profile.protectedPackages))
        .put("updated_at", profile.updatedAt)
        .toString()
}
