package com.kirinsgate.android.xposed

import com.kirinsgate.android.data.StealthPrefsStore
import com.kirinsgate.android.model.StealthProfile
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Locale
import kotlin.math.round

/**
 * Pure-JVM guardrails and deterministic spoofing math shared by all LSPosed hook groups
 * and directly covered by JVM unit tests.
 */
object HookGuardrails {
    const val ZERO_ADVERTISING_ID = "00000000-0000-0000-0000-000000000000"
    const val SANITIZED_BSSID = "02:00:00:00:00:00"
    const val SANITIZED_SSID = "<unknown ssid>"
    const val DEFAULT_LOCATION_JITTER_DEG = 0.008

    /**
     * Critical Android OS and Google Play Services packages that MUST NEVER be hooked.
     */
    val BLOCKED_SYSTEM_PACKAGES: Set<String> = setOf(
        "android",
        "system",
        "system_server",
        "com.android.systemui",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.vending",
        "com.android.phone",
        "com.android.networkstack",
        "com.android.providers.telephony",
        "com.android.se",
        "com.android.shell"
    )

    private val HIDDEN_IFACE_PREFIXES = listOf(
        "wlan",
        "rmnet",
        "ccmni",
        "eth",
        "p2p",
        "seth",
        "v4-rmnet",
        "clat"
    )

    fun isSelfPackage(packageName: String?): Boolean =
        packageName?.trim()?.equals(StealthPrefsStore.MODULE_PACKAGE, ignoreCase = true) == true

    fun isBlockedPackage(packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.US).orEmpty()
        if (normalized.isEmpty()) return true
        val base = normalized.substringBefore(':')
        return base in BLOCKED_SYSTEM_PACKAGES
    }

    /**
     * Decides whether LSPosed hooks should be installed into [packageName].
     * Returns false for system/GMS packages, self package, missing/invalid profiles,
     * or when `protected_packages` is non-empty and does not contain [packageName].
     */
    fun shouldHookPackage(packageName: String?, profile: StealthProfile?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || isSelfPackage(pkg) || isBlockedPackage(pkg)) {
            return false
        }
        if (profile == null || !profile.isValid()) {
            return false
        }
        if (profile.protectedPackages.isNotEmpty()) {
            val base = pkg.substringBefore(':')
            return profile.protectedPackages.any { it.equals(base, ignoreCase = true) }
        }
        return true
    }

    fun shouldHideNetworkInterface(ifName: String?): Boolean {
        val lower = ifName?.trim()?.lowercase(Locale.US).orEmpty()
        if (lower.isEmpty()) return false
        return HIDDEN_IFACE_PREFIXES.any { lower.startsWith(it) }
    }

    /**
     * Produces stable per-package micro-jitter within ±[maxDeg] around ([baseLat], [baseLon])
     * so repeated location reads inside the same app stay geographically plausible.
     */
    fun deterministicJitter(
        packageName: String,
        baseLat: Double,
        baseLon: Double,
        maxDeg: Double = DEFAULT_LOCATION_JITTER_DEG
    ): Pair<Double, Double> {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("kirinsgate-loc-v1:$packageName:$baseLat:$baseLon".toByteArray(Charsets.UTF_8))
        val buf = ByteBuffer.wrap(digest)
        val u1 = (buf.long ushr 11).toDouble() / (1L shl 53).toDouble() // [0, 1)
        val u2 = (buf.long ushr 11).toDouble() / (1L shl 53).toDouble() // [0, 1)
        val dLat = (u1 * 2.0 - 1.0) * maxDeg
        val dLon = (u2 * 2.0 - 1.0) * maxDeg
        val lat = (round((baseLat + dLat) * 1_000_000.0) / 1_000_000.0).coerceIn(-89.9, 89.9)
        val lon = (round((baseLon + dLon) * 1_000_000.0) / 1_000_000.0).coerceIn(-179.9, 179.9)
        return lat to lon
    }

    /**
     * Generates a stable 16-hex-character isolated ANDROID_ID per protected package.
     */
    fun deterministicAndroidId(packageName: String, country: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("kirinsgate-aid-v1:${packageName.lowercase(Locale.US)}:${country.uppercase(Locale.US)}".toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(16)
        for (i in 0 until 8) {
            sb.append(String.format(Locale.US, "%02x", digest[i].toInt() and 0xff))
        }
        return sb.toString()
    }

    fun parseLocale(localeStr: String): Locale {
        val cleaned = localeStr.trim().replace('-', '_')
        if (cleaned.isEmpty()) return Locale.US
        val parts = cleaned.split('_')
        return if (parts.size >= 2 && parts[0].isNotBlank() && parts[1].isNotBlank()) {
            Locale.Builder().setLanguage(parts[0]).setRegion(parts[1]).build()
        } else {
            Locale.Builder().setLanguage(parts[0]).build()
        }
    }
}
