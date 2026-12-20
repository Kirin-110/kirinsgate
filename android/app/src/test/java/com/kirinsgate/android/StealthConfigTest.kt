package com.kirinsgate.android

import com.kirinsgate.android.data.StealthPrefsStore
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.model.StealthProfile
import com.kirinsgate.android.xposed.HookGuardrails
import com.kirinsgate.android.xposed.StealthConfigReader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

class StealthConfigTest {

    @Test
    fun parseFromFlatSharedPrefsMapMatchesGoDaemonSchema() {
        val rawMap = mapOf<String, Any?>(
            StealthPrefsStore.KEY_COUNTRY to "lv",
            StealthPrefsStore.KEY_TIMEZONE to "Europe/Riga",
            StealthPrefsStore.KEY_LOCALE to "lv_LV",
            StealthPrefsStore.KEY_LAT to "56.949600",
            StealthPrefsStore.KEY_LON to "24.105200",
            StealthPrefsStore.KEY_MCC to "247",
            StealthPrefsStore.KEY_MNC to "01",
            StealthPrefsStore.KEY_OPERATOR_NAME to "LMT",
            StealthPrefsStore.KEY_UPDATED_AT to "2026-12-20T12:00:00Z",
            StealthPrefsStore.KEY_PROTECTED_PACKAGES to "com.anthropic.claude, com.google.android.gms, com.openai.chatgpt",
            StealthPrefsStore.KEY_FLAG_TELEPHONY to true,
            StealthPrefsStore.KEY_FLAG_WIFI to true,
            StealthPrefsStore.KEY_FLAG_LOCATION to true,
            StealthPrefsStore.KEY_FLAG_TIME_LOCALE to true,
            StealthPrefsStore.KEY_FLAG_NETWORK to false,
            StealthPrefsStore.KEY_FLAG_BLUETOOTH to true,
            StealthPrefsStore.KEY_FLAG_IDENTITY to true
        )

        val profile = StealthConfigReader.parseFromMap(rawMap)
        assertNotNull(profile)
        profile!!
        assertEquals("LV", profile.country)
        assertEquals("Europe/Riga", profile.timezone)
        assertEquals("lv_LV", profile.locale)
        assertEquals(56.9496, profile.lat, 1e-6)
        assertEquals(24.1052, profile.lon, 1e-6)
        assertEquals("247", profile.mcc)
        assertEquals("01", profile.mnc)
        assertEquals("LMT", profile.operatorName)
        assertTrue(profile.flags.telephony)
        assertFalse(profile.flags.network)
        assertTrue(profile.flags.identity)
        // GMS must be stripped even if somehow present in prefs.
        assertEquals(listOf("com.anthropic.claude", "com.openai.chatgpt"), profile.protectedPackages)
    }

    @Test
    fun parseFallsBackToProfileJsonAndCachesByInterval() {
        val expected = StealthProfile(
            country = "DE",
            timezone = "Europe/Berlin",
            locale = "de_DE",
            lat = 52.52,
            lon = 13.405,
            mcc = "262",
            mnc = "01",
            operatorName = "Telekom.de",
            flags = StealthFlags(identity = true),
            protectedPackages = listOf("com.openai.chatgpt", "system_server"),
            updatedAt = "2026-12-20T12:05:00Z"
        )
        var now = 1_000L
        var loads = 0
        val reader = StealthConfigReader(
            reloadIntervalMs = 3_000L,
            nowProvider = { now },
            rawLoader = {
                loads++
                mapOf(StealthPrefsStore.KEY_PROFILE_JSON to StealthPrefsStore.encodeProfileJson(expected))
            }
        )

        val first = reader.current()
        assertNotNull(first)
        assertEquals("DE", first!!.country)
        assertEquals(listOf("com.openai.chatgpt"), first.protectedPackages)
        assertEquals(1, loads)

        // Within cache window -> no reload
        now = 2_500L
        reader.current()
        assertEquals(1, loads)

        // Past cache window -> reloads
        now = 5_000L
        reader.current()
        assertEquals(2, loads)
    }

    @Test
    fun invalidOrEmptyPrefsReturnsNull() {
        assertNull(StealthConfigReader.parseFromMap(emptyMap()))
        assertNull(StealthConfigReader.parseFromMap(mapOf("country" to "INVALID")))
        assertNull(StealthConfigReader.parseFromJson("{}"))
    }

    @Test
    fun fallsBackToLoopbackSocketWhenXSharedPreferencesIsBlockedBySelinux() {
        var now = 1_000L
        var loopbackCalls = 0
        var activeJson = """
            {"country":"SG","timezone":"Asia/Singapore","locale":"en_SG","lat":1.3521,"lon":103.8198,"mcc":"525","mnc":"01","operator_name":"Singtel","flags":{"telephony":true,"wifi":true,"location":true,"time_locale":true,"network":true,"bluetooth":true,"identity":false},"protected_packages":["com.kirinsgate.probe"],"updated_at":"2026-12-20T13:50:00Z"}
        """.trimIndent()

        val reader = StealthConfigReader(
            reloadIntervalMs = 5_000L,
            nowProvider = { now },
            rawLoader = { null }, // simulates SELinux unlabeled denial on XSharedPreferences
            loopbackLoader = {
                loopbackCalls++
                activeJson
            }
        )

        val p1 = reader.current(forceReload = true)
        assertNotNull(p1)
        assertEquals("SG", p1!!.country)
        assertEquals(StealthConfigReader.SOURCE_LOOPBACK, reader.lastSource)
        assertEquals(1, loopbackCalls)

        // Within 5s TTL -> uses cache with 0 extra socket calls.
        now = 4_000L
        assertEquals("SG", reader.current()!!.country)
        assertEquals(1, loopbackCalls)

        // After 5s TTL -> triggers non-blocking background refresh and picks up LV.
        activeJson = """
            {"country":"LV","timezone":"Europe/Riga","locale":"lv_LV","lat":56.9496,"lon":24.1052,"mcc":"247","mnc":"01","operator_name":"LMT","flags":{"telephony":true,"wifi":true,"location":true,"time_locale":true,"network":true,"bluetooth":true,"identity":true},"protected_packages":["com.kirinsgate.probe"],"updated_at":"2026-12-20T13:55:00Z"}
        """.trimIndent()
        now = 7_000L
        reader.current() // returns cached immediately, spawns background refresh
        // Wait briefly for daemon background refresh thread to complete.
        val deadline = System.currentTimeMillis() + 1000L
        while (reader.current()!!.country != "LV" && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertEquals("LV", reader.current()!!.country)
        assertTrue(reader.current()!!.flags.identity)
        assertEquals(2, loopbackCalls)
    }

    @Test
    fun deterministicJitterIsBoundedAndStablePerPackage() {
        val (lat1, lon1) = HookGuardrails.deterministicJitter("com.openai.chatgpt", 56.9496, 24.1052, 0.008)
        val (lat2, lon2) = HookGuardrails.deterministicJitter("com.openai.chatgpt", 56.9496, 24.1052, 0.008)
        val (latOther, lonOther) = HookGuardrails.deterministicJitter("com.anthropic.claude", 56.9496, 24.1052, 0.008)

        assertEquals(lat1, lat2, 0.0)
        assertEquals(lon1, lon2, 0.0)
        assertTrue(abs(lat1 - 56.9496) <= 0.008 + 1e-6)
        assertTrue(abs(lon1 - 24.1052) <= 0.008 + 1e-6)
        assertTrue(lat1 != latOther || lon1 != lonOther)
    }
}
