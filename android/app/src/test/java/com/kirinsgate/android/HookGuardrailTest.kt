package com.kirinsgate.android

import com.kirinsgate.android.model.StealthProfile
import com.kirinsgate.android.xposed.HookFailureEvent
import com.kirinsgate.android.xposed.HookGuardrails
import com.kirinsgate.android.xposed.HookTelemetry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HookGuardrailTest {

    @After
    fun tearDown() {
        HookTelemetry.resetForTest()
    }

    @Test
    fun systemAndGmsPackagesAreAlwaysBlocked() {
        val forbidden = listOf(
            "android",
            "system",
            "system_server",
            "com.android.systemui",
            "com.google.android.gms",
            "com.google.android.gms:persistent",
            "com.google.android.gsf",
            "com.android.vending",
            "com.android.phone",
            ""
        )
        val profile = StealthProfile(
            country = "LV",
            timezone = "Europe/Riga",
            locale = "lv_LV",
            protectedPackages = listOf("com.anthropic.claude", "com.google.android.gms")
        )
        for (pkg in forbidden) {
            assertTrue("expected $pkg to be blocked", HookGuardrails.isBlockedPackage(pkg))
            assertFalse("expected shouldHookPackage($pkg) == false", HookGuardrails.shouldHookPackage(pkg, profile))
        }
        assertFalse(HookGuardrails.shouldHookPackage("com.kirinsgate.android", profile))
        assertTrue(HookGuardrails.shouldHookPackage("com.anthropic.claude", profile))
        assertTrue(HookGuardrails.shouldHookPackage("com.anthropic.claude:push", profile))
        assertFalse(HookGuardrails.shouldHookPackage("com.unlisted.app", profile))
    }

    @Test
    fun safeHookCatchesNoSuchMethodErrorAndDeduplicatesReports() {
        val captured = mutableListOf<HookFailureEvent>()
        HookTelemetry.resetForTest()
        HookTelemetry.sdkIntProvider = { 37 }
        HookTelemetry.reporter = { captured.add(it) }

        val firstOk = HookTelemetry.safeHook("com.openai.chatgpt", "TelephonyHooks", "getSimCountryIso") {
            throw NoSuchMethodError("android.telephony.TelephonyManager.getSimCountryIso() changed in API 37")
        }
        assertFalse(firstOk)

        // Second identical failure must be deduplicated (still only 1 event reported).
        val secondOk = HookTelemetry.safeHook("com.openai.chatgpt", "TelephonyHooks", "getSimCountryIso") {
            throw NoSuchMethodError("repeat failure")
        }
        assertFalse(secondOk)

        // Different hook reports a second event.
        HookTelemetry.safeHook("com.openai.chatgpt", "LocationHooks", "getCurrentLocation") {
            throw NoSuchFieldError("missing field")
        }

        // Successful hook emits nothing.
        val goodOk = HookTelemetry.safeHook("com.openai.chatgpt", "WifiHooks", "getSSID") {
            // no-op
        }
        assertTrue(goodOk)

        assertEquals(2, captured.size)
        assertEquals("com.openai.chatgpt", captured[0].packageName)
        assertEquals("TelephonyHooks.getSimCountryIso", captured[0].hook)
        assertEquals(37, captured[0].sdkInt)
        assertTrue(captured[0].error.contains("NoSuchMethodError"))
        assertEquals("LocationHooks.getCurrentLocation", captured[1].hook)
    }

    @Test
    fun networkInterfaceAndIdentityHelpersBehaveSafely() {
        for (hidden in listOf("wlan0", "rmnet_data0", "ccmni1", "ccmni2", "tun0", "wg0", "ppp0", "ipsec0", "xfrm0")) {
            assertTrue("expected $hidden to be hidden", HookGuardrails.shouldHideNetworkInterface(hidden))
        }
        assertFalse(HookGuardrails.shouldHideNetworkInterface("lo"))

        val id1 = HookGuardrails.deterministicAndroidId("com.openai.chatgpt", "LV")
        val id2 = HookGuardrails.deterministicAndroidId("com.openai.chatgpt", "LV")
        val idOther = HookGuardrails.deterministicAndroidId("com.anthropic.claude", "LV")
        assertEquals(16, id1.length)
        assertEquals(id1, id2)
        assertNotEquals(id1, idOther)
    }

    @Test
    fun webViewTimezoneShimGeneratesValidJsWithCorrectOffsetSign() {
        // 2026-01-15T12:00:00Z (winter, no DST): Asia/Singapore = UTC+8 -> JS -480; America/New_York = UTC-5 -> JS +300
        val winterMs = 1_768_478_400_000L
        assertEquals(-480, HookGuardrails.jsTimezoneOffsetMinutes("Asia/Singapore", winterMs))
        assertEquals(300, HookGuardrails.jsTimezoneOffsetMinutes("America/New_York", winterMs))
        // 2026-07-15T12:00:00Z (summer DST): America/New_York = UTC-4 -> JS +240
        val summerMs = 1_784_116_800_000L
        assertEquals(240, HookGuardrails.jsTimezoneOffsetMinutes("America/New_York", summerMs))

        val shim = HookGuardrails.buildWebViewTimezoneShim("Asia/Singapore", -480)
        assertTrue(shim.startsWith(HookGuardrails.WEBVIEW_TZ_SHIM_MARKER))
        assertTrue(shim.contains("var t=\"Asia/Singapore\",o=-480;"))
        assertTrue(shim.contains("Intl.DateTimeFormat=PatchedDTF"))
        assertTrue(shim.contains("Date.prototype.getTimezoneOffset"))

        // Malicious characters must be stripped so JS string can never break out.
        val sanitized = HookGuardrails.buildWebViewTimezoneShim("Asia/Singapore\";alert(1);//", -480)
        assertFalse(sanitized.contains("alert(1)"))
        assertFalse(sanitized.contains(";\";"))
    }
}
