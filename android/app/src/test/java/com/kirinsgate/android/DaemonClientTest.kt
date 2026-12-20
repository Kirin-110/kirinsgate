package com.kirinsgate.android

import com.kirinsgate.android.data.DaemonClient
import com.kirinsgate.android.data.HttpTransport
import com.kirinsgate.android.data.RootBridge
import com.kirinsgate.android.model.PanelCredentials
import com.kirinsgate.android.model.StealthFlags
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DaemonClientTest {

    private class MockTransport(
        private val handler: (method: String, url: String, token: String?, body: String?) -> Pair<Int, String>
    ) : HttpTransport {
        val calls = mutableListOf<Triple<String, String, String?>>()
        override fun request(
            method: String,
            url: String,
            token: String?,
            body: String?,
            timeoutMs: Int
        ): Pair<Int, String> {
            calls.add(Triple(method, url, body))
            return handler(method, url, token, body)
        }
    }

    @Test
    fun parsesStateJsonAndVerifiesNoTokenLeakage() {
        val stateJson = """
        {
          "os": "android",
          "version": "0.2.0",
          "status": "ok",
          "reason": "",
          "grace_left": 0,
          "paused": false,
          "paused_until": "",
          "offline": false,
          "checking": false,
          "allowed_now": true,
          "ip": "91.197.3.10",
          "country": "LV",
          "ip6": "",
          "country6": "",
          "dns": "1.1.1.1",
          "dns_country": "US",
          "dns_leak": false,
          "network": "",
          "allow": {"ips": [], "countries": ["LV"]},
          "apps": ["claude", "com.openai.chatgpt"],
          "packages": [
            {"package": "com.anthropic.claude", "uid": 10201, "installed": true, "running": true, "status": "ok", "blocked_v4": false, "blocked_v6": false}
          ],
          "firewall": {"blocked_v4_uids": [10201], "blocked_v6_uids": [10201, 10202]},
          "stealth_profile": {
            "country": "LV",
            "timezone": "Europe/Riga",
            "locale": "lv_LV",
            "lat": 56.951,
            "lon": 24.101,
            "mcc": "247",
            "mnc": "01",
            "operator_name": "LMT",
            "flags": {"telephony": true, "wifi": true, "location": true, "time_locale": true, "network": true, "bluetooth": true, "identity": false},
            "protected_packages": ["com.anthropic.claude"],
            "updated_at": "2026-12-20T12:00:00Z"
          },
          "stealth_flags": {"telephony": true, "wifi": true, "location": true, "time_locale": true, "network": true, "bluetooth": true, "identity": false},
          "settings": {
            "dns_check": "warn",
            "dns_blocked_countries": ["RU", "BY"],
            "home_country": "RU",
            "check_ipv6": true,
            "telemetry": true,
            "canary": true
          },
          "infra": {
            "config": {"domain": ""},
            "telemetry_token_set": true,
            "effective_cloud": "",
            "effective_dns": "whoami.akamai.net"
          },
          "canary": {"enabled": true, "frozen": false},
          "stats": {
            "session": {"Freezes": 2, "Saves": 1, "Blocks": 0, "Killed": 0, "FrozenSeconds": 4.5},
            "total": {"freezes": 10, "saves": 8, "blocks": 2, "killed": 1, "frozen_seconds": 33.0}
          }
        }
        """.trimIndent()

        val transport = MockTransport { method, url, token, _ ->
            assertEquals("GET", method)
            assertEquals("http://127.0.0.1:47835/api/state", url)
            assertEquals("0123456789abcdef0123456789abcdef", token)
            200 to stateJson
        }
        val client = DaemonClient(transport)
        val creds = PanelCredentials("http://127.0.0.1:47835", "0123456789abcdef0123456789abcdef")

        val state = client.getState(creds).getOrThrow()
        assertEquals("android", state.os)
        assertEquals("ok", state.status)
        assertEquals("LV", state.country)
        assertEquals(1, state.packages.size)
        assertEquals(10201, state.packages[0].uid)
        assertEquals(listOf(10201), state.firewall.blockedV4Uids)
        assertEquals(listOf(10201, 10202), state.firewall.blockedV6Uids)
        assertNotNull(state.stealthProfile)
        assertEquals("Europe/Riga", state.stealthProfile!!.timezone)
        assertTrue(state.infra.telemetryTokenSet)
        assertEquals(10, state.totalCounters.freezes)
        assertEquals(8, state.totalCounters.saves)
    }

    @Test
    fun serializesDoActionsAndParsesCalibrateDnsResponses() {
        val transport = MockTransport { _, _, _, body ->
            val obj = JSONObject(body!!)
            when (obj.getString("op")) {
                "calibrate_dns" -> 200 to """{"ok":true,"home_country":"RU","dns_country":"DE","dns_check":"warn","dns_blocked_countries":["RU","DE"],"ipv6_detected":true}"""
                else -> 200 to """{"ok":true}"""
            }
        }
        val client = DaemonClient(transport)
        val creds = PanelCredentials("http://127.0.0.1:47835", "0123456789abcdef0123456789abcdef")

        assertTrue(client.pause(creds, 15).getOrThrow().ok)
        assertTrue(client.togglePackage(creds, "com.openai.chatgpt").getOrThrow().ok)
        assertTrue(client.setStealthFlags(creds, StealthFlags(identity = true)).getOrThrow().ok)
        val cal = client.calibrateDns(creds).getOrThrow()
        assertTrue(cal.ok)
        assertFalse(cal.vpnStillOn)
        assertEquals("RU", cal.homeCountry)
        assertEquals("DE", cal.dnsCountry)
        assertTrue(cal.ipv6Detected)

        val vpnStillOn = DaemonClient.parseCalibrateResult(
            """{"ok":false,"vpn_still_on":true,"detected_country":"LV","message":"VPN still appears to be on"}"""
        )
        assertFalse(vpnStillOn.ok)
        assertTrue(vpnStillOn.vpnStillOn)
        assertEquals("LV", vpnStillOn.detectedCountry)

        // Verify exact payload structure
        val pausePayload = JSONObject(transport.calls[0].third!!)
        assertEquals("pause", pausePayload.getString("op"))
        assertEquals(15, pausePayload.getInt("minutes"))
        assertFalse(transport.calls[0].third!!.contains(creds.token))
    }

    @Test
    fun rootBridgeRejectsNonLoopbackPanelJson() {
        val valid = RootBridge.parsePanelJson("""{"url":"http://127.0.0.1:47835","token":"0123456789abcdef0123456789abcdef"}""")
        assertEquals("http://127.0.0.1:47835", valid.url)

        val badResult = runCatching {
            RootBridge.parsePanelJson("""{"url":"http://192.168.1.5:47835","token":"0123456789abcdef0123456789abcdef"}""")
        }
        assertTrue(badResult.isFailure)
    }
}
