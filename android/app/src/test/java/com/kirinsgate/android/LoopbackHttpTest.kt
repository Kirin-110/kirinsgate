package com.kirinsgate.android

import com.kirinsgate.android.xposed.LoopbackHttp
import com.kirinsgate.android.xposed.StealthConfigReader
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class LoopbackHttpTest {

    @Test
    fun getStealthProfileViaRawSocketAndParsesGoSchema() {
        val profileJson = """
            {"country":"SG","timezone":"Asia/Singapore","locale":"en_SG","lat":1.3521,"lon":103.8198,"mcc":"525","mnc":"01","operator_name":"Singtel","flags":{"telephony":true,"wifi":true,"location":true,"time_locale":true,"network":true,"bluetooth":true,"identity":false},"protected_packages":["com.kirinsgate.probe","com.google.android.gms"],"updated_at":"2026-12-20T13:50:00Z"}
        """.trimIndent()

        val receivedReq = AtomicReference<String>("")
        val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val ready = CountDownLatch(1)

        val srvThread = Thread {
            ready.countDown()
            server.use { ss ->
                ss.accept().use { sock ->
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val reqLines = StringBuilder()
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        reqLines.append(line).append('\n')
                    }
                    receivedReq.set(reqLines.toString())

                    val bodyBytes = profileJson.toByteArray(Charsets.UTF_8)
                    val resp = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                    sock.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                    sock.getOutputStream().write(bodyBytes)
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }

        assertTrue(ready.await(2, TimeUnit.SECONDS))

        val body = LoopbackHttp.getOffMainThread(
            host = "127.0.0.1",
            port = port,
            path = "/api/stealth-profile",
            timeoutMs = 1000
        )
        srvThread.join(2000)

        assertNotNull(body)
        assertTrue(receivedReq.get().contains("GET /api/stealth-profile HTTP/1.0"))
        assertTrue(receivedReq.get().contains("Host: 127.0.0.1:$port"))

        val parsed = StealthConfigReader.parseFromJson(body!!)
        assertNotNull(parsed)
        parsed!!
        assertEquals("SG", parsed.country)
        assertEquals("Asia/Singapore", parsed.timezone)
        assertEquals("en_SG", parsed.locale)
        assertEquals("525", parsed.mcc)
        assertEquals("Singtel", parsed.operatorName)
        assertEquals(listOf("com.kirinsgate.probe"), parsed.protectedPackages)
    }

    @Test
    fun postHookEventViaRawSocketDeliversValidJsonBody() {
        val receivedBody = AtomicReference<String>("")
        val receivedHeader = AtomicReference<String>("")
        val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val ready = CountDownLatch(1)

        val srvThread = Thread {
            ready.countDown()
            server.use { ss ->
                ss.accept().use { sock ->
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    var contentLen = 0
                    val hdr = StringBuilder()
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        hdr.append(line).append('\n')
                        if (line.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLen = line.substringAfter(':').trim().toIntOrNull() ?: 0
                        }
                    }
                    receivedHeader.set(hdr.toString())
                    val buf = CharArray(contentLen)
                    var off = 0
                    while (off < contentLen) {
                        val n = reader.read(buf, off, contentLen - off)
                        if (n <= 0) break
                        off += n
                    }
                    receivedBody.set(String(buf, 0, off))

                    val resp = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":true}"
                    sock.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }

        assertTrue(ready.await(2, TimeUnit.SECONDS))

        val payload = JSONObject()
            .put("package", "com.kirinsgate.probe")
            .put("hook", "TelephonyHooks.getSimCountryIso")
            .put("sdk_int", 36)
            .put("error", "test error")
            .toString()

        val ok = LoopbackHttp.postJson(
            host = "127.0.0.1",
            port = port,
            path = "/api/hook-event",
            jsonBody = payload,
            timeoutMs = 1000
        )
        srvThread.join(2000)

        assertTrue(ok)
        assertTrue(receivedHeader.get().contains("POST /api/hook-event HTTP/1.0"))
        assertTrue(receivedHeader.get().contains("Host: 127.0.0.1:$port"))
        val decoded = JSONObject(receivedBody.get())
        assertEquals("com.kirinsgate.probe", decoded.getString("package"))
        assertEquals(36, decoded.getInt("sdk_int"))
    }

    @Test
    fun unreachablePortReturnsNullAndFalseQuicklyWithoutThrowing() {
        // Reserve and immediately close an ephemeral port so connect fails fast.
        val closedPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

        assertNull(LoopbackHttp.get("127.0.0.1", closedPort, "/api/stealth-profile", timeoutMs = 200))
        assertFalse(LoopbackHttp.postJson("127.0.0.1", closedPort, "/api/hook-event", "{}", timeoutMs = 200))
    }
}
