package com.kirinsgate.android.xposed

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Minimal HTTP/1.0 loopback client built directly on raw [java.net.Socket].
 *
 * Why raw Socket instead of HttpURLConnection:
 * 1. Bypasses Android's `NetworkSecurityPolicy` (`usesCleartextTraffic=false`) enforced
 *    by protected apps (ChatGPT, Claude, browsers) for `127.0.0.1`.
 * 2. Completely independent of SELinux file labels (`u:object_r:unlabeled:s0`) that can
 *    block `XSharedPreferences` on Android 16 + Zygisk Next + LSPosed setups.
 */
object LoopbackHttp {
    const val DEFAULT_HOST = "127.0.0.1"
    const val DEFAULT_PORT = 47835
    const val DEFAULT_TIMEOUT_MS = 400
    private const val MAX_RESPONSE_BYTES = 128 * 1024

    fun get(
        host: String = DEFAULT_HOST,
        port: Int = DEFAULT_PORT,
        path: String = "/api/stealth-profile",
        timeoutMs: Int = DEFAULT_TIMEOUT_MS
    ): String? {
        val req = buildString {
            append("GET ").append(path).append(" HTTP/1.0\r\n")
            append("Host: ").append(host).append(':').append(port).append("\r\n")
            append("Connection: close\r\n")
            append("\r\n")
        }
        val (status, body) = executeRaw(host, port, req.toByteArray(Charsets.UTF_8), timeoutMs) ?: return null
        return if (status in 200..299) body else null
    }

    /**
     * Runs [get] on a short-lived daemon thread and awaits up to `timeoutMs + 50ms`,
     * preventing `android.os.NetworkOnMainThreadException` when called from `handleLoadPackage`
     * or an app's UI thread.
     */
    fun getOffMainThread(
        host: String = DEFAULT_HOST,
        port: Int = DEFAULT_PORT,
        path: String = "/api/stealth-profile",
        timeoutMs: Int = DEFAULT_TIMEOUT_MS
    ): String? {
        val resultRef = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)
        val t = Thread({
            try {
                resultRef.set(get(host, port, path, timeoutMs))
            } catch (_: Throwable) {
                resultRef.set(null)
            } finally {
                latch.countDown()
            }
        }, "kg-loopback-get").apply {
            isDaemon = true
        }
        t.start()
        runCatching {
            latch.await((timeoutMs + 50).toLong(), TimeUnit.MILLISECONDS)
        }
        return resultRef.get()
    }

    fun postJson(
        host: String = DEFAULT_HOST,
        port: Int = DEFAULT_PORT,
        path: String = "/api/hook-event",
        jsonBody: String,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS
    ): Boolean {
        val bodyBytes = jsonBody.toByteArray(Charsets.UTF_8)
        val header = buildString {
            append("POST ").append(path).append(" HTTP/1.0\r\n")
            append("Host: ").append(host).append(':').append(port).append("\r\n")
            append("Content-Type: application/json; charset=utf-8\r\n")
            append("Content-Length: ").append(bodyBytes.size).append("\r\n")
            append("Connection: close\r\n")
            append("\r\n")
        }.toByteArray(Charsets.UTF_8)

        val payload = ByteArray(header.size + bodyBytes.size)
        System.arraycopy(header, 0, payload, 0, header.size)
        System.arraycopy(bodyBytes, 0, payload, header.size, bodyBytes.size)

        val (status, _) = executeRaw(host, port, payload, timeoutMs) ?: return false
        return status in 200..299
    }

    private fun executeRaw(
        host: String,
        port: Int,
        requestBytes: ByteArray,
        timeoutMs: Int
    ): Pair<Int, String>? = runCatching {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(host, port), timeoutMs)
            sock.soTimeout = timeoutMs
            val out = sock.getOutputStream()
            out.write(requestBytes)
            out.flush()

            val inp = sock.getInputStream()
            val buf = ByteArrayOutputStream()
            val chunk = ByteArray(4096)
            var total = 0
            while (total < MAX_RESPONSE_BYTES) {
                val n = inp.read(chunk)
                if (n <= 0) break
                val take = minOf(n, MAX_RESPONSE_BYTES - total)
                buf.write(chunk, 0, take)
                total += take
            }
            parseHttpResponse(buf.toString(Charsets.UTF_8.name()))
        }
    }.getOrNull()

    internal fun parseHttpResponse(raw: String): Pair<Int, String>? {
        if (raw.isEmpty()) return null
        val crlfIdx = raw.indexOf("\r\n\r\n")
        val sepIdx: Int
        val sepLen: Int
        if (crlfIdx >= 0) {
            sepIdx = crlfIdx
            sepLen = 4
        } else {
            val lfIdx = raw.indexOf("\n\n")
            if (lfIdx < 0) return null
            sepIdx = lfIdx
            sepLen = 2
        }
        val headerBlock = raw.substring(0, sepIdx)
        val body = raw.substring(sepIdx + sepLen)
        val firstLine = headerBlock.lineSequence().firstOrNull()?.trim().orEmpty()
        val parts = firstLine.split(' ')
        if (parts.size < 2 || !parts[0].startsWith("HTTP/", ignoreCase = true)) {
            return null
        }
        val code = parts[1].toIntOrNull() ?: return null
        return code to body
    }
}
