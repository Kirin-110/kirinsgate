package com.kirinsgate.android.xposed

import android.os.Build
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

data class HookFailureEvent(
    val packageName: String,
    val hook: String,
    val sdkInt: Int,
    val error: String,
    val severity: String = "warn"
)

/**
 * Android 16/17 ART resilience wrapper:
 * Every LSPosed hook installation and callback is wrapped in [safeHook] so API changes
 * (`NoSuchMethodError`, `NoSuchFieldError`, etc.) NEVER crash a protected app.
 *
 * Failures are deduplicated per `(packageName, hook)` and reported asynchronously to
 * the local root daemon's unauthenticated, rate-limited `POST http://127.0.0.1:47835/api/hook-event`
 * endpoint — preserving strict SELinux isolation (hooked apps never touch `/data/adb/`).
 */
object HookTelemetry {
    const val DEFAULT_HOOK_EVENT_URL = "http://127.0.0.1:47835/api/hook-event"

    private val reported = ConcurrentHashMap<String, Boolean>()
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "kg-hook-telemetry").apply { isDaemon = true }
    }

    @Volatile
    var reporter: (HookFailureEvent) -> Unit = ::postToLocalDaemon

    @Volatile
    var sdkIntProvider: () -> Int = {
        runCatching { Build.VERSION.SDK_INT }.getOrDefault(0)
    }

    fun resetForTest() {
        reported.clear()
        reporter = ::postToLocalDaemon
        sdkIntProvider = { runCatching { Build.VERSION.SDK_INT }.getOrDefault(0) }
    }

    /**
     * Executes [block] inside `runCatching`, catching all [Throwable] (including JVM LinkageError /
     * NoSuchMethodError on Android 17). On failure, reports once per `(packageName, hookName)`
     * and returns `false` without rethrowing.
     */
    fun safeHook(
        packageName: String,
        group: String,
        hookName: String,
        block: () -> Unit
    ): Boolean {
        return try {
            block()
            true
        } catch (t: Throwable) {
            reportFailure(
                packageName = packageName,
                hook = "$group.$hookName",
                error = "${t.javaClass.simpleName}: ${t.message.orEmpty()}".trimEnd(':', ' ')
            )
            false
        }
    }

    fun reportFailure(
        packageName: String,
        hook: String,
        error: String,
        severity: String = "warn"
    ): Boolean {
        val pkg = packageName.trim()
        val hk = hook.trim()
        if (pkg.isEmpty() || hk.isEmpty()) return false
        val dedupKey = "$pkg|$hk"
        if (reported.putIfAbsent(dedupKey, true) != null) {
            return false
        }
        val event = HookFailureEvent(
            packageName = pkg,
            hook = hk,
            sdkInt = sdkIntProvider(),
            error = error.take(200),
            severity = if (severity.equals("critical", ignoreCase = true)) "critical" else "warn"
        )
        runCatching { reporter(event) }
        return true
    }

    fun encodeEventJson(event: HookFailureEvent): String = JSONObject()
        .put("package", event.packageName)
        .put("hook", event.hook)
        .put("sdk_int", event.sdkInt)
        .put("error", event.error)
        .put("severity", event.severity)
        .toString()

    private fun postToLocalDaemon(event: HookFailureEvent) {
        executor.execute {
            runCatching {
                val payload = encodeEventJson(event).toByteArray(Charsets.UTF_8)
                val conn = (URL(DEFAULT_HOOK_EVENT_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 1500
                    readTimeout = 1500
                    doOutput = true
                    useCaches = false
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
                try {
                    conn.outputStream.use { it.write(payload) }
                    conn.responseCode
                } finally {
                    conn.disconnect()
                }
            }
        }
    }
}
