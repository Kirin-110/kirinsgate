package com.kirinsgate.android.data

import com.kirinsgate.android.model.PanelCredentials
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class RootDiagnostic(
    val rootGranted: Boolean,
    val panelFound: Boolean,
    val detail: String
)

/**
 * Bridges to the Layer 1 root daemon's `panel.json` via `su -c cat /data/adb/kirinsgate/panel.json`.
 * Only the Control Panel APK uses RootBridge — hooked target apps NEVER touch `/data/adb/`.
 */
class RootBridge(
    private val panelPath: String = DEFAULT_PANEL_PATH,
    private val commandRunner: (Array<String>) -> Pair<Int, String> = ::execCommand
) {
    @Volatile
    private var cached: PanelCredentials? = null

    fun clearCache() {
        cached = null
    }

    fun readCredentials(forceRefresh: Boolean = false): Result<PanelCredentials> {
        if (!forceRefresh) {
            cached?.let { return Result.success(it) }
        }
        return runCatching {
            val (code, output) = commandRunner(arrayOf("su", "-c", "cat $panelPath"))
            if (code != 0 || output.isBlank()) {
                throw IllegalStateException(
                    if (output.isBlank()) "su failed (exit $code) or daemon not running"
                    else output.trim().take(200)
                )
            }
            val creds = parsePanelJson(output)
            cached = creds
            creds
        }
    }

    fun diagnose(): RootDiagnostic {
        val (idCode, idOut) = runCatching { commandRunner(arrayOf("su", "-c", "id")) }
            .getOrElse { return RootDiagnostic(false, false, it.message ?: "su unavailable") }
        val rootOK = idCode == 0 && idOut.contains("uid=0")
        if (!rootOK) {
            return RootDiagnostic(false, false, "Root access denied or Magisk/KSU su unavailable")
        }
        val credsResult = readCredentials(forceRefresh = true)
        return if (credsResult.isSuccess) {
            RootDiagnostic(true, true, "Root OK · Daemon panel.json loaded")
        } else {
            RootDiagnostic(
                rootGranted = true,
                panelFound = false,
                detail = "Root OK · Daemon panel.json unavailable (${credsResult.exceptionOrNull()?.message.orEmpty()})"
            )
        }
    }

    companion object {
        const val DEFAULT_PANEL_PATH = "/data/adb/kirinsgate/panel.json"

        fun parsePanelJson(raw: String): PanelCredentials {
            val obj = JSONObject(raw.trim())
            val url = obj.optString("url", "").trim().trimEnd('/')
            val token = obj.optString("token", "").trim()
            require(url.startsWith("http://127.0.0.1:") || url.startsWith("http://localhost:")) {
                "IPC URL must be strictly loopback (127.0.0.1)"
            }
            require(token.length >= 16) { "Invalid daemon token in panel.json" }
            return PanelCredentials(url = url, token = token)
        }

        private fun execCommand(cmd: Array<String>): Pair<Int, String> {
            val proc = ProcessBuilder(*cmd)
                .redirectErrorStream(true)
                .start()
            val out = StringBuilder()
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    if (out.isNotEmpty()) out.append('\n')
                    out.append(line)
                    line = reader.readLine()
                }
            }
            val finished = proc.waitFor(5, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return -1 to "command timed out"
            }
            return proc.exitValue() to out.toString()
        }
    }
}
