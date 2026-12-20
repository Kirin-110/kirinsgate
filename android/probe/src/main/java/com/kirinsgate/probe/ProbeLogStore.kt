package com.kirinsgate.probe

import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.time.format.DateTimeFormatter

/**
 * Thread-safe JSONL diagnostic log persisted inside the app's private storage
 * (`filesDir/probe-logs/probe.jsonl`) with automatic line and byte rotation.
 */
class ProbeLogStore(
    baseDir: File,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val maxBytes: Long = DEFAULT_MAX_BYTES
) {
    private val lock = Any()
    private val logDir = File(baseDir, "probe-logs")
    val logFile = File(logDir, "probe.jsonl")

    fun append(type: String, pid: Int, data: JSONObject, nowIso: String = nowUtcIso()): ProbeLogEntry {
        val obj = JSONObject()
            .put("ts", nowIso)
            .put("type", type)
            .put("pid", pid)
            .put("data", data)
        val line = obj.toString()

        synchronized(lock) {
            if (!logDir.exists()) {
                logDir.mkdirs()
            }
            logFile.appendText(line + "\n", Charsets.UTF_8)
            trimLocked()
        }
        return ProbeLogEntry(ts = nowIso, type = type, pid = pid, data = data, rawLine = line)
    }

    fun readAll(): List<ProbeLogEntry> = synchronized(lock) {
        if (!logFile.exists()) return emptyList()
        logFile.readLines(Charsets.UTF_8)
            .asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { parseLine(it) }
            .toList()
    }

    fun readTail(limit: Int): List<ProbeLogEntry> {
        val all = readAll()
        if (limit <= 0 || all.size <= limit) return all
        return all.subList(all.size - limit, all.size)
    }

    fun rawJsonl(): String = synchronized(lock) {
        if (!logFile.exists()) "" else logFile.readText(Charsets.UTF_8)
    }

    fun stats(): LogFileStats = synchronized(lock) {
        if (!logFile.exists()) {
            LogFileStats(entryCount = 0, fileBytes = 0L, path = logFile.absolutePath)
        } else {
            val lines = logFile.readLines(Charsets.UTF_8).count { it.isNotBlank() }
            LogFileStats(entryCount = lines, fileBytes = logFile.length(), path = logFile.absolutePath)
        }
    }

    fun clear() = synchronized(lock) {
        if (logFile.exists()) {
            logFile.delete()
        }
    }

    private fun trimLocked() {
        if (!logFile.exists()) return
        val lines = logFile.readLines(Charsets.UTF_8).filter { it.isNotBlank() }
        var kept = if (lines.size > maxEntries) {
            lines.subList(lines.size - maxEntries, lines.size)
        } else {
            lines
        }
        var totalBytes = kept.sumOf { it.toByteArray(Charsets.UTF_8).size.toLong() + 1L }
        if (totalBytes > maxBytes && kept.size > 1) {
            val trimmed = ArrayDeque(kept)
            while (totalBytes > maxBytes && trimmed.size > 1) {
                val removed = trimmed.removeFirst()
                totalBytes -= (removed.toByteArray(Charsets.UTF_8).size.toLong() + 1L)
            }
            kept = trimmed.toList()
        }
        if (kept.size != lines.size) {
            val tmp = File(logDir, "probe.jsonl.tmp")
            tmp.writeText(kept.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
            if (!tmp.renameTo(logFile)) {
                logFile.writeText(kept.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 2000
        const val DEFAULT_MAX_BYTES = 2L * 1024L * 1024L

        fun nowUtcIso(): String = DateTimeFormatter.ISO_INSTANT.format(Instant.now())

        fun parseLine(line: String): ProbeLogEntry? = runCatching {
            val obj = JSONObject(line)
            ProbeLogEntry(
                ts = obj.optString("ts", ""),
                type = obj.optString("type", "unknown"),
                pid = obj.optInt("pid", 0),
                data = obj.optJSONObject("data") ?: JSONObject(),
                rawLine = line
            )
        }.getOrNull()
    }
}
