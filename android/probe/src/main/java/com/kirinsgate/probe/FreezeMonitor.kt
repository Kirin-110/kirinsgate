package com.kirinsgate.probe

import android.os.Process
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject

data class FreezeTickResult(
    val seq: Long,
    val wallMs: Long,
    val elapsedMs: Long,
    val gapMs: Long,
    val gapDetected: Boolean
)

/**
 * Pure monotonic clock gap detector (100% JVM unit-testable).
 * A gap > [gapThresholdMs] between 1s ticks proves that the process was frozen by `SIGSTOP`
 * (or deeply suspended) and subsequently resumed via `SIGCONT`.
 */
class FreezeGapDetector(
    private val gapThresholdMs: Long = DEFAULT_GAP_THRESHOLD_MS
) {
    private var seq: Long = 0L
    private var lastElapsedMs: Long = -1L

    fun reset() {
        seq = 0L
        lastElapsedMs = -1L
    }

    fun onTick(wallMs: Long, elapsedMs: Long): FreezeTickResult {
        seq++
        val gap = if (lastElapsedMs >= 0L) (elapsedMs - lastElapsedMs).coerceAtLeast(0L) else 0L
        val detected = lastElapsedMs >= 0L && gap > gapThresholdMs
        lastElapsedMs = elapsedMs
        return FreezeTickResult(
            seq = seq,
            wallMs = wallMs,
            elapsedMs = elapsedMs,
            gapMs = gap,
            gapDetected = detected
        )
    }

    companion object {
        const val DEFAULT_GAP_THRESHOLD_MS = 2500L
    }
}

/**
 * Runs a 1-second freeze-gap ticker and an optional 5-second automatic IP ping loop
 * to verify Layer 1 `SIGSTOP`/`SIGCONT` freezing and per-UID `iptables DROP`.
 */
class FreezeMonitor(
    private val scope: CoroutineScope,
    private val logStore: ProbeLogStore,
    private val onTick: (FreezeTickResult) -> Unit,
    private val onGapDetected: (FreezeTickResult, ProbeLogEntry) -> Unit,
    private val onAutoPingResult: (NetworkProbeResult, ProbeLogEntry) -> Unit
) {
    private val detector = FreezeGapDetector()
    private var tickerJob: Job? = null
    private var autoPingJob: Job? = null

    fun setTickerEnabled(enabled: Boolean) {
        if (enabled) {
            if (tickerJob?.isActive == true) return
            detector.reset()
            tickerJob = scope.launch(Dispatchers.Default) {
                while (isActive) {
                    val res = detector.onTick(
                        wallMs = System.currentTimeMillis(),
                        elapsedMs = SystemClock.elapsedRealtime()
                    )
                    onTick(res)
                    if (res.gapDetected) {
                        val payload = JSONObject()
                            .put("seq", res.seq)
                            .put("gap_ms", res.gapMs)
                            .put("wall_ms", res.wallMs)
                            .put("elapsed_ms", res.elapsedMs)
                        val entry = logStore.append("freeze_gap_detected", Process.myPid(), payload)
                        onGapDetected(res, entry)
                    }
                    delay(1000L)
                }
            }
        } else {
            tickerJob?.cancel()
            tickerJob = null
        }
    }

    fun setAutoPingEnabled(enabled: Boolean, intervalMs: Long = 5000L) {
        if (enabled) {
            if (autoPingJob?.isActive == true) return
            autoPingJob = scope.launch(Dispatchers.IO) {
                while (isActive) {
                    val res = ProbeCollectors.collectNetwork()
                    val entry = logStore.append("network_probe", Process.myPid(), res.toJson())
                    onAutoPingResult(res, entry)
                    delay(intervalMs)
                }
            }
        } else {
            autoPingJob?.cancel()
            autoPingJob = null
        }
    }

    fun stopAll() {
        tickerJob?.cancel()
        tickerJob = null
        autoPingJob?.cancel()
        autoPingJob = null
    }
}
