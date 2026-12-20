package com.kirinsgate.probe

import android.app.Application
import android.os.Build
import android.os.Process
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.Locale

enum class ProbeLang { RU, EN }

data class ProbeUiState(
    val lang: ProbeLang = if (Locale.getDefault().language.equals("ru", ignoreCase = true)) ProbeLang.RU else ProbeLang.EN,
    val pid: Int = Process.myPid(),
    val tickerEnabled: Boolean = true,
    val autoPingEnabled: Boolean = false,
    val tickSeq: Long = 0L,
    val freezeGapCount: Int = 0,
    val lastGapMs: Long = 0L,
    val busy: Boolean = false,
    val bleBusy: Boolean = false,
    val latestSnapshot: ProbeSnapshot? = null,
    val latestNetwork: NetworkProbeResult? = null,
    val latestBle: BleProbeResult? = null,
    val logStats: LogFileStats = LogFileStats(0, 0L, ""),
    val recentEntries: List<ProbeLogEntry> = emptyList(),
    val snackbar: String? = null
)

class ProbeViewModel(application: Application) : AndroidViewModel(application) {

    val logStore = ProbeLogStore(application.filesDir)

    private val _ui = MutableStateFlow(ProbeUiState())
    val ui: StateFlow<ProbeUiState> = _ui.asStateFlow()

    private val freezeMonitor: FreezeMonitor = FreezeMonitor(
        scope = viewModelScope,
        logStore = logStore,
        onTick = { tick ->
            _ui.update { it.copy(tickSeq = tick.seq) }
        },
        onGapDetected = { tick, _ ->
            _ui.update {
                it.copy(
                    freezeGapCount = it.freezeGapCount + 1,
                    lastGapMs = tick.gapMs
                )
            }
            refreshLogs()
        },
        onAutoPingResult = { netRes, _ ->
            _ui.update { it.copy(latestNetwork = netRes) }
            refreshLogs()
        }
    )

    init {
        recordProcessStart()
        freezeMonitor.setTickerEnabled(true)
        refreshLogs()
    }

    private fun recordProcessStart() {
        val payload = JSONObject()
            .put("version", BuildConfig.VERSION_NAME)
            .put("sdk_int", Build.VERSION.SDK_INT)
            .put("release", Build.VERSION.RELEASE)
            .put("model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
        logStore.append("process_started", Process.myPid(), payload)
    }

    fun toggleLang() {
        _ui.update { it.copy(lang = if (it.lang == ProbeLang.RU) ProbeLang.EN else ProbeLang.RU) }
    }

    fun consumeSnackbar() {
        _ui.update { it.copy(snackbar = null) }
    }

    fun notifyMessage(msg: String) {
        _ui.update { it.copy(snackbar = msg) }
    }

    fun setTickerEnabled(enabled: Boolean) {
        _ui.update { it.copy(tickerEnabled = enabled) }
        freezeMonitor.setTickerEnabled(enabled)
    }

    fun setAutoPingEnabled(enabled: Boolean) {
        _ui.update { it.copy(autoPingEnabled = enabled) }
        freezeMonitor.setAutoPingEnabled(enabled)
    }

    fun runFullTest() {
        if (_ui.value.busy) return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            val ctx = getApplication<Application>()
            val net = withContext(Dispatchers.IO) { ProbeCollectors.collectNetwork() }
            val tel = withContext(Dispatchers.IO) { ProbeCollectors.collectTelephony(ctx) }
            val wifi = withContext(Dispatchers.IO) { ProbeCollectors.collectWifi(ctx) }
            val loc = withContext(Dispatchers.IO) { ProbeCollectors.collectLocation(ctx) }
            val tl = withContext(Dispatchers.IO) { ProbeCollectors.collectTimeLocale(ctx) }
            val wv = ProbeCollectors.collectWebViewJs(ctx)
            val ni = withContext(Dispatchers.IO) { ProbeCollectors.collectNetworkInterfaces(ctx) }
            val id = withContext(Dispatchers.IO) { ProbeCollectors.collectIdentity(ctx) }
            val ble = _ui.value.latestBle ?: BleProbeResult()

            val snap = ProbeSnapshot(
                timestampIso = ProbeLogStore.nowUtcIso(),
                network = net,
                telephony = tel,
                wifi = wifi,
                location = loc,
                timeLocale = tl,
                webView = wv,
                networkIface = ni,
                ble = ble,
                identity = id
            )
            withContext(Dispatchers.IO) {
                logStore.append("sensor_snapshot", Process.myPid(), snap.toJson())
                logStore.append("webview_check", Process.myPid(), wv.toJson())
            }
            _ui.update {
                it.copy(
                    busy = false,
                    latestSnapshot = snap,
                    latestNetwork = net
                )
            }
            refreshLogs()
        }
    }

    fun runNetworkPing() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            val net = withContext(Dispatchers.IO) {
                val r = ProbeCollectors.collectNetwork()
                logStore.append("network_probe", Process.myPid(), r.toJson())
                r
            }
            _ui.update {
                it.copy(
                    busy = false,
                    latestNetwork = net,
                    latestSnapshot = it.latestSnapshot?.copy(network = net)
                )
            }
            refreshLogs()
        }
    }

    fun runBleTest() {
        if (_ui.value.bleBusy) return
        viewModelScope.launch {
            _ui.update { it.copy(bleBusy = true) }
            val ctx = getApplication<Application>()
            val ble = withContext(Dispatchers.IO) {
                val r = ProbeCollectors.collectBleScan(ctx, durationMs = 2000L)
                logStore.append("ble_check", Process.myPid(), r.toJson())
                r
            }
            _ui.update {
                it.copy(
                    bleBusy = false,
                    latestBle = ble,
                    latestSnapshot = it.latestSnapshot?.copy(ble = ble)
                )
            }
            refreshLogs()
        }
    }

    fun clearLogs() {
        viewModelScope.launch(Dispatchers.IO) {
            logStore.clear()
            recordProcessStart()
            _ui.update { it.copy(freezeGapCount = 0, lastGapMs = 0L) }
            refreshLogs()
        }
    }

    fun buildMarkdownReport(): String {
        val entries = logStore.readAll()
        val header = DeviceHeader(
            probeVersion = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
            androidRelease = Build.VERSION.RELEASE ?: "unknown",
            sdkInt = Build.VERSION.SDK_INT,
            model = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
            currentPid = Process.myPid()
        )
        return ReportFormatter.formatMarkdown(header, _ui.value.latestSnapshot, entries)
    }

    fun readRawJsonl(): String = logStore.rawJsonl()

    private fun refreshLogs() {
        viewModelScope.launch(Dispatchers.IO) {
            val stats = logStore.stats()
            val all = logStore.readAll()
            val gaps = all.count { it.type == "freeze_gap_detected" }
            val tail = all.takeLast(20).asReversed()
            _ui.update {
                it.copy(
                    logStats = stats,
                    freezeGapCount = gaps,
                    recentEntries = tail
                )
            }
        }
    }

    override fun onCleared() {
        freezeMonitor.stopAll()
        super.onCleared()
    }
}
