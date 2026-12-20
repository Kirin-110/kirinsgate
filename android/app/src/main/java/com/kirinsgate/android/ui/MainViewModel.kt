package com.kirinsgate.android.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.kirinsgate.android.data.DaemonClient
import com.kirinsgate.android.data.RootBridge
import com.kirinsgate.android.data.RootDiagnostic
import com.kirinsgate.android.data.StealthPrefsStore
import com.kirinsgate.android.model.CalibrateResult
import com.kirinsgate.android.model.DaemonState
import com.kirinsgate.android.model.PanelCredentials
import com.kirinsgate.android.model.StealthFlags
import com.kirinsgate.android.xposed.HookGuardrails
import com.kirinsgate.android.xposed.LSPosedStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val uid: Int
)

data class MainUiState(
    val lang: AppLang = I18n.defaultLang(),
    val connected: Boolean = false,
    val loading: Boolean = true,
    val daemonState: DaemonState? = null,
    val rootDiag: RootDiagnostic? = null,
    val lsposedActive: Boolean = false,
    val installedApps: List<InstalledAppItem> = emptyList(),
    val busyAction: Boolean = false,
    val calibrating: Boolean = false,
    val calibrateResult: CalibrateResult? = null,
    val message: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val rootBridge = RootBridge()
    private val client = DaemonClient()

    private val _uiState = MutableStateFlow(
        MainUiState(lsposedActive = runCatching { LSPosedStatus.isActive() }.getOrDefault(false))
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    init {
        loadInstalledApps()
        startPolling()
    }

    fun toggleLanguage() {
        _uiState.update {
            it.copy(lang = if (it.lang == AppLang.RU) AppLang.EN else AppLang.RU)
        }
    }

    fun consumeMessage() {
        _uiState.update { it.copy(message = null) }
    }

    fun refreshNow() {
        viewModelScope.launch {
            pollOnce(forceCredsRefresh = true)
        }
    }

    private fun startPolling() {
        viewModelScope.launch {
            while (isActive) {
                pollOnce(forceCredsRefresh = false)
                delay(2_500L)
            }
        }
    }

    private suspend fun pollOnce(forceCredsRefresh: Boolean) = withContext(Dispatchers.IO) {
        val credsResult = rootBridge.readCredentials(forceRefresh = forceCredsRefresh)
        val creds = credsResult.getOrNull()
        if (creds == null) {
            val diag = rootBridge.diagnose()
            _uiState.update {
                it.copy(
                    connected = false,
                    loading = false,
                    rootDiag = diag,
                    lsposedActive = runCatching { LSPosedStatus.isActive() }.getOrDefault(false)
                )
            }
            return@withContext
        }

        val stateResult = client.getState(creds).recoverCatching { err ->
            if (err is SecurityException) {
                rootBridge.clearCache()
                val refreshed = rootBridge.readCredentials(forceRefresh = true).getOrThrow()
                client.getState(refreshed).getOrThrow()
            } else {
                throw err
            }
        }

        stateResult.onSuccess { state ->
            // Keep APK's own SELinux-safe XSharedPreferences in sync with the daemon's profile.
            state.stealthProfile?.let { prof ->
                StealthPrefsStore.writeProfile(getApplication(), prof)
            } ?: StealthPrefsStore.writeFlagsOnly(getApplication(), state.stealthFlags)

            _uiState.update {
                it.copy(
                    connected = true,
                    loading = false,
                    daemonState = state,
                    rootDiag = null,
                    lsposedActive = runCatching { LSPosedStatus.isActive() }.getOrDefault(false)
                )
            }
        }.onFailure { err ->
            val diag = rootBridge.diagnose()
            _uiState.update {
                it.copy(
                    connected = false,
                    loading = false,
                    rootDiag = diag.copy(detail = err.message ?: diag.detail)
                )
            }
        }
    }

    private fun loadInstalledApps() {
        viewModelScope.launch(Dispatchers.IO) {
            val pm = getApplication<Application>().packageManager
            val apps = runCatching {
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .asSequence()
                    .filter { info ->
                        val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        val isUpdatedSystem = (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                        (!isSystem || isUpdatedSystem) &&
                            info.uid >= 10_000 &&
                            !HookGuardrails.isSelfPackage(info.packageName) &&
                            !HookGuardrails.isBlockedPackage(info.packageName)
                    }
                    .map { info ->
                        InstalledAppItem(
                            label = pm.getApplicationLabel(info)?.toString()?.trim().orEmpty()
                                .ifBlank { info.packageName },
                            packageName = info.packageName,
                            uid = info.uid
                        )
                    }
                    .sortedBy { it.label.lowercase() }
                    .toList()
            }.getOrDefault(emptyList())

            _uiState.update { it.copy(installedApps = apps) }
        }
    }

    private fun runDaemonAction(block: (PanelCredentials) -> Result<*>) {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(busyAction = true) }
            val creds = rootBridge.readCredentials().getOrNull()
            if (creds == null) {
                _uiState.update { it.copy(busyAction = false, message = "Daemon not connected") }
                return@launch
            }
            val result = block(creds)
            result.onFailure { err ->
                _uiState.update { it.copy(message = err.message ?: "Action failed") }
            }
            pollOnce(forceCredsRefresh = false)
            _uiState.update { it.copy(busyAction = false) }
        }
    }

    fun pause(minutes: Int) = runDaemonAction { client.pause(it, minutes) }
    fun unpause() = runDaemonAction { client.unpause(it) }
    fun checkNow() = runDaemonAction { client.checkNow(it) }
    fun allowCurrentIp() = runDaemonAction { client.allowCurrentIp(it) }
    fun allowCurrentCountry() = runDaemonAction { client.allowCurrentCountry(it) }
    fun togglePackage(pkgOrPreset: String) = runDaemonAction { client.togglePackage(it, pkgOrPreset) }
    fun setDnsCheck(mode: String) = runDaemonAction { client.setDnsCheck(it, mode) }
    fun setHomeCountry(cc: String) = runDaemonAction { client.setHomeCountry(it, cc.trim().uppercase()) }

    fun setDnsBlockedCountries(rawCsv: String) {
        val codes = rawCsv.split(',', ';', ' ', '\t', '\n')
            .map { it.trim().uppercase() }
            .filter { it.isNotEmpty() }
            .distinct()
        runDaemonAction { client.setDnsBlockedCountries(it, codes) }
    }

    fun resetDnsBlockedCountries() = runDaemonAction { client.resetDnsBlockedCountries(it) }

    fun updateStealthFlags(flags: StealthFlags) {
        // Optimistically update local XSharedPreferences immediately, then sync to daemon.
        val currentProfile = _uiState.value.daemonState?.stealthProfile
        if (currentProfile != null) {
            StealthPrefsStore.writeProfile(getApplication(), currentProfile.copy(flags = flags))
        } else {
            StealthPrefsStore.writeFlagsOnly(getApplication(), flags)
        }
        runDaemonAction { client.setStealthFlags(it, flags) }
    }

    fun runCalibrateDns() {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(calibrating = true, calibrateResult = null) }
            val creds = rootBridge.readCredentials().getOrNull()
            if (creds == null) {
                _uiState.update { it.copy(calibrating = false, message = "Daemon not connected") }
                return@launch
            }
            client.calibrateDns(creds)
                .onSuccess { res ->
                    _uiState.update { it.copy(calibrating = false, calibrateResult = res) }
                    pollOnce(forceCredsRefresh = false)
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            calibrating = false,
                            message = err.message ?: "Calibration failed"
                        )
                    }
                }
        }
    }
}
