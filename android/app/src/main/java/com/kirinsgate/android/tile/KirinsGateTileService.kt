package com.kirinsgate.android.tile

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.kirinsgate.android.MainActivity
import com.kirinsgate.android.data.DaemonClient
import com.kirinsgate.android.data.RootBridge
import com.kirinsgate.android.data.StealthPrefsStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.Locale

/**
 * Quick Settings Tile showing live Kirins;Gate status and toggling Pause 15m <-> Resume on click.
 * Opens the Control Panel if the root daemon is unreachable.
 */
class KirinsGateTileService : TileService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val rootBridge = RootBridge()
    private val client = DaemonClient()

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        scope.launch {
            val creds = rootBridge.readCredentials().getOrNull()
            if (creds == null) {
                openApp()
                updateTileUi(
                    state = Tile.STATE_INACTIVE,
                    subtitle = if (isRu()) "Демон не запущен" else "Daemon offline"
                )
                return@launch
            }
            val current = client.getState(creds).getOrElse {
                rootBridge.clearCache()
                val retry = rootBridge.readCredentials(forceRefresh = true).getOrNull()
                if (retry != null) client.getState(retry).getOrNull() else null
            }
            if (current == null) {
                openApp()
                updateTileUi(
                    state = Tile.STATE_INACTIVE,
                    subtitle = if (isRu()) "Нет связи" else "Offline"
                )
                return@launch
            }

            if (current.paused) {
                client.unpause(creds)
            } else {
                client.pause(creds, 15)
            }
            refreshTile()
        }
    }

    private fun refreshTile() {
        scope.launch {
            val creds = rootBridge.readCredentials().getOrNull()
            if (creds == null) {
                updateTileUi(
                    state = Tile.STATE_INACTIVE,
                    subtitle = if (isRu()) "Демон не запущен" else "Daemon offline"
                )
                return@launch
            }
            val state = client.getState(creds).getOrElse {
                rootBridge.clearCache()
                val fresh = rootBridge.readCredentials(forceRefresh = true).getOrNull()
                if (fresh != null) client.getState(fresh).getOrNull() else null
            }
            if (state == null) {
                updateTileUi(
                    state = Tile.STATE_INACTIVE,
                    subtitle = if (isRu()) "Демон не отвечает" else "Unreachable"
                )
                return@launch
            }

            state.stealthProfile?.let { StealthPrefsStore.writeProfile(applicationContext, it) }

            val (tileState, subtitle) = when {
                state.paused -> Tile.STATE_INACTIVE to (if (isRu()) "Пауза" else "Paused")
                state.status == "ok" -> {
                    val cc = state.country.ifBlank { "OK" }
                    Tile.STATE_ACTIVE to (if (isRu()) "Активно · $cc" else "Active · $cc")
                }
                state.status == "frozen" -> Tile.STATE_ACTIVE to (if (isRu()) "Заморожено" else "Frozen")
                state.status == "blocked" -> Tile.STATE_ACTIVE to (if (isRu()) "Заблокировано" else "Blocked")
                else -> Tile.STATE_INACTIVE to (if (isRu()) "Проверка…" else "Checking…")
            }
            updateTileUi(tileState, subtitle)
        }
    }

    private fun updateTileUi(state: Int, subtitle: String) {
        val tile = qsTile ?: return
        tile.label = "Kirins;Gate"
        tile.subtitle = subtitle
        tile.state = state
        runCatching { tile.updateTile() }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            runCatching { startActivityAndCollapse(pi) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { startActivityAndCollapse(intent) }
        }
    }

    private fun isRu(): Boolean = Locale.getDefault().language.equals("ru", ignoreCase = true)

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
