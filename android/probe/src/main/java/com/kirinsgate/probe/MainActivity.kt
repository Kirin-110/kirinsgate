package com.kirinsgate.probe

import android.Manifest
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ProbeTheme {
                ProbeScreen()
            }
        }
    }
}

@Composable
private fun ProbeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val scheme = if (darkTheme) {
        darkColorScheme(
            primary = Color(0xFFF59E0B),
            onPrimary = Color(0xFF1F1300),
            background = Color(0xFF0B1120),
            surface = Color(0xFF111827),
            surfaceVariant = Color(0xFF1E293B)
        )
    } else {
        lightColorScheme(
            primary = Color(0xFFD97706),
            onPrimary = Color.White,
            background = Color(0xFFF8FAFC),
            surface = Color.White,
            surfaceVariant = Color(0xFFE2E8F0)
        )
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun ProbeScreen(vm: ProbeViewModel = viewModel()) {
    val ui by vm.ui.collectAsState()
    val ru = ui.lang == ProbeLang.RU
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHost = remember { SnackbarHostState() }

    LaunchedEffect(ui.snackbar) {
        ui.snackbar?.let { msg ->
            snackbarHost.showSnackbar(msg)
            vm.consumeSnackbar()
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val granted = results.values.count { it }
        vm.notifyMessage(
            if (ru) "Разрешений выдано: $granted / ${results.size}"
            else "Permissions granted: $granted / ${results.size}"
        )
    }

    val saveMarkdownLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/markdown")
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    val report = vm.buildMarkdownReport()
                    ctx.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(report.toByteArray(Charsets.UTF_8))
                    } ?: error("Cannot open output stream")
                }.isSuccess
            }
            vm.notifyMessage(
                if (ok) (if (ru) "Markdown-отчёт сохранён" else "Markdown report saved")
                else (if (ru) "Ошибка записи отчёта" else "Failed to write report")
            )
        }
    }

    val saveJsonlLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    val raw = vm.readRawJsonl()
                    ctx.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(raw.toByteArray(Charsets.UTF_8))
                    } ?: error("Cannot open output stream")
                }.isSuccess
            }
            vm.notifyMessage(
                if (ok) (if (ru) "JSONL-лог экспортирован" else "JSONL log exported")
                else (if (ru) "Ошибка экспорта JSONL" else "Failed to export JSONL")
            )
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Kirins;Gate Probe", fontWeight = FontWeight.Bold) },
                actions = {
                    TextButton(onClick = vm::toggleLang) {
                        Text(if (ru) "EN" else "RU")
                    }
                }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHost) }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // 1. Top Control Panel
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(onClick = vm::runFullTest, enabled = !ui.busy) {
                            Text(if (ru) "Полный тест" else "Full Test")
                        }
                        FilledTonalButton(onClick = vm::runNetworkPing, enabled = !ui.busy) {
                            Text(if (ru) "Пинг IP" else "Ping IP")
                        }
                        FilledTonalButton(onClick = vm::runBleTest, enabled = !ui.bleBusy) {
                            Text(if (ru) "BLE-тест" else "BLE Test")
                        }
                        OutlinedButton(onClick = {
                            permissionLauncher.launch(
                                arrayOf(
                                    Manifest.permission.ACCESS_FINE_LOCATION,
                                    Manifest.permission.ACCESS_COARSE_LOCATION,
                                    Manifest.permission.READ_PHONE_STATE,
                                    Manifest.permission.BLUETOOTH_SCAN
                                )
                            )
                        }) {
                            Text(if (ru) "Запросить разрешения" else "Request Permissions")
                        }
                    }

                    HorizontalDivider()

                    ToggleRow(
                        title = if (ru) "Тикер заморозки (1s) · seq=${ui.tickSeq}" else "Freeze Ticker (1s) · seq=${ui.tickSeq}",
                        checked = ui.tickerEnabled,
                        onCheckedChange = vm::setTickerEnabled
                    )
                    ToggleRow(
                        title = if (ru) "Авто-пинг IP (5s)" else "Auto-Ping IP (5s)",
                        checked = ui.autoPingEnabled,
                        onCheckedChange = vm::setAutoPingEnabled
                    )
                }
            }

            // 2. Log & Export Card
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (ru) "Журнал и экспорт отчёта" else "Logs & Report Export",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    val kb = String.format(Locale.US, "%.1f KB", ui.logStats.fileBytes / 1024.0)
                    Text(
                        text = if (ru) {
                            "Записей: ${ui.logStats.entryCount} · Размер: $kb · Freeze gaps: ${ui.freezeGapCount} · PID: ${ui.pid}"
                        } else {
                            "Entries: ${ui.logStats.entryCount} · Size: $kb · Freeze gaps: ${ui.freezeGapCount} · PID: ${ui.pid}"
                        },
                        style = MaterialTheme.typography.bodyMedium
                    )
                    if (ui.lastGapMs > 0L) {
                        Text(
                            text = if (ru) "Последняя заморозка SIGSTOP: ${ui.lastGapMs} ms" else "Last SIGSTOP freeze gap: ${ui.lastGapMs} ms",
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFF10B981),
                            fontWeight = FontWeight.Medium
                        )
                    }
                    Text(
                        text = ui.logStats.path,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(onClick = { saveMarkdownLauncher.launch(ReportFormatter.reportFileName()) }) {
                            Text(if (ru) "Сохранить отчёт в файл (.md)" else "Save Report (.md)")
                        }
                        OutlinedButton(onClick = { saveJsonlLauncher.launch(ReportFormatter.jsonlFileName()) }) {
                            Text(if (ru) "Экспорт сырого JSONL" else "Export Raw JSONL")
                        }
                        TextButton(onClick = vm::clearLogs) {
                            Text(if (ru) "Очистить логи" else "Clear Logs")
                        }
                    }
                }
            }

            // 3. Live Network Result Card
            ui.latestNetwork?.let { net ->
                SectionCard(title = if (ru) "Layer 1 · Сеть / IP" else "Layer 1 · Network / IP") {
                    Text("IPv4: ${net.ipv4.ifBlank { "-" }} (${net.country.ifBlank { "-" }})")
                    Text("IPv6: ${net.ipv6.ifBlank { "-" }}")
                    if (net.org.isNotBlank()) Text("Org: ${net.org}")
                    Text("Latency: ${net.latencyMs}ms · Status: ${if (net.blocked) "BLOCKED / ERR (${net.err})" else "OK"}")
                }
            }

            // 4. All 7 Layer 2 Vectors + WebView
            ui.latestSnapshot?.let { snap ->
                SectionCard(title = if (ru) "1. SIM и сотовая сеть" else "1. Telephony / SIM") {
                    val t = snap.telephony
                    Text("SIM: iso=${t.simCountryIso} op=${t.simOperator} (${t.simOperatorName})")
                    Text("Net: iso=${t.networkCountryIso} op=${t.networkOperator} (${t.networkOperatorName})")
                    Text("CellInfo count: ${t.cellInfoCount} · Subscriptions: ${t.subscriptions.size}")
                    if (t.note.isNotBlank()) Text("Note: ${t.note}", style = MaterialTheme.typography.bodySmall)
                }
                SectionCard(title = if (ru) "2. Wi-Fi окружение" else "2. Wi-Fi Environment") {
                    val w = snap.wifi
                    Text("SSID: ${w.ssid} · BSSID: ${w.bssid}")
                    Text("ScanResults count: ${w.scanResultsCount}")
                    if (w.note.isNotBlank()) Text("Note: ${w.note}", style = MaterialTheme.typography.bodySmall)
                }
                SectionCard(title = if (ru) "3. Геолокация" else "3. Location") {
                    val l = snap.location
                    val coords = if (l.lat != null && l.lon != null) {
                        String.format(Locale.US, "%.5f, %.5f (%s)", l.lat, l.lon, l.provider)
                    } else {
                        l.note.ifBlank { "none" }
                    }
                    Text("Coords: $coords")
                    Text("isMock: ${l.isMock} · permission: ${l.hasPermission}")
                }
                SectionCard(title = if (ru) "4. Часовой пояс, локаль и WebView JS" else "4. TimeZone, Locale & WebView JS") {
                    val tl = snap.timeLocale
                    val wv = snap.webView
                    Text("Java TZ: ${tl.javaTimezone} (offset=${tl.offsetMin}m) · Locale: ${tl.javaLocale}")
                    Text("Config locales: ${tl.configLocales.joinToString(", ")}")
                    if (wv.err.isNotBlank()) {
                        Text("WebView JS error: ${wv.err}")
                    } else {
                        Text("WebView JS TZ: ${wv.jsTimezone} · navigator.language: ${wv.navigatorLanguage} · offset: ${wv.jsTimezoneOffsetMin}")
                    }
                }
                SectionCard(title = if (ru) "5. Сетевые интерфейсы и флаг VPN" else "5. Network Interfaces & VPN Flag") {
                    val ni = snap.networkIface
                    Text("hasTransport(VPN): ${ni.hasTransportVpn}")
                    if (ni.interfaces.isEmpty()) {
                        Text("Non-loopback interfaces: none")
                    } else {
                        ni.interfaces.forEach { (name, addrs) ->
                            Text("$name: ${addrs.joinToString(", ")}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                SectionCard(title = if (ru) "6. Bluetooth / BLE" else "6. Bluetooth / BLE") {
                    val b = ui.latestBle ?: snap.ble
                    Text("Status: ${b.status} · Devices found: ${b.devicesFound} (${b.durationMs}ms)")
                }
                SectionCard(title = if (ru) "7. Идентификаторы (Identity)" else "7. Device Identity") {
                    val id = snap.identity
                    Text("ANDROID_ID: ${id.androidId.ifBlank { "-" }}")
                    Text("Changed vs baseline: ${id.changedFromBaseline}")
                }
            }

            // 5. Recent Events Feed (last 20)
            SectionCard(title = if (ru) "Лента событий (последние 20)" else "Recent Events (last 20)") {
                if (ui.recentEntries.isEmpty()) {
                    Text(if (ru) "Событий пока нет." else "No events yet.")
                } else {
                    ui.recentEntries.forEach { entry ->
                        Text(
                            text = "[${entry.ts.substringAfter('T').take(8)}] pid=${entry.pid} ${entry.type}: ${entry.data.toString().take(120)}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(text = title, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun SectionCard(
    title: String,
    content: @Composable () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(text = title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}
