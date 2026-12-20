package com.kirinsgate.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.kirinsgate.android.BuildConfig

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    ui: MainUiState,
    s: Strings,
    vm: MainViewModel
) {
    val st = ui.daemonState
    val settings = st?.settings
    val scroll = rememberScrollState()

    var homeCountryInput by remember { mutableStateOf(settings?.homeCountry.orEmpty()) }
    var blockedInput by remember { mutableStateOf(settings?.dnsBlockedCountries?.joinToString(", ").orEmpty()) }

    LaunchedEffect(settings?.homeCountry, settings?.dnsBlockedCountries) {
        if (settings != null) {
            homeCountryInput = settings.homeCountry
            blockedInput = settings.dnsBlockedCountries.joinToString(", ")
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // DNS Mode Selector
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(s.dnsModeTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                val modes = listOf(
                    "off" to s.dnsOff,
                    "warn" to s.dnsWarn,
                    "block" to s.dnsBlock,
                    "strict" to s.dnsStrict
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    modes.forEach { (key, label) ->
                        FilterChip(
                            selected = settings?.dnsCheck == key,
                            onClick = { vm.setDnsCheck(key) },
                            enabled = ui.connected && !ui.busyAction,
                            label = { Text(label) }
                        )
                    }
                }
            }
        }

        // Home Country + Blocked DNS Countries
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(s.homeCountryTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = homeCountryInput,
                        onValueChange = { homeCountryInput = it.take(2).uppercase() },
                        placeholder = { Text(s.homeCountryHint) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = { vm.setHomeCountry(homeCountryInput) },
                        enabled = ui.connected && !ui.busyAction
                    ) {
                        Text(s.save)
                    }
                }

                Text(s.blockedCountriesTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                OutlinedTextField(
                    value = blockedInput,
                    onValueChange = { blockedInput = it.uppercase() },
                    placeholder = { Text(s.blockedCountriesHint) },
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { vm.setDnsBlockedCountries(blockedInput) },
                        enabled = ui.connected && !ui.busyAction
                    ) {
                        Text(s.save)
                    }
                    OutlinedButton(
                        onClick = vm::resetDnsBlockedCountries,
                        enabled = ui.connected && !ui.busyAction
                    ) {
                        Text(s.reset)
                    }
                }
            }
        }

        // Calibrate Without VPN Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(s.calibrateTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(s.calibrateSteps, style = MaterialTheme.typography.bodySmall)
                Button(
                    onClick = vm::runCalibrateDns,
                    enabled = ui.connected && !ui.calibrating
                ) {
                    Text(if (ui.calibrating) s.calibrating else s.calibrateButton)
                }

                ui.calibrateResult?.let { res ->
                    val (text, color) = when {
                        res.ok -> "${s.calibrateSuccess}: home=${res.homeCountry}, dns=${res.dnsCountry.ifBlank { "-" }}, mode=${res.dnsCheck}" to StatusGreen
                        res.vpnStillOn -> (res.message.ifBlank { s.calibrateVpnWarning }) to StatusAmber
                        else -> "Error: ${res.error.ifBlank { res.message }}" to StatusRed
                    }
                    Text(text = text, style = MaterialTheme.typography.bodyMedium, color = color, fontWeight = FontWeight.Medium)
                }
            }
        }

        // Diagnostics & Versions
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(s.diagnosticsTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text("${s.daemonVersion}: ${st?.version?.ifBlank { "—" } ?: "—"}", style = MaterialTheme.typography.bodyMedium)
                Text("${s.apkVersion}: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "${s.telemetryLabel}: ${if (settings?.telemetry == true) s.enabledText else s.disabledText}",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    "${s.canaryLabel}: ${if (st?.canaryEnabled == true) s.enabledText else s.disabledText}",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
    }
}
