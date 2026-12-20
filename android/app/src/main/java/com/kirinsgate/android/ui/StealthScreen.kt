package com.kirinsgate.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.kirinsgate.android.model.StealthFlags
import java.util.Locale

@Composable
fun StealthScreen(
    ui: MainUiState,
    s: Strings,
    vm: MainViewModel
) {
    val st = ui.daemonState
    val flags = st?.stealthFlags ?: StealthFlags()
    val profile = st?.stealthProfile
    val scroll = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // LSPosed Active Status Badge
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .clip(CircleShape)
                        .background(if (ui.lsposedActive) StatusGreen else StatusAmber)
                )
                Text(
                    text = if (ui.lsposedActive) s.lsposedActive else s.lsposedInactive,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // Active Country Profile Card
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = s.activeProfileTitle,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                if (profile == null || !profile.isValid()) {
                    Text(
                        text = s.noProfileYet,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text("Country: ${profile.country} · Locale: ${profile.locale}", style = MaterialTheme.typography.bodyMedium)
                    Text("Timezone: ${profile.timezone}", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = String.format(Locale.US, "Coords: %.5f, %.5f", profile.lat, profile.lon),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text("Carrier: ${profile.operatorName} (MCC ${profile.mcc} / MNC ${profile.mnc})", style = MaterialTheme.typography.bodyMedium)
                }
            }
        }

        // 7 Mobile Hook Toggles
        Text(
            text = s.hookGroupsTitle,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold
        )

        HookToggleCard(s.hookTelephony, s.hookTelephonyDesc, flags.telephony, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(telephony = it))
        }
        HookToggleCard(s.hookWifi, s.hookWifiDesc, flags.wifi, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(wifi = it))
        }
        HookToggleCard(s.hookLocation, s.hookLocationDesc, flags.location, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(location = it))
        }
        HookToggleCard(s.hookTimeLocale, s.hookTimeLocaleDesc, flags.timeLocale, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(timeLocale = it))
        }
        HookToggleCard(s.hookNetwork, s.hookNetworkDesc, flags.network, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(network = it))
        }
        HookToggleCard(s.hookBluetooth, s.hookBluetoothDesc, flags.bluetooth, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(bluetooth = it))
        }
        HookToggleCard(s.hookIdentity, s.hookIdentityDesc, flags.identity, ui.connected && !ui.busyAction) {
            vm.updateStealthFlags(flags.copy(identity = it))
        }

        // LSPosed Scope Safety Guide
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = s.lsposedGuideTitle,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                Text(
                    text = s.lsposedGuideBody,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
        }
    }
}

@Composable
private fun HookToggleCard(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                Text(text = title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
        }
    }
}
