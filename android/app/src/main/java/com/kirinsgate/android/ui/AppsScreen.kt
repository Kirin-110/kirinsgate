package com.kirinsgate.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.kirinsgate.android.model.AndroidPresets

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppsScreen(
    ui: MainUiState,
    s: Strings,
    vm: MainViewModel
) {
    val st = ui.daemonState
    var query by rememberSaveable { mutableStateOf("") }

    val activeAppsSet = st?.apps?.map { it.lowercase() }?.toSet().orEmpty()
    val pkgStatusByName = st?.packages?.associateBy { it.packageName.lowercase() }.orEmpty()

    val filteredInstalled = ui.installedApps.filter { app ->
        query.isBlank() ||
            app.label.contains(query, ignoreCase = true) ||
            app.packageName.contains(query, ignoreCase = true)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text(
                text = s.presetsTitle,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )
            FlowRow(
                modifier = Modifier.padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                AndroidPresets.all.forEach { preset ->
                    val enabled = preset.id.lowercase() in activeAppsSet ||
                        preset.packageName.lowercase() in activeAppsSet
                    FilterChip(
                        selected = enabled,
                        onClick = { vm.togglePackage(preset.id) },
                        enabled = ui.connected && !ui.busyAction,
                        label = { Text(preset.label) }
                    )
                }
            }
        }

        item {
            Text(
                text = "${s.installedAppsTitle} (${filteredInstalled.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 6.dp)
            )
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(s.searchApps) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp)
            )
        }

        items(filteredInstalled, key = { it.packageName }) { app ->
            val pkgLower = app.packageName.lowercase()
            val presetMatch = AndroidPresets.all.firstOrNull {
                it.packageName.equals(app.packageName, ignoreCase = true)
            }
            val toggleKey = if (presetMatch != null && presetMatch.id.lowercase() in activeAppsSet) {
                presetMatch.id
            } else {
                app.packageName
            }
            val isProtected = pkgLower in activeAppsSet ||
                (presetMatch != null && presetMatch.id.lowercase() in activeAppsSet)
            val status = pkgStatusByName[pkgLower]

            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = app.label,
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "${app.packageName} · ${s.uidPrefix} ${app.uid}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (status != null) {
                            val badges = buildList {
                                if (status.blockedV4 || status.blockedV6) add("${s.dropBadge} (v4:${status.blockedV4}/v6:${status.blockedV6})")
                                if (status.running) add(s.runningBadge)
                                if (status.status.isNotBlank()) add(status.status)
                            }
                            if (badges.isNotEmpty()) {
                                Text(
                                    text = badges.joinToString(" · "),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (status.blockedV4 || status.blockedV6) StatusRed else StatusGreen
                                )
                            }
                        }
                    }
                    Switch(
                        checked = isProtected,
                        onCheckedChange = { vm.togglePackage(toggleKey) },
                        enabled = ui.connected && !ui.busyAction
                    )
                }
            }
        }
    }
}
