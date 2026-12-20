package com.kirinsgate.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DashboardScreen(
    ui: MainUiState,
    s: Strings,
    vm: MainViewModel
) {
    val st = ui.daemonState
    val scroll = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Primary Status Card
        val (statusLabel, statusColor) = when {
            !ui.connected || st == null -> s.statusOfflineDaemon to StatusRed
            st.paused -> s.statusPaused to StatusAmber
            st.status == "ok" -> s.statusOk to StatusGreen
            st.status == "frozen" -> s.statusFrozen to StatusAmber
            st.status == "blocked" -> s.statusBlocked to StatusRed
            else -> s.statusStarting to StatusSlate
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant
            )
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(14.dp)
                            .clip(CircleShape)
                            .background(statusColor)
                    )
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold
                    )
                }

                if (!ui.connected || st == null) {
                    Text(
                        text = ui.rootDiag?.detail ?: s.rootDiagHint,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(onClick = vm::refreshNow) {
                        Text(s.retryConnect)
                    }
                } else {
                    if (st.reason.isNotBlank()) {
                        Text(
                            text = "${st.reason}${if (st.graceLeft > 0) " · ${st.graceLeft}s" else ""}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = statusColor
                        )
                    }
                    if (st.paused && st.pausedUntil.isNotBlank()) {
                        Text(
                            text = "Until: ${st.pausedUntil}",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }

                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

                    // IP / Country / DNS / IPv6 rows
                    InfoRow(
                        label = s.currentIp,
                        value = if (st.ip.isNotBlank()) {
                            "${st.ip}${if (st.country.isNotBlank()) " (${st.country})" else ""}"
                        } else {
                            "—"
                        }
                    )
                    InfoRow(
                        label = s.dnsLabel,
                        value = if (st.dns.isNotBlank()) {
                            "${st.dns}${if (st.dnsCountry.isNotBlank()) " (${st.dnsCountry})" else ""}"
                        } else {
                            "—"
                        },
                        badge = if (st.dnsLeak) s.dnsLeakBadge else if (st.dns.isNotBlank()) s.dnsOkBadge else null,
                        badgeColor = if (st.dnsLeak) StatusRed else StatusGreen
                    )
                    InfoRow(
                        label = s.ipv6Label,
                        value = if (st.ip6.isNotBlank()) {
                            "${st.ip6}${if (st.country6.isNotBlank()) " (${st.country6})" else ""}"
                        } else {
                            s.ipv6None
                        }
                    )
                    InfoRow(
                        label = s.firewallBlocked,
                        value = "v4: ${st.firewall.blockedV4Uids.size} · v6: ${st.firewall.blockedV6Uids.size}"
                    )
                }
            }
        }

        // Quick Controls
        if (ui.connected && st != null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (st.paused) {
                            Button(onClick = vm::unpause, enabled = !ui.busyAction) {
                                Text(s.resume)
                            }
                        } else {
                            FilledTonalButton(onClick = { vm.pause(15) }, enabled = !ui.busyAction) {
                                Text(s.pause15m)
                            }
                            FilledTonalButton(onClick = { vm.pause(60) }, enabled = !ui.busyAction) {
                                Text(s.pause1h)
                            }
                        }
                        OutlinedButton(onClick = vm::checkNow, enabled = !ui.busyAction) {
                            Text(s.checkNow)
                        }
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = vm::allowCurrentIp,
                            enabled = !ui.busyAction && st.ip.isNotBlank()
                        ) {
                            Text(s.allowIp)
                        }
                        OutlinedButton(
                            onClick = vm::allowCurrentCountry,
                            enabled = !ui.busyAction && st.country.isNotBlank()
                        ) {
                            Text("${s.allowCountry}${if (st.country.isNotBlank()) " (${st.country})" else ""}")
                        }
                    }
                }
            }

            // Stats Counters Card
            val c = st.totalCounters
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = s.statsTitle,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        StatMetric(label = s.freezes, value = c.freezes.toString())
                        StatMetric(label = s.saves, value = c.saves.toString())
                        StatMetric(label = s.blocks, value = c.blocks.toString())
                        StatMetric(label = s.killed, value = c.killed.toString())
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun InfoRow(
    label: String,
    value: String,
    badge: String? = null,
    badgeColor: Color = StatusGreen
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
        }
        if (badge != null) {
            AssistChip(
                onClick = {},
                label = {
                    Text(
                        text = badge,
                        color = badgeColor,
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            )
        }
    }
}

@Composable
private fun StatMetric(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
