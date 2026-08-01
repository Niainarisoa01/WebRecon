package com.webrecon.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.webrecon.model.SettingsViewModel

/** Settings dialog — edits persisted app settings via [SettingsViewModel]. */
@Composable
fun SettingsDialog(
    viewModel: SettingsViewModel,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Settings", fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                // ── User-Agent ────────────────────────────────
                SettingsSectionTitle("Web Recon")
                OutlinedTextField(
                    value = viewModel.userAgent,
                    onValueChange = viewModel::updateUserAgent,
                    label = { Text("User-Agent") },
                    placeholder = { Text("Mozilla/5.0 …") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                // ── DNS override ──────────────────────────────
                SettingsSectionTitle("DNS servers")
                OutlinedTextField(
                    value = viewModel.dnsOverride,
                    onValueChange = viewModel::updateDnsOverride,
                    label = { Text("Override (comma-separated)") },
                    placeholder = { Text("1.1.1.1, 8.8.8.8") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = "Leave empty to use the network's DNS servers.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // ── Theme ─────────────────────────────────────
                SettingsSectionTitle("Theme")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ThemeChip("Dark", "dark", viewModel.themeMode, viewModel::updateThemeMode)
                    ThemeChip("Light", "light", viewModel.themeMode, viewModel::updateThemeMode)
                    ThemeChip("Auto", "auto", viewModel.themeMode, viewModel::updateThemeMode)
                }

                // ── LAN scan ──────────────────────────────────
                SettingsSectionTitle("LAN scan")
                OutlinedTextField(
                    value = viewModel.lanMaxHostsText,
                    onValueChange = viewModel::updateLanMaxHosts,
                    label = { Text("Max hosts") },
                    placeholder = { Text("4096") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    text = "Upper bound on how many IPs a /24 (or wider) LAN scan probes.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // ── About ────────────────────────────────────
                SettingsSectionTitle("About")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Filled.Radar,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            "WebRecon v${viewModel.appVersion}",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "by Niaina · web & network reconnaissance",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}

@Composable
private fun SettingsSectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 4.dp)
    )
}

@Composable
private fun ThemeChip(
    label: String,
    mode: String,
    current: String,
    onSelect: (String) -> Unit
) {
    FilterChip(
        selected = current == mode,
        onClick = { onSelect(mode) },
        label = { Text(label) }
    )
}
