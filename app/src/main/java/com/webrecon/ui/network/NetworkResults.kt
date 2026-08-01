package com.webrecon.ui.network

import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.webrecon.ui.components.EmptyNote
import com.webrecon.ui.components.ErrorsBlock
import com.webrecon.ui.components.ResultCard
import com.webrecon.ui.components.ResultRow
import java.io.File
import uniffi.webrecon.NetHost
import uniffi.webrecon.NetPort
import uniffi.webrecon.NetResult
import uniffi.webrecon.NetVuln
import uniffi.webrecon.netResultToCsv
import uniffi.webrecon.netResultToJson

// ─────────────────────────────────────────────────────────────
// Results root
// ─────────────────────────────────────────────────────────────

@Composable
fun NetworkResults(result: NetResult) {
    val durationSec = result.scanDurationMs / 1000.0
    val context = LocalContext.current
    var exportMenu by remember { mutableStateOf(false) }

    ResultCard(title = "Network Scan — ${result.targetCidr}") {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${result.liveHosts}/${result.totalIps} hosts alive · ${"%.1f".format(durationSec)}s",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall
            )
            Box {
                IconButton(onClick = { exportMenu = true }) {
                    Icon(
                        Icons.Filled.IosShare,
                        contentDescription = "Export",
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
                DropdownMenu(
                    expanded = exportMenu,
                    onDismissRequest = { exportMenu = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("Export JSON") },
                        onClick = {
                            exportMenu = false
                            shareNetExport(context, result, ExportFormat.JSON)
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Export CSV") },
                        onClick = {
                            exportMenu = false
                            shareNetExport(context, result, ExportFormat.CSV)
                        }
                    )
                }
            }
        }

        if (result.hosts.isEmpty()) {
            EmptyNote("No live hosts detected. Check the network or try a wider CIDR.")
        } else {
            result.hosts.forEach { host ->
                NetworkHostCard(host)
                Spacer(Modifier.size(6.dp))
            }
        }

        ErrorsBlock(result.errors)
    }
}

// ─────────────────────────────────────────────────────────────
// Host card
// ─────────────────────────────────────────────────────────────

@Composable
fun NetworkHostCard(host: NetHost) {
    var expanded by remember { mutableStateOf(false) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded },
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Filled.Router,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = host.ip,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 15.sp
                    )
                    Text(
                        text = host.mac?.let { "MAC $it" } ?: "no MAC",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                host.deviceType?.let { deviceType ->
                    DeviceBadge(deviceType)
                }
                Icon(
                    if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (host.openPorts.isEmpty()) {
                    // Alive but no reachable TCP port (mDNS or ARP-discovered
                    // device: smartphone, IoT, printer).
                    Text(
                        text = "no open ports",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary,
                        fontWeight = FontWeight.SemiBold
                    )
                } else {
                    Text(
                        text = "${host.openPorts.size} open",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                host.vendor?.let { vendor ->
                    Text(
                        text = vendor,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                host.hostname?.let { hostname ->
                    Text(
                        text = hostname,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // Always show open-port chips; full detail on expansion.
            PortChips(host.openPorts)

            if (expanded) {
                HorizontalDivider()
                host.openPorts.forEach { port ->
                    PortDetail(port)
                }
                val vulnCount = host.openPorts.sumOf { it.vulnerabilities.size }
                if (vulnCount == 0) {
                    Text(
                        text = "No known vulnerabilities",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun DeviceBadge(deviceType: String) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.tertiaryContainer
    ) {
        Text(
            text = deviceType,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onTertiaryContainer,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PortChips(ports: List<NetPort>) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        ports.forEach { port ->
            val hasVuln = port.vulnerabilities.isNotEmpty()
            Surface(
                shape = CircleShape,
                color = if (hasVuln) MaterialTheme.colorScheme.errorContainer
                else MaterialTheme.colorScheme.primaryContainer
            ) {
                Text(
                    text = "${port.port}/${port.service ?: "?"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (hasVuln) MaterialTheme.colorScheme.onErrorContainer
                    else MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                )
            }
        }
    }
}

@Composable
private fun PortDetail(port: NetPort) {
    Column(modifier = Modifier.padding(vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Filled.Hub,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = "Port ${port.port}/${port.protocol} — ${port.service ?: "unknown"}",
                fontWeight = FontWeight.SemiBold,
                style = MaterialTheme.typography.bodySmall
            )
        }
        port.version?.let {
            ResultRow("Version", it)
        }
        port.banner?.takeIf { it.isNotBlank() }?.let {
            ResultRow("Banner", it)
        }

        if (port.vulnerabilities.isNotEmpty()) {
            Spacer(Modifier.size(2.dp))
            port.vulnerabilities.forEach { vuln ->
                VulnRow(vuln)
            }
        }
    }
}

@Composable
private fun VulnRow(vuln: NetVuln) {
    val (bg, fg) = severityColors(vuln.severity)
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = bg
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                Icons.Filled.Security,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(6.dp))
            Column {
                Text(
                    text = vuln.title,
                    style = MaterialTheme.typography.labelSmall,
                    color = fg,
                    fontWeight = FontWeight.SemiBold
                )
                if (vuln.cve.isNotBlank()) {
                    Text(
                        text = vuln.cve.uppercase(),
                        style = MaterialTheme.typography.labelSmall,
                        color = fg,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

private fun severityColors(severity: String): Pair<Color, Color> {
    return when (severity.lowercase()) {
        "high" -> Color(0x33B3261E) to Color(0xFFB3261E)
        "medium" -> Color(0x33F57C00) to Color(0xFFF57C00)
        else -> Color(0x33909090) to Color(0xFF616161)
    }
}

// ─────────────────────────────────────────────────────────────
// Export / share
// ─────────────────────────────────────────────────────────────

private enum class ExportFormat { JSON, CSV }

/** Serialize `result`, write it to `cacheDir/exports/`, open the share sheet. */
private fun shareNetExport(context: android.content.Context, result: NetResult, format: ExportFormat) {
    val content = when (format) {
        ExportFormat.JSON -> netResultToJson(result)
        ExportFormat.CSV -> netResultToCsv(result)
    }
    val ext = if (format == ExportFormat.JSON) "json" else "csv"
    val safeCidr = result.targetCidr.replace(Regex("[^A-Za-z0-9._-]"), "_")
    val fileName = "webrecon_net_${safeCidr}_${System.currentTimeMillis()}.$ext"

    val file = try {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        File(dir, fileName).apply { writeText(content) }
    } catch (e: Exception) {
        return
    }

    val uri = FileProvider.getUriForFile(context, "com.webrecon.fileprovider", file)
    val sendIntent = Intent(Intent.ACTION_SEND).apply {
        type = if (format == ExportFormat.JSON) "application/json" else "text/csv"
        putExtra(Intent.EXTRA_STREAM, uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(sendIntent, "Export network scan"))
}
