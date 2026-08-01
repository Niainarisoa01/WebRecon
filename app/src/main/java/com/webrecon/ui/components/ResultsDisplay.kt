package com.webrecon.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Http
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Timelapse
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import uniffi.webrecon.AsnInfo
import uniffi.webrecon.AsnResult
import uniffi.webrecon.CertificateInfo
import uniffi.webrecon.Cookie
import uniffi.webrecon.DnsRecord
import uniffi.webrecon.DnsResult
import uniffi.webrecon.HttpHeader
import uniffi.webrecon.HttpResult
import uniffi.webrecon.PortBanner
import uniffi.webrecon.PortResult
import uniffi.webrecon.ReconResult
import uniffi.webrecon.SslResult
import uniffi.webrecon.SubdomainResult
import uniffi.webrecon.TechResult
import uniffi.webrecon.TechnologyDetail

private data class TabSpec(val title: String, val icon: ImageVector)

// ─────────────────────────────────────────────────────────────
// Summary header
// ─────────────────────────────────────────────────────────────

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SummaryHeader(result: ReconResult) {
    val durationSec = result.totalDurationMs / 1000.0
    val context = LocalContext.current
    var exportMenu by remember { mutableStateOf(false) }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = result.target,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "Scan completed",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                StatChip(
                    icon = Icons.Filled.Timelapse,
                    text = "${"%.1f".format(durationSec)} s"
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
                                shareExport(context, result, ExportFormat.JSON)
                            }
                        )
                        DropdownMenuItem(
                            text = { Text("Export CSV") },
                            onClick = {
                                exportMenu = false
                                shareExport(context, result, ExportFormat.CSV)
                            }
                        )
                    }
                }
            }

            HorizontalDivider()

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                result.dns?.records?.size?.let {
                    SummaryChip(Icons.Filled.Dns, "DNS $it")
                }
                result.http?.statusCode?.let {
                    SummaryChip(Icons.Filled.Http, "HTTP $it")
                }
                result.ports?.openPorts?.size?.let {
                    SummaryChip(Icons.Filled.Hub, "Ports $it")
                }
                if (result.ssl?.certificate != null) {
                    SummaryChip(Icons.Filled.Lock, "SSL ✓")
                }
                result.subdomains?.subdomains?.size?.let {
                    SummaryChip(Icons.Filled.AccountTree, "Subdomains $it")
                }
                result.tech?.technologies?.size?.let {
                    SummaryChip(Icons.Filled.Memory, "Tech $it")
                }
                result.asn?.infos?.size?.let {
                    SummaryChip(Icons.Filled.Language, "ASN $it")
                }
                if (result.errors.isNotEmpty()) {
                    SummaryChip(
                        icon = Icons.Filled.ErrorOutline,
                        text = "Errors ${result.errors.size}",
                        isError = true
                    )
                }
            }
        }
    }
}

@Composable
private fun StatChip(icon: ImageVector, text: String) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.padding(start = 8.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = text,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSecondaryContainer
            )
        }
    }
}

@Composable
private fun SummaryChip(icon: ImageVector, text: String, isError: Boolean = false) {
    val bg = if (isError) MaterialTheme.colorScheme.errorContainer
    else MaterialTheme.colorScheme.primaryContainer
    val fg = if (isError) MaterialTheme.colorScheme.onErrorContainer
    else MaterialTheme.colorScheme.onPrimaryContainer
    Surface(shape = CircleShape, color = bg) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(imageVector = icon, contentDescription = null, tint = fg, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(5.dp))
            Text(text = text, style = MaterialTheme.typography.labelSmall, color = fg)
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Tabs
// ─────────────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ResultsTabs(result: ReconResult) {
    var selectedTab by remember { mutableStateOf(0) }
    val tabs = listOf(
        TabSpec("DNS", Icons.Filled.Dns),
        TabSpec("HTTP", Icons.Filled.Http),
        TabSpec("Ports", Icons.Filled.Hub),
        TabSpec("SSL/TLS", Icons.Filled.Lock),
        TabSpec("Subdomains", Icons.Filled.AccountTree),
        TabSpec("Tech", Icons.Filled.Memory),
        TabSpec("ASN/Infra", Icons.Filled.Language),
        TabSpec("Errors", Icons.Filled.ErrorOutline),
    )

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            ScrollableTabRow(
                selectedTabIndex = selectedTab,
                edgePadding = 12.dp,
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.primary,
                divider = {},
                tabs = {
                    tabs.forEachIndexed { index, spec ->
                        Tab(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = {
                                Icon(spec.icon, contentDescription = spec.title, modifier = Modifier.size(20.dp))
                            },
                            text = { Text(spec.title) }
                        )
                    }
                }
            )

            Column(modifier = Modifier.padding(12.dp)) {
                when (selectedTab) {
                    0 -> DnsResults(result.dns)
                    1 -> HttpResults(result.http)
                    2 -> PortResults(result.ports)
                    3 -> SslResults(result.ssl)
                    4 -> SubdomainResults(result.subdomains)
                    5 -> TechResults(result.tech)
                    6 -> AsnResults(result.asn)
                    7 -> ErrorsCard(result.errors)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Per-section results
// ─────────────────────────────────────────────────────────────

@Composable
fun DnsResults(dns: DnsResult?) {
    dns?.let {
        ResultCard(title = "DNS Records (${it.records.size})") {
            if (it.records.isEmpty()) {
                EmptyNote("No DNS records found")
            } else {
                val grouped = it.records.groupBy { it.recordType }
                grouped.forEach { (type, records) ->
                    SectionTitle(type)
                    records.forEach { record ->
                        ResultRow("${record.name} · TTL ${record.ttl}", record.value)
                    }
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No DNS data")
}

@Composable
fun HttpResults(http: HttpResult?) {
    http?.let {
        ResultCard(title = "HTTP Analysis") {
            ResultRow("URL", it.url)
            ResultRow("Status", "${it.statusCode} ${it.statusText}")
            ResultRow("Response Time", "${it.responseTimeMs} ms")
            ResultRow("Content Length", it.contentLength.toString())
            it.contentType?.let { ResultRow("Content-Type", it) }
            it.server?.let { ResultRow("Server", it) }

            if (it.headers.isNotEmpty()) {
                SectionTitle("Headers")
                it.headers.forEach { header -> ResultRow(header.name, header.value) }
            }

            if (it.cookies.isNotEmpty()) {
                SectionTitle("Cookies")
                it.cookies.forEach { cookie ->
                    ResultRow(
                        cookie.name,
                        "${cookie.value} (Secure: ${cookie.secure}, HttpOnly: ${cookie.httpOnly}, Session: ${cookie.session})"
                    )
                }
            }

            if (it.technologies.isNotEmpty()) {
                SectionTitle("Technologies (from headers)")
                it.technologies.forEach { tech ->
                    ResultRow(
                        "${tech.name} ${tech.version?.let { "($it)" } ?: ""} [${tech.category}]",
                        "Confidence: ${"%.1f".format(tech.confidence)}% · ${tech.evidence.joinToString("; ")}"
                    )
                }
            }

            if (it.securityHeaders.isNotEmpty()) {
                SectionTitle("Security Headers")
                it.securityHeaders.forEach { header -> ResultRow("Header", header) }
            }

            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No HTTP data")
}

@Composable
fun PortResults(ports: PortResult?) {
    ports?.let {
        ResultCard(title = "Port Scan (${it.openPorts.size} open, ${it.scanDurationMs}ms)") {
            if (it.openPorts.isEmpty()) {
                EmptyNote("No open ports found")
            } else {
                it.openPorts.forEach { port ->
                    ResultRow(
                        "Port ${port.port} (${port.protocol}) — ${port.service ?: "unknown"}",
                        port.banner ?: "No banner"
                    )
                    port.version?.let { ResultRow("  Version", it) }
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No port scan data")
}

@Composable
fun SslResults(ssl: SslResult?) {
    ssl?.let {
        ResultCard(title = "SSL/TLS Certificate (Port ${it.port})") {
            it.certificate?.let { cert: CertificateInfo ->
                ResultRow("Subject", cert.subject)
                ResultRow("Issuer", cert.issuer)
                ResultRow("Serial Number", cert.serialNumber)
                ResultRow("Valid From", cert.notBefore)
                ResultRow("Valid Until", cert.notAfter)
                ResultRow("Version", "v${cert.version}")
                ResultRow("Key Algorithm", "${cert.publicKeyAlgorithm} (${cert.keySize} bits)")
                ResultRow("Signature Algorithm", cert.signatureAlgorithm)
                ResultRow("Is CA", if (cert.isCa) "Yes" else "No")
                ResultRow("OCSP Stapling", if (it.ocspStapling) "Yes" else "No")
                ResultRow("Certificate Transparency", if (it.certificateTransparency) "Yes" else "No")
                ResultRow("TLS Version", it.tlsVersion ?: "Unknown")
                ResultRow("Cipher Suite", it.cipherSuite ?: "Unknown")

                if (cert.subjectAltNames.isNotEmpty()) {
                    SectionTitle("Subject Alternative Names")
                    cert.subjectAltNames.forEach { san -> ResultRow("SAN", san) }
                }

                if (cert.keyUsage.isNotEmpty()) {
                    SectionTitle("Key Usage")
                    cert.keyUsage.forEach { usage -> ResultRow("Usage", usage) }
                }

                if (cert.extendedKeyUsage.isNotEmpty()) {
                    SectionTitle("Extended Key Usage")
                    cert.extendedKeyUsage.forEach { usage -> ResultRow("EKU", usage) }
                }

                if (it.certificateChain.isNotEmpty()) {
                    SectionTitle("Certificate Chain (${it.certificateChain.size} certs)")
                    it.certificateChain.forEachIndexed { index, c ->
                        ResultRow("Cert ${index + 1}", c.take(60) + "...")
                    }
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No SSL data (not HTTPS or connection failed)")
}

@Composable
fun SubdomainResults(subdomains: SubdomainResult?) {
    subdomains?.let {
        ResultCard(title = "Subdomains (${it.subdomains.size} found in ${it.scanDurationMs}ms)") {
            if (it.subdomains.isEmpty()) {
                EmptyNote("No subdomains found")
            } else {
                it.subdomains.forEach { sub ->
                    ResultRow(sub, "Found")
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No subdomain data")
}

@Composable
fun AsnResults(asn: AsnResult?) {
    asn?.let {
        ResultCard(title = "IP / ASN / Hosting (${it.infos.size} addresses)") {
            if (it.infos.isEmpty()) {
                EmptyNote("No IP/ASN data")
            } else {
                it.infos.forEach { info: AsnInfo ->
                    ResultRow("IP", info.ip)
                    ResultRow("ASN", info.asn)
                    ResultRow("Provider", info.provider)
                    ResultRow("Country", info.country)
                    ResultRow("City", info.city)
                    HorizontalDivider()
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No IP/ASN data")
}

@Composable
fun TechResults(tech: TechResult?) {
    tech?.let {
        ResultCard(title = "Technology Detection (${it.technologies.size})") {
            if (it.technologies.isEmpty()) {
                EmptyNote("No technologies detected")
            } else {
                it.technologies.forEach { t: TechnologyDetail ->
                    ResultRow(
                        "${t.name} ${t.version?.let { "($it)" } ?: ""} [${t.category}]",
                        "Confidence: ${"%.1f".format(t.confidence)}% · ${t.evidence.joinToString("; ")}"
                    )
                }
            }
            ErrorsBlock(it.errors)
        }
    } ?: EmptyCard("No tech detection data")
}

@Composable
fun ErrorsCard(errors: List<String>) {
    ResultCard(title = "Errors (${errors.size})") {
        if (errors.isEmpty()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Filled.Verified,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "No errors",
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold
                )
            }
        } else {
            errors.forEach { error ->
                Text(
                    text = "⚠️ $error",
                    color = MaterialTheme.colorScheme.error,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(vertical = 2.dp)
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Building blocks
// ─────────────────────────────────────────────────────────────

@Composable
fun ResultCard(title: String, content: @Composable () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = title,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
                color = MaterialTheme.colorScheme.primary
            )
            HorizontalDivider()
            content()
        }
    }
}

@Composable
fun SectionTitle(text: String) {
    Text(
        text = text,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.padding(top = 6.dp)
    )
}

@Composable
fun ResultRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 13.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(end = 8.dp)
        )
        Text(
            text = value,
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 13.sp,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.End
        )
    }
}

@Composable
fun EmptyNote(message: String) {
    Text(
        text = message,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 14.sp,
        modifier = Modifier.padding(vertical = 4.dp)
    )
}

@Composable
fun ErrorsBlock(errors: List<String>) {
    if (errors.isNotEmpty()) {
        HorizontalDivider()
        Text("Errors", fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.error)
        errors.forEach { error -> Text("⚠️ $error", color = MaterialTheme.colorScheme.error, fontFamily = FontFamily.Monospace, fontSize = 12.sp) }
    }
}

@Composable
fun EmptyCard(message: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Box(
            modifier = Modifier.fillMaxWidth().padding(32.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(text = message, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp)
        }
    }
}

@Composable
fun ScanProgressCard(
    progress: Float,
    stage: String
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Scanning",
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onPrimaryContainer
                )
                Text(
                    text = "${(progress * 100).toInt()}%",
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    fontWeight = FontWeight.SemiBold
                )
            }
            LinearProgressIndicator(
                progress = { progress },
                color = MaterialTheme.colorScheme.primary,
                trackColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f),
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = stage,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
fun ErrorCard(message: String, onDismiss: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
    ) {
        Row(
            modifier = Modifier.padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                Icons.Filled.ErrorOutline,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.size(22.dp)
            )
            Spacer(Modifier.width(12.dp))
            Text(
                text = message,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f)
            )
            androidx.compose.material3.IconButton(onClick = onDismiss) {
                Icon(Icons.Filled.Close, contentDescription = "Dismiss")
            }
        }
    }
}

@Composable
fun HistoryCard(
    history: List<ReconResult>,
    onSelect: (ReconResult) -> Unit
) {
    ResultCard(title = "Scan History (${history.size})") {
        history.forEach { item ->
            Text(
                text = "${item.target} — ${item.totalDurationMs}ms (${item.errors.size} errors)",
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 8.dp)
                    .clickable { onSelect(item) },
                fontSize = 13.sp
            )
            HorizontalDivider()
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Export / share
// ─────────────────────────────────────────────────────────────

private enum class ExportFormat { JSON, CSV }

/** Serialize `result`, write it to `cacheDir/exports/`, and open the share sheet. */
private fun shareExport(context: android.content.Context, result: ReconResult, format: ExportFormat) {
    val content = when (format) {
        ExportFormat.JSON -> uniffi.webrecon.reconResultToJson(result)
        ExportFormat.CSV -> uniffi.webrecon.reconResultToCsv(result)
    }
    val ext = if (format == ExportFormat.JSON) "json" else "csv"
    val safeTarget = result.target.replace(Regex("[^A-Za-z0-9._-]"), "_")
    val fileName = "webrecon_${safeTarget}_${result.timestamp}.$ext"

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
    context.startActivity(Intent.createChooser(sendIntent, "Export results"))
}
