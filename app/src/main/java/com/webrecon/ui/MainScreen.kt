package com.webrecon.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.webrecon.model.ReconViewModel
import com.webrecon.model.SettingsViewModel
import com.webrecon.ui.components.ErrorCard
import com.webrecon.ui.components.HistoryCard
import com.webrecon.ui.components.ReconForm
import com.webrecon.ui.components.ResultsTabs
import com.webrecon.ui.components.ScanProgressCard
import com.webrecon.ui.components.SummaryHeader
import com.webrecon.ui.components.SettingsDialog
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    viewModel: ReconViewModel = viewModel(),
    settingsViewModel: SettingsViewModel = viewModel(),
    onOpenNetwork: () -> Unit = {}
) {
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showSettings by remember { mutableStateOf(false) }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Filled.Radar,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(26.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("WebRecon", fontWeight = FontWeight.Bold)
                            Text(
                                "Web Reconnaissance",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                ),
                actions = {
                    IconButton(
                        onClick = onOpenNetwork,
                        modifier = Modifier.semantics { contentDescription = "Open network recon" }
                    ) {
                        Icon(Icons.Filled.Wifi, contentDescription = "Network")
                    }
                    IconButton(onClick = {
                        viewModel.clearResult()
                        scope.launch { snackbarHostState.showSnackbar("Results cleared") }
                    }) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Clear")
                    }
                    IconButton(onClick = { showSettings = true }) {
                        Icon(Icons.Filled.Settings, contentDescription = "Settings")
                    }
                }
            )
        }
    ) { padding ->
        // Responsive: single column on phones, two panes on wide screens/tablets.
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            val isWide = maxWidth >= 720.dp

            if (isWide) {
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Column(
                        modifier = Modifier
                            .weight(0.38f)
                            .fillMaxHeight()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        ReconForm(
                            viewModel = viewModel,
                            onScanClick = { viewModel.startScan() }
                        )
                        if (viewModel.isScanning) {
                            ScanProgressCard(
                                progress = viewModel.scanProgress,
                                stage = viewModel.currentStage
                            )
                        }
                        viewModel.error?.let { error ->
                            ErrorCard(message = error) { viewModel.error = null }
                        }
                    }
                    Column(
                        modifier = Modifier
                            .weight(0.62f)
                            .fillMaxHeight()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        ResultsSection(viewModel)
                    }
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    ReconForm(
                        viewModel = viewModel,
                        onScanClick = { viewModel.startScan() }
                    )
                    if (viewModel.isScanning) {
                        ScanProgressCard(
                            progress = viewModel.scanProgress,
                            stage = viewModel.currentStage
                        )
                    }
                    viewModel.error?.let { error ->
                        ErrorCard(message = error) { viewModel.error = null }
                    }
                    ResultsSection(viewModel)
                }
            }
        }

        if (showSettings) {
            SettingsDialog(viewModel = settingsViewModel, onDismiss = { showSettings = false })
        }
    }
}

@Composable
private fun ResultsSection(viewModel: ReconViewModel) {
    viewModel.result?.let { result ->
        SummaryHeader(result = result)
        ResultsTabs(result = result)
    }

    if (viewModel.scanHistory.isNotEmpty() && viewModel.result == null) {
        HistoryCard(history = viewModel.scanHistory) { selected ->
            viewModel.result = selected
        }
    }
}
