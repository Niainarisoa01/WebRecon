package com.webrecon.model

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import com.webrecon.data.AppDatabase
import com.webrecon.data.ScanEntity
import com.webrecon.data.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber
import uniffi.webrecon.ReconResult
import uniffi.webrecon.reconResultFromJson
import uniffi.webrecon.reconResultToJson
import uniffi.webrecon.runFullReconUniffi

class ReconViewModel(application: Application) : AndroidViewModel(application) {

    var targetUrl by mutableStateOf("")
    var includeSubdomains by mutableStateOf(true)
    var includePorts by mutableStateOf(true)
    var includeTech by mutableStateOf(true)
    var customPorts by mutableStateOf("")
    var wordlistPath by mutableStateOf("")

    var isScanning by mutableStateOf(false)
    var scanProgress by mutableStateOf(0f)
    var currentStage by mutableStateOf("Ready")
    var result: ReconResult? by mutableStateOf(null)
    var error: String? by mutableStateOf(null)
    var scanHistory by mutableStateOf<List<ReconResult>>(emptyList())

    private val scanJob = SupervisorJob()
    private val coroutineScope = CoroutineScope(Dispatchers.IO + scanJob)

    /** Resolver set by the UI (or AndroidViewModel) once a Context is available. */
    var dnsServers: List<String> = emptyList()

    private val scanDao = AppDatabase.getInstance(application).scanDao()

    init {
        loadHistory()
    }

    /** Reload persisted scans (Room) into the in-memory history list. */
    private fun loadHistory() {
        coroutineScope.launch {
            try {
                val entities = scanDao.getAll()
                val results = entities.mapNotNull { entity ->
                    try {
                        reconResultFromJson(entity.json)
                    } catch (e: Exception) {
                        Timber.w(e, "Failed to parse persisted scan for %s", entity.target)
                        null
                    }
                }
                withContext(Dispatchers.Main) {
                    scanHistory = results
                }
            } catch (e: Exception) {
                Timber.w(e, "Failed to load scan history")
            }
        }
    }

    /**
     * Read the device's active DNS servers via ConnectivityManager.
     * The Rust core uses these for DNS enumeration/subdomain discovery instead of
     * reading the system config (which panics on Android without a JNI context).
     */
    fun loadSystemDns(context: Context) {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNetwork = cm.activeNetwork ?: return
            val linkProps = cm.getLinkProperties(activeNetwork) ?: return
            dnsServers = linkProps.dnsServers
                .mapNotNull { it.hostAddress }
                .filter { it.isNotBlank() }
        } catch (_: Exception) {
            // Fall back to empty → Rust uses public resolvers
        }
    }

    fun startScan() {
        if (targetUrl.isBlank()) {
            error = "Please enter a target URL"
            return
        }

        isScanning = true
        error = null
        scanProgress = 0f
        currentStage = "Initializing..."

        coroutineScope.launch {
            try {
                updateProgress(0.1f, "Starting reconnaissance...")

                val reconResult = runFullReconUniffi(
                    target = targetUrl.trim(),
                    userAgent = SettingsRepository.userAgent,
                    timeoutSec = 30,
                    // Manual DNS override wins; otherwise fall back to the
                    // device's system DNS servers.
                    nameservers = SettingsRepository.dnsServers.ifEmpty { dnsServers }
                )

                updateProgress(1.0f, "Completed")

                persist(reconResult)

                withContext(Dispatchers.Main) {
                    result = reconResult
                    scanHistory = listOf(reconResult) + scanHistory
                    isScanning = false
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    error = e.message ?: "Unknown error"
                    isScanning = false
                }
            }
        }
    }

    fun cancelScan() {
        coroutineScope.cancel()
        isScanning = false
    }

    fun clearResult() {
        result = null
        error = null
    }

    fun clearHistory() {
        scanHistory = emptyList()
        coroutineScope.launch {
            try {
                scanDao.clearAll()
            } catch (e: Exception) {
                Timber.w(e, "Failed to clear scan history")
            }
        }
    }

    /** Persist a finished scan to Room (JSON blob + denormalized columns). */
    private fun persist(result: ReconResult) {
        coroutineScope.launch {
            try {
                val json = reconResultToJson(result)
                scanDao.insert(
                    ScanEntity(
                        target = result.target,
                        timestamp = result.timestamp,
                        durationMs = result.totalDurationMs,
                        errorCount = result.errors.size,
                        json = json
                    )
                )
            } catch (e: Exception) {
                Timber.w(e, "Failed to persist scan for %s", result.target)
            }
        }
    }

    private fun updateProgress(progress: Float, stage: String) {
        coroutineScope.launch(Dispatchers.Main) {
            scanProgress = progress
            currentStage = stage
        }
    }

    override fun onCleared() {
        coroutineScope.cancel()
        super.onCleared()
    }
}