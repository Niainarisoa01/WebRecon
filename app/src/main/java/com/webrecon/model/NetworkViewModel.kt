package com.webrecon.model

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import com.webrecon.data.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber
import uniffi.webrecon.NetHost
import uniffi.webrecon.NetResult
import uniffi.webrecon.runLanScanUniffi

class NetworkViewModel(application: Application) : AndroidViewModel(application) {

    var cidr by mutableStateOf("")
    var detectedInfo by mutableStateOf("")
    var isScanning by mutableStateOf(false)
    var scanProgress by mutableStateOf(0f)
    var currentStage by mutableStateOf("Ready")
    var result: NetResult? by mutableStateOf(null)
    var error: String? by mutableStateOf(null)

    private val scanJob = SupervisorJob()
    private val coroutineScope = CoroutineScope(Dispatchers.IO + scanJob)

    /**
     * Detect the current network's IPv4 subnet and pre-fill the CIDR field.
     * Reads the active link's addresses via ConnectivityManager — no runtime
     * permission needed (ACCESS_NETWORK_STATE is already in the manifest).
     */
    fun detectCurrentNetwork() {
        try {
            val cm = getApplication<Application>()
                .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNetwork = cm.activeNetwork ?: run {
                error = "No active network"
                return
            }
            val linkProps = cm.getLinkProperties(activeNetwork) ?: run {
                error = "No link properties"
                return
            }

            val ipv4 = linkProps.linkAddresses
                .mapNotNull { link ->
                    val addr = link.address ?: return@mapNotNull null
                    if (addr is java.net.Inet4Address) {
                        val prefix = link.prefixLength
                        if (prefix in 1..32) link else null
                    } else {
                        null
                    }
                }
                .firstOrNull()

            if (ipv4 == null) {
                error = "No IPv4 address on the active network"
                return
            }

            val bytes = ipv4.address.address // 4 bytes
            val host = ((bytes[0].toInt() and 0xFF) shl 24) or
                    ((bytes[1].toInt() and 0xFF) shl 16) or
                    ((bytes[2].toInt() and 0xFF) shl 8) or
                    (bytes[3].toInt() and 0xFF)
            val prefix = ipv4.prefixLength
            val mask = if (prefix == 0) 0 else 0xFFFFFFFF.toInt() shl (32 - prefix)
            val net = host and mask

            val detected = String.format(
                "%d.%d.%d.%d/%d",
                (net ushr 24) and 0xFF,
                (net ushr 16) and 0xFF,
                (net ushr 8) and 0xFF,
                net and 0xFF,
                prefix
            )

            cidr = detected
            detectedInfo = "Detected: $detected"
            error = null
        } catch (e: Exception) {
            Timber.w(e, "Failed to detect current network")
            error = "Failed to detect network: ${e.message}"
        }
    }

    fun startScan() {
        val target = cidr.trim()
        if (target.isBlank()) {
            error = "Enter a CIDR range (e.g. 192.168.1.0/24)"
            return
        }

        isScanning = true
        error = null
        result = null
        scanProgress = 0.15f
        currentStage = "Scanning $target…"

        coroutineScope.launch {
            try {
                // TCP sweep (Rust) + mDNS discovery run concurrently: the sweep
                // finds hosts with open ports, mDNS finds smart devices that
                // announce themselves (TVs, Cast, Apple, printers) without any
                // reachable TCP port.
                updateProgress(0.4f, "Sweeping hosts…")
                val netDeferred = async {
                    runLanScanUniffi(
                        cidr = target,
                        timeoutMs = 1500,
                        maxHosts = SettingsRepository.lanMaxHosts
                    )
                }
                val mdnsDeferred = async { discoverMdns(durationMs = 7000) }

                val netResult = netDeferred.await()
                val mdnsDevices = mdnsDeferred.await()
                val merged = mergeWithMdns(netResult, mdnsDevices)

                updateProgress(1f, "Completed")
                withContext(Dispatchers.Main) {
                    result = merged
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

    // ─────────────────────────────────────────────────────────────
    // mDNS / DNS-SD discovery (NsdManager)
    // ─────────────────────────────────────────────────────────────

    /** mDNS device we discovered via DNS-SD. */
    data class MdnsDevice(
        val ip: String,
        val hostname: String?,
        val serviceTypes: Set<String>,
    )

    companion object {
        private val SERVICE_TYPES = listOf(
            "_googlecast._tcp",      // Chromecast / Google Cast
            "_airplay._tcp",         // Apple TV / AirPlay
            "_raop._tcp",            // AirPlay audio
            "_workstation._tcp",     // Apple workstations
            "_smb._tcp",             // SMB file sharing (Windows/Samba/Mac)
            "_rfb._tcp",             // VNC (often Raspberry Pi)
            "_ssh._tcp",             // SSH
            "_ipp._tcp",             // Printers (Internet Printing Protocol)
            "_pdl-datastream._tcp",  // Printers (raw datastream)
            "_printer._tcp",         // Printers (LPR)
            "_http._tcp",            // HTTP servers
            "_https._tcp",           // HTTPS servers
            "_hap._tcp",             // HomeKit accessories
            "_spotify-connect._tcp", // Spotify devices
            "_dacp._tcp",            // iTunes / Apple Remote
            "_device-info._tcp",     // Apple device info
            "_scanner._tcp",         // Scanners
        )
    }

    /**
     * Discover devices advertising mDNS services on the current network.
     * Must run on the main thread (NsdManager requirement); a MulticastLock
     * keeps the device joined to 224.0.0.251 during the window.
     */
    private suspend fun discoverMdns(durationMs: Long): List<MdnsDevice> =
        withContext(Dispatchers.Main) {
            val context = getApplication<Application>()
            val nsdManager = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
                ?: return@withContext emptyList()

            val wifiManager = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val multicastLock = wifiManager?.createMulticastLock("webrecon-mdns")?.apply {
                setReferenceCounted(false)
            }

            val devices = mutableMapOf<String, MdnsDevice>()
            val pending = mutableSetOf<String>() // "serviceName/type" de-dupe

            fun noteService(ip: String, hostname: String?, type: String) {
                val existing = devices[ip]
                devices[ip] = MdnsDevice(
                    ip = ip,
                    hostname = hostname ?: existing?.hostname,
                    serviceTypes = (existing?.serviceTypes ?: emptySet()) + type,
                )
            }

            try {
                multicastLock?.acquire()

                val listeners = SERVICE_TYPES.mapNotNull { type ->
                    val listener = object : NsdManager.DiscoveryListener {
                        override fun onDiscoveryStarted(serviceType: String) {}
                        override fun onServiceFound(service: NsdServiceInfo) {
                            // All NsdManager callbacks arrive on the main thread,
                            // so this mutable state needs no synchronization.
                            val key = "${service.serviceName}/${service.serviceType}"
                            if (!pending.add(key)) return

                            nsdManager.resolveService(service, object : NsdManager.ResolveListener {
                                override fun onServiceResolved(resolved: NsdServiceInfo) {
                                    val ip = resolved.host?.hostAddress ?: return
                                    noteService(ip, resolved.serviceName, type)
                                }

                                override fun onResolveFailed(service: NsdServiceInfo, errorCode: Int) {}
                            })
                        }

                        override fun onServiceLost(service: NsdServiceInfo) {}
                        override fun onDiscoveryStopped(serviceType: String) {}
                        override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
                        override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
                    }
                    try {
                        nsdManager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
                        listener
                    } catch (e: Exception) {
                        Timber.w(e, "mDNS discovery failed for %s", type)
                        null
                    }
                }

                delay(durationMs)

                listeners.forEach { listener ->
                    try {
                        nsdManager.stopServiceDiscovery(listener)
                    } catch (_: Exception) {
                    }
                }
            } catch (e: Exception) {
                Timber.w(e, "mDNS discovery failed")
            } finally {
                multicastLock?.release()
            }

            devices.values.toList()
        }

    /** Merge mDNS-only devices into the Rust scan result (dedup by IP). */
    private fun mergeWithMdns(result: NetResult, mdnsDevices: List<MdnsDevice>): NetResult {
        if (mdnsDevices.isEmpty()) return result

        val rustIps = result.hosts.map { it.ip }.toSet()
        val extras = mdnsDevices
            .filter { it.ip !in rustIps }
            .map { dev ->
                NetHost(
                    ip = dev.ip,
                    mac = null,
                    vendor = null,
                    hostname = dev.hostname,
                    deviceType = deviceTypeFromServices(dev.serviceTypes),
                    isAlive = true,
                    openPorts = emptyList(),
                )
            }

        if (extras.isEmpty()) return result

        val mergedHosts = result.hosts + extras
        return NetResult(
            targetCidr = result.targetCidr,
            hosts = mergedHosts,
            totalIps = result.totalIps,
            liveHosts = mergedHosts.size,
            errors = result.errors,
            scanDurationMs = result.scanDurationMs,
        )
    }

    private fun deviceTypeFromServices(types: Set<String>): String? {
        return when {
            types.any { it.startsWith("_googlecast") } -> "Chromecast/Google Cast"
            types.any { it.startsWith("_airplay") || it.startsWith("_raop") } -> "Apple TV/AirPlay"
            types.any { it.startsWith("_hap") } -> "HomeKit accessory"
            types.any { it.startsWith("_ipp") || it.startsWith("_pdl-datastream") || it.startsWith("_printer") || it.startsWith("_scanner") } -> "Printer/Scanner"
            types.any { it.startsWith("_smb") } -> "SMB/Windows"
            types.any { it.startsWith("_rfb") } -> "VNC/Raspberry Pi"
            types.any { it.startsWith("_spotify-connect") } -> "Spotify device"
            types.any { it.startsWith("_dacp") || it.startsWith("_device-info") } -> "Apple/iTunes"
            types.any { it.startsWith("_workstation") } -> "Workstation"
            types.any { it.startsWith("_ssh") } -> "SSH/Linux"
            types.any { it.startsWith("_http") || it.startsWith("_https") } -> "Web device"
            else -> null
        }
    }

    fun clearResult() {
        result = null
        error = null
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
