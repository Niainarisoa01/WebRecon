package com.webrecon.model

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import com.webrecon.data.SettingsRepository

/**
 * Reactive wrapper over [SettingsRepository] for the Settings dialog and the
 * theme. Reads persist immediately; mutableStateOf fields drive recomposition
 * (e.g. switching theme restyles the whole app on the spot).
 */
class SettingsViewModel(application: Application) : AndroidViewModel(application) {

    init {
        SettingsRepository.init(application)
    }

    var userAgent by mutableStateOf(SettingsRepository.userAgent)
        private set

    var dnsOverride by mutableStateOf(SettingsRepository.dnsOverride)
        private set

    var themeMode by mutableStateOf(SettingsRepository.themeMode)
        private set

    /** Max LAN hosts kept as text so the TextField can hold an empty/incomplete value. */
    var lanMaxHostsText by mutableStateOf(SettingsRepository.lanMaxHosts.toString())
        private set

    /** App version read from the installed package (source of truth: build.gradle.kts). */
    val appVersion: String = runCatching {
        application.packageManager.getPackageInfo(application.packageName, 0).versionName
    }.getOrNull() ?: "1.0.0"

    fun updateUserAgent(value: String) {
        userAgent = value
        SettingsRepository.userAgent = value
    }

    fun updateDnsOverride(value: String) {
        dnsOverride = value
        SettingsRepository.dnsOverride = value
    }

    fun updateThemeMode(value: String) {
        themeMode = value
        SettingsRepository.themeMode = value
    }

    fun updateLanMaxHosts(value: String) {
        lanMaxHostsText = value
        val parsed = value.trim().toIntOrNull()
        if (parsed != null) {
            SettingsRepository.lanMaxHosts = parsed
        }
    }
}
