package com.webrecon.data

import android.content.Context
import android.content.SharedPreferences

/**
 * App settings persisted in SharedPreferences (key/value).
 *
 * Single source of truth for everything configurable in the Settings dialog.
 * The scan ViewModels read these directly at scan time; the UI edits them via
 * [com.webrecon.model.SettingsViewModel], which keeps reactive state in sync.
 */
object SettingsRepository {

    private const val PREFS_NAME = "webrecon_settings"

    const val DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; WebRecon/1.0)"
    const val DEFAULT_THEME = "auto" // "dark" | "light" | "auto"
    const val DEFAULT_LAN_MAX_HOSTS = 4096

    private lateinit var prefs: SharedPreferences

    fun init(context: Context) {
        if (!::prefs.isInitialized) {
            prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        }
    }

    // ── User-Agent (web recon) ────────────────────────────────
    var userAgent: String
        get() = prefs.getString("user_agent", DEFAULT_USER_AGENT) ?: DEFAULT_USER_AGENT
        set(value) {
            prefs.edit().putString("user_agent", value).apply()
        }

    // ── DNS override ("" = use the system's DNS servers) ──────
    var dnsOverride: String
        get() = prefs.getString("dns_override", "") ?: ""
        set(value) {
            prefs.edit().putString("dns_override", value).apply()
        }

    /** DNS servers to use for the web scan; empty list = fall back to system. */
    val dnsServers: List<String>
        get() = dnsOverride
            .split(',', ';', ' ')
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    // ── Theme ("dark" | "light" | "auto") ─────────────────────
    var themeMode: String
        get() = prefs.getString("theme_mode", DEFAULT_THEME) ?: DEFAULT_THEME
        set(value) {
            prefs.edit().putString("theme_mode", value).apply()
        }

    // ── LAN scan ──────────────────────────────────────────────
    var lanMaxHosts: Int
        get() = prefs.getInt("lan_max_hosts", DEFAULT_LAN_MAX_HOSTS)
        set(value) {
            prefs.edit().putInt("lan_max_hosts", value.coerceAtLeast(1)).apply()
        }
}
