package com.webrecon

import android.app.Application
import com.webrecon.data.SettingsRepository
import timber.log.Timber
import uniffi.webrecon.uniffiEnsureInitialized

class WebReconApplication : Application() {
    override fun onCreate() {
        super.onCreate()

        // Initialize UniFFI bindings
        uniffiEnsureInitialized()

        SettingsRepository.init(this)

        Timber.plant(Timber.DebugTree())
        Timber.d("WebRecon initialized")
    }
}