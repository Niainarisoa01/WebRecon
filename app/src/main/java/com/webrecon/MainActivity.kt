package com.webrecon

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.webrecon.model.ReconViewModel
import com.webrecon.model.SettingsViewModel
import com.webrecon.ui.MainScreen
import com.webrecon.ui.network.NetworkScreen
import com.webrecon.ui.theme.WebReconTheme

class MainActivity : ComponentActivity() {

    private val viewModel: ReconViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Read the device's active DNS servers and pass them to the Rust core,
        // which uses them instead of the (panicking) Android system config.
        viewModel.loadSystemDns(applicationContext)
        setContent {
            AppNavHost()
        }
    }
}

@Composable
private fun AppNavHost() {
    val navController = rememberNavController()
    // Activity-scoped view models (shared across the NavHost destinations):
    // recon (DNS servers loaded in onCreate) + settings (theme reacts live).
    val reconViewModel: ReconViewModel = viewModel()
    val settingsViewModel: SettingsViewModel = viewModel()

    // Theme from settings: dark / light / auto (follow the system).
    val darkTheme = when (settingsViewModel.themeMode) {
        "light" -> false
        "dark" -> true
        else -> isSystemInDarkTheme()
    }

    WebReconTheme(darkTheme = darkTheme) {
        NavHost(navController = navController, startDestination = "web") {
            composable("web") {
                MainScreen(
                    viewModel = reconViewModel,
                    settingsViewModel = settingsViewModel,
                    onOpenNetwork = { navController.navigate("network") }
                )
            }
            composable("network") {
                NetworkScreen(onBack = { navController.popBackStack() })
            }
        }
    }
}
