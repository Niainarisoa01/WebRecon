package com.webrecon.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.core.view.WindowCompat
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF00E676),
    primaryContainer = Color(0xFF004D1F),
    secondary = Color(0xFF64FFDA),
    secondaryContainer = Color(0xFF003D32),
    tertiary = Color(0xFFBB86FC),
    background = Color(0xFF121212),
    surface = Color(0xFF1E1E1E),
    onPrimary = Color.Black,
    onSecondary = Color.Black,
    onBackground = Color.White,
    onSurface = Color.White,
    outline = Color(0xFF3D3D3D)
)

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF00693F),
    primaryContainer = Color(0xFF88F3A7),
    secondary = Color(0xFF006D62),
    secondaryContainer = Color(0xFF64FFDA),
    tertiary = Color(0xFF6A4FC3),
    background = Color(0xFFF5F5F5),
    surface = Color.White,
    onPrimary = Color.White,
    onSecondary = Color.White,
    onBackground = Color.Black,
    onSurface = Color.Black,
    outline = Color(0xFF757575)
)

@Composable
fun WebReconTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val view = LocalView.current
    val context = LocalContext.current

    SideEffect {
        (context as? android.app.Activity)?.window?.apply {
            statusBarColor = colorScheme.background.toArgb()
            navigationBarColor = colorScheme.background.toArgb()
            WindowCompat.setDecorFitsSystemWindows(this, false)
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography(),
        content = content
    )
}