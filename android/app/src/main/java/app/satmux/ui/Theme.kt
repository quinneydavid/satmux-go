package app.satmux.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Blue = Color(0xFF0A7AFF)

private val Light = lightColorScheme(
    primary = Blue,
    onPrimary = Color.White,
    background = Color(0xFFF2F2F7),
    surface = Color(0xFFF2F2F7),
    surfaceContainer = Color.White,
    onSurfaceVariant = Color(0xFF6C6C70),
    error = Color(0xFFE5342B),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF3B95FF),
    onPrimary = Color.White,
    background = Color.Black,
    surface = Color.Black,
    surfaceContainer = Color(0xFF1C1C1E),
    onSurfaceVariant = Color(0xFF98989F),
    error = Color(0xFFFF5147),
)

@Composable
fun SatmuxTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
