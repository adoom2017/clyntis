package org.clyntis.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object ClyntisColors {
    val BrandBlue = Color(0xFF007AFF)
    val ConnectedGreen = Color(0xFF34C759)
    val WarningOrange = Color(0xFFFF9500)
    val DangerRed = Color(0xFFFF3B30)

    val LightBackground = Color(0xFFF2F2F7)
    val LightSurface = Color(0xFFFFFFFF)
    val LightSurfaceVariant = Color(0xFFE5E5EA)

    val DarkBackground = Color(0xFF000000)
    val DarkSurface = Color(0xFF1C1C1E)
    val DarkSurfaceVariant = Color(0xFF2C2C2E)
}

private val LightColors = lightColorScheme(
    primary = ClyntisColors.BrandBlue,
    onPrimary = Color.White,
    secondary = Color(0xFF5856D6),
    background = ClyntisColors.LightBackground,
    onBackground = Color(0xFF1C1C1E),
    surface = ClyntisColors.LightSurface,
    onSurface = Color(0xFF1C1C1E),
    surfaceVariant = ClyntisColors.LightSurfaceVariant,
    onSurfaceVariant = Color(0xFF636366),
    error = ClyntisColors.DangerRed,
    onError = Color.White,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF0A84FF),
    onPrimary = Color.White,
    secondary = Color(0xFF5E5CE6),
    background = ClyntisColors.DarkBackground,
    onBackground = Color(0xFFF2F2F7),
    surface = ClyntisColors.DarkSurface,
    onSurface = Color(0xFFF2F2F7),
    surfaceVariant = ClyntisColors.DarkSurfaceVariant,
    onSurfaceVariant = Color(0xFFAEAEB2),
    error = Color(0xFFFF453A),
    onError = Color.White,
)

@Composable
fun ClyntisTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
