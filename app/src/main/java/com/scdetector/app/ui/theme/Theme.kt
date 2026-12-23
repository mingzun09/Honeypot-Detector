package com.scdetector.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightExpressiveColors = lightColorScheme(
    primary = Color(0xFF1A56B5),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD8E5FF),
    onPrimaryContainer = Color(0xFF001B46),
    secondary = Color(0xFF3E5F74),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCDE5F7),
    onSecondaryContainer = Color(0xFF061E2C),
    tertiary = Color(0xFF126B56),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFB7F1DD),
    onTertiaryContainer = Color(0xFF002117),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    background = Color(0xFFF8FAFE),
    onBackground = Color(0xFF171C23),
    surface = Color(0xFFF8FAFE),
    onSurface = Color(0xFF171C23),
    surfaceVariant = Color(0xFFE0E5EF),
    onSurfaceVariant = Color(0xFF434955),
    outline = Color(0xFF737A87),
    outlineVariant = Color(0xFFC4CAD6),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF2F5FB),
    surfaceContainer = Color(0xFFECEFF6),
    surfaceContainerHigh = Color(0xFFE5EAF3),
    surfaceContainerHighest = Color(0xFFDFE4EE),
)

private val DarkExpressiveColors = darkColorScheme(
    primary = Color(0xFFADC6FF),
    onPrimary = Color(0xFF002D6E),
    primaryContainer = Color(0xFF103F91),
    onPrimaryContainer = Color(0xFFD8E5FF),
    secondary = Color(0xFFAAC9DE),
    onSecondary = Color(0xFF113344),
    secondaryContainer = Color(0xFF28495C),
    onSecondaryContainer = Color(0xFFCDE5F7),
    tertiary = Color(0xFF88D5BC),
    onTertiary = Color(0xFF00382B),
    tertiaryContainer = Color(0xFF005140),
    onTertiaryContainer = Color(0xFFB7F1DD),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF0F131A),
    onBackground = Color(0xFFE2E6EE),
    surface = Color(0xFF0F131A),
    onSurface = Color(0xFFE2E6EE),
    surfaceVariant = Color(0xFF434955),
    onSurfaceVariant = Color(0xFFC3C9D6),
    outline = Color(0xFF8D93A0),
    outlineVariant = Color(0xFF3E4552),
    surfaceContainerLowest = Color(0xFF0A0D13),
    surfaceContainerLow = Color(0xFF161B24),
    surfaceContainer = Color(0xFF1C212D),
    surfaceContainerHigh = Color(0xFF252B39),
    surfaceContainerHighest = Color(0xFF2F3647),
)

private val ExpressiveShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(36.dp),
)

private val BaseTypo = Typography()

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
private val ExpressiveTypography = Typography(
    displaySmall = BaseTypo.displaySmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
    headlineMedium = BaseTypo.headlineMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.25).sp),
    headlineSmall = BaseTypo.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
    titleLarge = BaseTypo.titleLarge.copy(fontWeight = FontWeight.SemiBold),
    titleMedium = BaseTypo.titleMedium.copy(fontWeight = FontWeight.Medium),
    headlineMediumEmphasized = BaseTypo.headlineMediumEmphasized.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp),
    headlineSmallEmphasized = BaseTypo.headlineSmallEmphasized.copy(fontWeight = FontWeight.Bold),
    titleLargeEmphasized = BaseTypo.titleLargeEmphasized.copy(fontWeight = FontWeight.Bold),
    titleMediumEmphasized = BaseTypo.titleMediumEmphasized.copy(fontWeight = FontWeight.SemiBold),
    labelLargeEmphasized = BaseTypo.labelLargeEmphasized.copy(fontWeight = FontWeight.SemiBold),
)

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun HoneyBadgerExpressiveTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkExpressiveColors
        else -> LightExpressiveColors
    }

    MaterialExpressiveTheme(
        colorScheme = colorScheme,
        motionScheme = MotionScheme.expressive(),
        shapes = ExpressiveShapes,
        typography = ExpressiveTypography,
        content = content,
    )
}
