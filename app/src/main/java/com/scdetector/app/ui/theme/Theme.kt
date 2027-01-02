package com.scdetector.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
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
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Unified Material 3 Expressive spatial rhythm tokens.
 * Enforces clear separation between page margins, section boundaries, and intra-group items.
 */
object ExpressiveSpacing {
    val PageHorizontalCompact = 14.dp
    val PageHorizontalWide = 24.dp
    val SectionGap = 12.dp
    val CardGap = 9.dp
    val GroupItemGap = 3.dp
    val HeroPadding = 14.dp
    val CardPadding = 12.dp
    val InnerPadding = 12.dp
    val BottomFabClearance = 92.dp
}

/**
 * Material 3 Expressive segmented/grouped list card shapes:
 * clean outer corners (18dp) with subtle inner seams (6dp) for compact visual grouping.
 */
object ExpressiveGroupShapes {
    val Single: Shape = RoundedCornerShape(18.dp)
    val Top: Shape = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 6.dp, bottomEnd = 6.dp)
    val Middle: Shape = RoundedCornerShape(6.dp)
    val Bottom: Shape = RoundedCornerShape(topStart = 6.dp, topEnd = 6.dp, bottomStart = 18.dp, bottomEnd = 18.dp)

    fun forIndex(index: Int, total: Int): Shape = when {
        total <= 1 -> Single
        index == 0 -> Top
        index == total - 1 -> Bottom
        else -> Middle
    }
}

/**
 * Tonal surface ladder calibrated for both custom and Material You dynamic schemes:
 * - Light mode: soft tinted canvas (`surfaceContainerLow`) + crisp elevated white cards (`surfaceContainerLowest`)
 * - Dark mode: deep dark canvas (`surface`) + subtly lifted tonal cards (`surfaceContainerLow`)
 */
fun ColorScheme.isLightPalette(): Boolean = background.luminance() > 0.5f

fun ColorScheme.expressiveCanvas(): Color =
    if (isLightPalette()) surfaceContainerLow else surface

fun ColorScheme.expressiveCard(): Color =
    if (isLightPalette()) surfaceContainerLowest else surfaceContainerLow

fun ColorScheme.expressiveInset(): Color =
    if (isLightPalette()) surfaceContainerLow else surfaceContainerHigh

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
    background = Color(0xFFF6F8FC),
    onBackground = Color(0xFF171C23),
    surface = Color(0xFFF6F8FC),
    onSurface = Color(0xFF171C23),
    surfaceVariant = Color(0xFFE0E5EF),
    onSurfaceVariant = Color(0xFF434955),
    outline = Color(0xFF737A87),
    outlineVariant = Color(0xFFC4CAD6),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF1F4FA),
    surfaceContainer = Color(0xFFEAEEF6),
    surfaceContainerHigh = Color(0xFFE3E8F2),
    surfaceContainerHighest = Color(0xFFDCE2EE),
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
    surfaceContainerLow = Color(0xFF171C26),
    surfaceContainer = Color(0xFF1D2330),
    surfaceContainerHigh = Color(0xFF252C3B),
    surfaceContainerHighest = Color(0xFF2F3749),
)

private val ExpressiveShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val BaseTypo = Typography()

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
private val ExpressiveTypography = Typography(
    displaySmall = BaseTypo.displaySmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
    headlineMedium = BaseTypo.headlineMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.25).sp),
    headlineSmall = BaseTypo.headlineSmall.copy(fontWeight = FontWeight.SemiBold, lineHeight = 32.sp),
    titleLarge = BaseTypo.titleLarge.copy(fontSize = 20.sp, fontWeight = FontWeight.SemiBold, lineHeight = 26.sp),
    titleMedium = BaseTypo.titleMedium.copy(fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, lineHeight = 22.sp),
    titleSmall = BaseTypo.titleSmall.copy(fontSize = 13.5.sp, lineHeight = 19.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = BaseTypo.bodyLarge.copy(fontSize = 14.5.sp, lineHeight = 21.sp),
    bodyMedium = BaseTypo.bodyMedium.copy(fontSize = 13.sp, lineHeight = 19.sp),
    bodySmall = BaseTypo.bodySmall.copy(fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = BaseTypo.labelLarge.copy(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = BaseTypo.labelMedium.copy(fontSize = 11.5.sp, lineHeight = 15.sp, fontWeight = FontWeight.Medium),
    labelSmall = BaseTypo.labelSmall.copy(fontSize = 11.sp, lineHeight = 14.sp, fontWeight = FontWeight.Medium),
    headlineMediumEmphasized = BaseTypo.headlineMediumEmphasized.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp),
    headlineSmallEmphasized = BaseTypo.headlineSmallEmphasized.copy(fontSize = 21.sp, fontWeight = FontWeight.Bold, lineHeight = 27.sp),
    titleLargeEmphasized = BaseTypo.titleLargeEmphasized.copy(fontSize = 19.5.sp, fontWeight = FontWeight.Bold, lineHeight = 25.sp),
    titleMediumEmphasized = BaseTypo.titleMediumEmphasized.copy(fontSize = 16.sp, fontWeight = FontWeight.Bold, lineHeight = 22.sp),
    labelLargeEmphasized = BaseTypo.labelLargeEmphasized.copy(fontSize = 13.sp, fontWeight = FontWeight.Bold),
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
