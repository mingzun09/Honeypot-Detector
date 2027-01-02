package com.scdetector.app.ui.components

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scdetector.app.BuildConfig
import com.scdetector.app.R
import com.scdetector.app.UnifiedHoneyBadgerReport
import com.scdetector.app.UpdateCheckState
import com.scdetector.app.UpdateChecker
import com.scdetector.app.ui.i18n.ProbeLocalizer
import com.scdetector.app.ui.theme.ExpressiveGroupShapes
import com.scdetector.app.ui.theme.ExpressiveSpacing
import com.scdetector.app.ui.theme.ThemeMode
import com.scdetector.app.ui.theme.expressiveCard
import com.scdetector.app.ui.theme.expressiveInset
import com.scdetector.app.ui.theme.isLightPalette

private const val REPO_URL = "https://github.com/mingzun09/Honeypot-Detector"

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    report: UnifiedHoneyBadgerReport?,
    themeMode: ThemeMode,
    dynamicColor: Boolean,
    updateState: UpdateCheckState,
    onCheckUpdate: () -> Unit,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    onOpenUrl: (String) -> Unit,
    onCopyText: (label: String, text: String, toast: String) -> Unit,
    onCopyMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
    onShareMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    isWideTwoColumn: Boolean = false,
    horizontalPadding: Dp = ExpressiveSpacing.PageHorizontalCompact,
    maxContentWidth: Dp = Dp.Unspecified,
) {
    val pageSizeKb = remember {
        runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L }.getOrDefault(4L)
    }
    val abi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }

    if (isWideTwoColumn) {
        Box(
            modifier = modifier.fillMaxSize(),
            contentAlignment = Alignment.TopCenter,
        ) {
            Row(
                modifier = Modifier
                    .widthIn(max = if (maxContentWidth == Dp.Unspecified) 1040.dp else maxContentWidth)
                    .fillMaxSize()
                    .padding(horizontal = horizontalPadding, vertical = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(bottom = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.SectionGap),
                ) {
                    SettingsIdentityCard(abi = abi, pageSizeKb = pageSizeKb)
                    SettingsAppearanceAndUpdateGroup(
                        themeMode = themeMode,
                        dynamicColor = dynamicColor,
                        updateState = updateState,
                        onCheckUpdate = onCheckUpdate,
                        onThemeModeChange = onThemeModeChange,
                        onDynamicColorChange = onDynamicColorChange,
                        onOpenUrl = onOpenUrl,
                        onCopyText = onCopyText,
                    )
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(bottom = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.SectionGap),
                ) {
                    SettingsRuntimeGroup(
                        report = report,
                        onCopyText = onCopyText,
                        onCopyMarkdown = onCopyMarkdown,
                        onShareMarkdown = onShareMarkdown,
                    )
                    SettingsAboutAndDisclaimerGroup(
                        onOpenUrl = onOpenUrl,
                        onCopyText = onCopyText,
                    )
                }
            }
        }
        return
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        val widthMod = if (maxContentWidth != Dp.Unspecified) {
            Modifier.widthIn(max = maxContentWidth).fillMaxSize()
        } else {
            Modifier.fillMaxSize()
        }
        LazyColumn(
            state = listState,
            modifier = widthMod,
            contentPadding = PaddingValues(
                start = horizontalPadding,
                end = horizontalPadding,
                top = 12.dp,
                bottom = 28.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.SectionGap),
        ) {
            item(key = "app_identity") {
                SettingsIdentityCard(abi = abi, pageSizeKb = pageSizeKb)
            }
            item(key = "appearance_and_update") {
                SettingsAppearanceAndUpdateGroup(
                    themeMode = themeMode,
                    dynamicColor = dynamicColor,
                    updateState = updateState,
                    onCheckUpdate = onCheckUpdate,
                    onThemeModeChange = onThemeModeChange,
                    onDynamicColorChange = onDynamicColorChange,
                    onOpenUrl = onOpenUrl,
                    onCopyText = onCopyText,
                )
            }
            item(key = "runtime_diag") {
                SettingsRuntimeGroup(
                    report = report,
                    onCopyText = onCopyText,
                    onCopyMarkdown = onCopyMarkdown,
                    onShareMarkdown = onShareMarkdown,
                )
            }
            item(key = "about_and_disclaimer") {
                SettingsAboutAndDisclaimerGroup(
                    onOpenUrl = onOpenUrl,
                    onCopyText = onCopyText,
                )
            }
            item(key = "settings_bottom_spacer") { Spacer(Modifier.height(4.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
private fun SettingsIdentityCard(
    abi: String,
    pageSizeKb: Long,
) {
    val cs = MaterialTheme.colorScheme
    val cookie9Shape = MaterialShapes.Cookie9Sided.toShape()
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = cs.primaryContainer.copy(alpha = if (cs.isLightPalette()) 0.60f else 0.42f),
        contentColor = cs.onPrimaryContainer,
    ) {
        Column(
            modifier = Modifier.padding(ExpressiveSpacing.HeroPadding),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(46.dp)
                        .clip(cookie9Shape)
                        .background(cs.primary),
                    contentAlignment = Alignment.Center,
                ) {
                    Image(
                        painter = painterResource(R.drawable.ic_launcher_foreground),
                        contentDescription = null,
                        modifier = Modifier.size(54.dp),
                    )
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = stringResource(R.string.settings_app_title),
                        style = MaterialTheme.typography.titleMediumEmphasized,
                        color = cs.onPrimaryContainer,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        StatusPill(
                            text = "v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                            containerColor = cs.primary,
                            contentColor = cs.onPrimary,
                            compact = true,
                        )
                        StatusPill(
                            text = if (BuildConfig.DEBUG) "Debug" else "Release · 16KB",
                            containerColor = cs.onPrimaryContainer.copy(alpha = 0.14f),
                            contentColor = cs.onPrimaryContainer,
                            compact = true,
                        )
                        StatusPill(
                            text = abi,
                            containerColor = cs.onPrimaryContainer.copy(alpha = 0.14f),
                            contentColor = cs.onPrimaryContainer,
                            compact = true,
                        )
                    }
                }
            }

            // Roomy 2-column device & OS summary (zero crowding on narrow phones)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                SettingsMiniPod(
                    label = stringResource(R.string.settings_pod_device),
                    value = "${Build.BRAND} ${Build.MODEL}",
                    modifier = Modifier.weight(1f),
                )
                SettingsMiniPod(
                    label = stringResource(R.string.settings_pod_os),
                    value = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ${pageSizeKb}KB",
                    modifier = Modifier.weight(1.15f),
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SettingsAppearanceAndUpdateGroup(
    themeMode: ThemeMode,
    dynamicColor: Boolean,
    updateState: UpdateCheckState,
    onCheckUpdate: () -> Unit,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    onOpenUrl: (String) -> Unit,
    onCopyText: (label: String, text: String, toast: String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val context = LocalContext.current
    val isZh = ProbeLocalizer.isChinese(LocalConfiguration.current)
    val themeLabels = mapOf(
        ThemeMode.SYSTEM to stringResource(R.string.theme_system),
        ThemeMode.LIGHT to stringResource(R.string.theme_light),
        ThemeMode.DARK to stringResource(R.string.theme_dark),
    )
    val copiedUpdateUrlToast = stringResource(R.string.toast_copied_update_url)
    val copiedSha256Toast = stringResource(R.string.toast_copied_sha256)
    val hasDynamicColor = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val totalItems = if (hasDynamicColor) 4 else 3
    var itemIdx = 0

    Column {
        SectionGroupLabel(text = stringResource(R.string.settings_group_general))
        Column(verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.GroupItemGap)) {
            // Item 0: Theme Mode segmented selector
            SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(itemIdx++, totalItems)) {
                Column(
                    modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = stringResource(R.string.settings_section_appearance),
                        style = MaterialTheme.typography.titleSmall,
                        color = cs.onSurface,
                    )
                    ExpressiveSegmentedGroup(
                        items = ThemeMode.entries,
                        selected = themeMode,
                        labelOf = { themeLabels[it] ?: it.key },
                        onSelect = onThemeModeChange,
                    )
                }
            }

            // Item 1: Dynamic Color toggle (Android 12+)
            if (hasDynamicColor) {
                SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(itemIdx++, totalItems)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .toggleable(
                                value = dynamicColor,
                                role = Role.Switch,
                                onValueChange = onDynamicColorChange,
                            )
                            .heightIn(min = 50.dp)
                            .padding(horizontal = ExpressiveSpacing.CardPadding, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Palette,
                            contentDescription = null,
                            tint = cs.primary,
                            modifier = Modifier.size(19.dp),
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.settings_dynamic_color),
                                style = MaterialTheme.typography.titleSmall,
                                color = cs.onSurface,
                            )
                            Text(
                                text = stringResource(R.string.settings_dynamic_color_sub),
                                style = MaterialTheme.typography.bodySmall,
                                color = cs.onSurfaceVariant,
                            )
                        }
                        Switch(checked = dynamicColor, onCheckedChange = null)
                    }
                }
            }

            // Item 2: Language setting
            SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(itemIdx++, totalItems)) {
                val canOpenAppLocale = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(
                            if (canOpenAppLocale) {
                                Modifier.clickable {
                                    runCatching {
                                        val intent = Intent(Settings.ACTION_APP_LOCALE_SETTINGS).apply {
                                            data = Uri.fromParts("package", context.packageName, null)
                                        }
                                        context.startActivity(intent)
                                    }
                                }
                            } else {
                                Modifier
                            },
                        )
                        .heightIn(min = 50.dp)
                        .padding(horizontal = ExpressiveSpacing.CardPadding, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Translate,
                        contentDescription = null,
                        tint = cs.primary,
                        modifier = Modifier.size(19.dp),
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.settings_language_label),
                            style = MaterialTheme.typography.titleSmall,
                            color = cs.onSurface,
                        )
                        Text(
                            text = stringResource(
                                if (canOpenAppLocale) R.string.settings_language_tap_hint else R.string.settings_language_follow_sys,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                    }
                    if (canOpenAppLocale) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = null,
                            tint = cs.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }

            // Item 3: Manual Update Check
            SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(itemIdx, totalItems)) {
                Column(
                    modifier = Modifier
                        .padding(ExpressiveSpacing.CardPadding)
                        .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.SystemUpdate,
                            contentDescription = null,
                            tint = cs.primary,
                            modifier = Modifier.size(22.dp),
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.settings_update_current_fmt, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE),
                                style = MaterialTheme.typography.titleSmall,
                                color = cs.onSurface,
                            )
                            Text(
                                text = stringResource(R.string.settings_update_hint),
                                style = MaterialTheme.typography.bodySmall,
                                color = cs.onSurfaceVariant,
                            )
                        }
                        FilledTonalButton(
                            onClick = onCheckUpdate,
                            enabled = updateState !is UpdateCheckState.Checking,
                            modifier = Modifier.heightIn(min = 42.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            if (updateState is UpdateCheckState.Checking) {
                                LoadingIndicator(modifier = Modifier.size(18.dp))
                            } else {
                                Text(
                                    text = stringResource(R.string.btn_check_update),
                                    style = MaterialTheme.typography.labelLarge,
                                )
                            }
                        }
                    }

                    when (updateState) {
                        UpdateCheckState.Idle, UpdateCheckState.Checking -> Unit

                        is UpdateCheckState.UpToDate -> {
                            val info = updateState.info
                            HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                StatusPill(
                                    text = stringResource(R.string.update_status_latest),
                                    containerColor = cs.tertiaryContainer,
                                    contentColor = cs.onTertiaryContainer,
                                    compact = true,
                                )
                                Text(
                                    text = "v${info.version} (${info.versionCode}) · ${info.releaseDate}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                    color = cs.onSurfaceVariant,
                                )
                            }
                        }

                        is UpdateCheckState.UpdateAvailable -> {
                            val info = updateState.info
                            val notes = if (isZh) info.changelogZh.ifEmpty { info.changelogEn } else info.changelogEn.ifEmpty { info.changelogZh }
                            HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                StatusPill(
                                    text = stringResource(R.string.update_status_available_fmt, info.version),
                                    containerColor = cs.primary,
                                    contentColor = cs.onPrimary,
                                    compact = true,
                                )
                                if (info.releaseDate.isNotBlank()) {
                                    Text(
                                        text = info.releaseDate,
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                        color = cs.onSurfaceVariant,
                                    )
                                }
                            }
                            notes.forEach { line ->
                                Text(
                                    text = "• $line",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = cs.onSurfaceVariant,
                                )
                            }
                            if (info.sha256.isNotBlank() && info.sha256 != "PENDING_RELEASE_BUILD") {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable { onCopyText("ApkSha256", info.sha256, copiedSha256Toast) }
                                        .heightIn(min = 44.dp)
                                        .padding(horizontal = 6.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = "SHA-256: ${info.sha256.take(24)}…",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                        color = cs.primary,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Icon(
                                        imageVector = Icons.Rounded.ContentCopy,
                                        contentDescription = stringResource(R.string.cd_copy_details),
                                        tint = cs.primary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                FilledTonalButton(
                                    onClick = { onOpenUrl(info.apkUrl) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text(stringResource(R.string.btn_download_apk), style = MaterialTheme.typography.labelLarge)
                                }
                                OutlinedButton(
                                    onClick = { onOpenUrl(info.releaseUrl) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text(stringResource(R.string.btn_open_releases), style = MaterialTheme.typography.labelLarge)
                                }
                            }
                        }

                        is UpdateCheckState.Error -> {
                            HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                            Text(
                                text = if (updateState.httpCode == 404 || updateState.httpCode == 401 || updateState.httpCode == 403) {
                                    stringResource(R.string.update_error_private_fmt, updateState.detail)
                                } else {
                                    stringResource(R.string.update_error_network_fmt, updateState.detail)
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = cs.error,
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { onOpenUrl(UpdateChecker.RELEASES_URL) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text(stringResource(R.string.btn_open_releases), style = MaterialTheme.typography.labelMedium)
                                }
                                OutlinedButton(
                                    onClick = { onCopyText("UpdateJsonUrl", UpdateChecker.UPDATE_JSON_URL, copiedUpdateUrlToast) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text("update.json", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsRuntimeGroup(
    report: UnifiedHoneyBadgerReport?,
    onCopyText: (label: String, text: String, toast: String) -> Unit,
    onCopyMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
    onShareMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Column {
        SectionGroupLabel(text = stringResource(R.string.settings_section_runtime))
        SettingsGroupItemSurface(shape = ExpressiveGroupShapes.Single) {
            Column(
                modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (report != null) {
                    val copiedJsonToast = stringResource(R.string.toast_copied_json_fmt, report.rawJson.length)
                    SettingsKvRow(
                        stringResource(R.string.settings_kv_verdict),
                        "${report.overallVerdict} (T1=${report.totalTier1Hits}, Score=${report.totalScore}/100)",
                    )
                    SettingsKvRow(
                        stringResource(R.string.settings_kv_sandbox_proc),
                        "PID ${report.pid} · UID ${report.uid} · Seccomp ${report.seccompMode}/${report.seccompFilters}",
                    )
                    SettingsKvRow(stringResource(R.string.settings_kv_selinux), report.selinuxCtx.ifBlank { "-" })
                    SettingsKvRow(stringResource(R.string.settings_kv_kernel), report.unameRelease.ifBlank { "-" })
                    SettingsKvRow(
                        stringResource(R.string.settings_kv_probes),
                        stringResource(R.string.settings_probes_count_fmt, report.findings.size, report.rawJson.length),
                    )
                    Spacer(Modifier.height(2.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        FilledTonalButton(
                            onClick = { onShareMarkdown(report) },
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                        ) {
                            Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(stringResource(R.string.btn_share_report), style = MaterialTheme.typography.labelLarge)
                        }
                        FilledTonalButton(
                            onClick = { onCopyMarkdown(report) },
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(stringResource(R.string.btn_copy_md), style = MaterialTheme.typography.labelLarge)
                        }
                    }
                    OutlinedButton(
                        onClick = { onCopyText("HoneypotReport", report.rawJson, copiedJsonToast) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) {
                        Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(stringResource(R.string.btn_copy_full_json), style = MaterialTheme.typography.labelLarge)
                    }
                } else {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Terminal,
                            contentDescription = null,
                            tint = cs.onSurfaceVariant,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = stringResource(R.string.settings_no_scan_yet),
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SettingsAboutAndDisclaimerGroup(
    onOpenUrl: (String) -> Unit,
    onCopyText: (label: String, text: String, toast: String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val isZh = ProbeLocalizer.isChinese(LocalConfiguration.current)
    val copiedRepoToast = stringResource(R.string.toast_copied_repo)
    val copiedLicenseToast = stringResource(R.string.toast_copied_license)
    var archExpanded by rememberSaveable { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.CardGap)) {
        Column {
            SectionGroupLabel(text = stringResource(R.string.settings_group_about))
            Column(verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.GroupItemGap)) {
                // Item 0: GitHub Repository
                SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(0, 4)) {
                    SettingsActionRow(
                        icon = Icons.Rounded.Code,
                        title = stringResource(R.string.settings_repo_title),
                        subtitle = REPO_URL,
                        onClick = { onOpenUrl(REPO_URL) },
                        trailing = {
                            Row {
                                IconButton(onClick = { onCopyText("RepoURL", REPO_URL, copiedRepoToast) }) {
                                    Icon(
                                        imageVector = Icons.Rounded.ContentCopy,
                                        contentDescription = stringResource(R.string.cd_copy_link),
                                        tint = cs.primary,
                                        modifier = Modifier.size(19.dp),
                                    )
                                }
                                IconButton(onClick = { onOpenUrl(REPO_URL) }) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                        contentDescription = stringResource(R.string.cd_open_repo),
                                        tint = cs.primary,
                                        modifier = Modifier.size(19.dp),
                                    )
                                }
                            }
                        },
                    )
                }

                // Item 1: License
                SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(1, 4)) {
                    SettingsActionRow(
                        icon = Icons.Rounded.Gavel,
                        title = stringResource(R.string.settings_license_title),
                        subtitle = "MIT License",
                        onClick = { onCopyText("License", "MIT License — $REPO_URL", copiedLicenseToast) },
                    )
                }

                // Item 2: References & Sources
                SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(2, 4)) {
                    val refDocPath = if (isZh) "docs/REFERENCES_AND_SOURCES.md" else "docs/REFERENCES_AND_SOURCES.en.md"
                    SettingsActionRow(
                        icon = Icons.Rounded.Description,
                        title = stringResource(R.string.settings_sources_title),
                        subtitle = stringResource(R.string.settings_sources_sub),
                        onClick = { onOpenUrl("$REPO_URL/blob/main/$refDocPath") },
                    )
                }

                // Item 3: Project Overview & Expandable Architecture Spec
                SettingsGroupItemSurface(shape = ExpressiveGroupShapes.forIndex(3, 4)) {
                    Column(
                        modifier = Modifier
                            .padding(ExpressiveSpacing.CardPadding)
                            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.settings_section_intro),
                            style = MaterialTheme.typography.titleSmall,
                            color = cs.onSurface,
                        )
                        Text(
                            text = stringResource(R.string.settings_intro_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { archExpanded = !archExpanded }
                                .heightIn(min = 42.dp)
                                .padding(horizontal = 4.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(
                                    if (archExpanded) R.string.settings_arch_collapse else R.string.settings_arch_expand,
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                color = cs.primary,
                                modifier = Modifier.weight(1f),
                            )
                            Icon(
                                imageVector = if (archExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = null,
                                tint = cs.primary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        AnimatedVisibility(visible = archExpanded) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                                SettingsKvRow(stringResource(R.string.settings_kv_domains), stringResource(R.string.settings_kv_domains_val))
                                SettingsKvRow(stringResource(R.string.settings_kv_arch), stringResource(R.string.settings_kv_arch_val))
                                SettingsKvRow(stringResource(R.string.settings_kv_compat), stringResource(R.string.settings_kv_compat_val))
                                SettingsKvRow(stringResource(R.string.settings_kv_sandbox), stringResource(R.string.settings_kv_sandbox_val))
                            }
                        }
                    }
                }
            }
        }

        // Calm, legible research disclaimer card
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = ExpressiveGroupShapes.Single,
            color = cs.tertiaryContainer.copy(alpha = if (cs.isLightPalette()) 0.58f else 0.42f),
            contentColor = cs.onTertiaryContainer,
        ) {
            Row(
                modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    tint = cs.tertiary,
                    modifier = Modifier.size(20.dp).padding(top = 1.dp),
                )
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = stringResource(R.string.settings_disclaimer_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = cs.onTertiaryContainer,
                    )
                    Text(
                        text = stringResource(R.string.settings_disclaimer_body),
                        style = MaterialTheme.typography.bodySmall.copy(lineHeight = 19.sp),
                        color = cs.onTertiaryContainer.copy(alpha = 0.90f),
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsGroupItemSurface(
    shape: Shape,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = shape,
        color = MaterialTheme.colorScheme.expressiveCard(),
    ) {
        content()
    }
}

@Composable
private fun SettingsMiniPod(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = cs.expressiveCard().copy(alpha = if (cs.isLightPalette()) 0.85f else 0.65f),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = cs.onSurfaceVariant,
                maxLines = 1,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = FontFamily.Monospace,
                ),
                color = cs.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun SettingsKvRow(key: String, value: String) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
            color = cs.onSurface,
            modifier = Modifier.weight(0.30f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = cs.onSurfaceVariant,
            modifier = Modifier.weight(0.70f),
        )
    }
}

@Composable
private fun SettingsActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    trailing: (@Composable () -> Unit)? = null,
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .heightIn(min = 50.dp)
            .padding(horizontal = ExpressiveSpacing.CardPadding, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = cs.primary,
            modifier = Modifier.size(19.dp),
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = cs.onSurface,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = if (subtitle.startsWith("http")) FontFamily.Monospace else FontFamily.Default,
                ),
                color = cs.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        trailing?.invoke()
    }
}
