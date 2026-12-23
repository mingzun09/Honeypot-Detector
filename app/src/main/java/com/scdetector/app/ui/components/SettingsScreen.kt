package com.scdetector.app.ui.components

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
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
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scdetector.app.BuildConfig
import com.scdetector.app.R
import com.scdetector.app.UnifiedHoneyBadgerReport
import com.scdetector.app.UpdateCheckState
import com.scdetector.app.UpdateChecker
import com.scdetector.app.ui.i18n.ProbeLocalizer
import com.scdetector.app.ui.theme.ThemeMode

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
) {
    val cs = MaterialTheme.colorScheme
    val context = LocalContext.current
    val isZh = ProbeLocalizer.isChinese(LocalConfiguration.current)
    val cookie9Shape = MaterialShapes.Cookie9Sided.toShape()
    val pageSizeKb = remember {
        runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L }.getOrDefault(4L)
    }
    val abi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }

    val themeLabels = mapOf(
        ThemeMode.SYSTEM to stringResource(R.string.theme_system),
        ThemeMode.LIGHT to stringResource(R.string.theme_light),
        ThemeMode.DARK to stringResource(R.string.theme_dark),
    )
    val copiedRepoToast = stringResource(R.string.toast_copied_repo)
    val copiedLicenseToast = stringResource(R.string.toast_copied_license)
    val copiedUpdateUrlToast = stringResource(R.string.toast_copied_update_url)
    val copiedSha256Toast = stringResource(R.string.toast_copied_sha256)

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // 1. Compact App Identity & Version Card
        item(key = "app_identity") {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = cs.primaryContainer.copy(alpha = 0.55f),
                contentColor = cs.onPrimaryContainer,
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(cookie9Shape)
                                .background(cs.primary),
                            contentAlignment = Alignment.Center,
                        ) {
                            Image(
                                painter = painterResource(R.drawable.ic_launcher_foreground),
                                contentDescription = null,
                                modifier = Modifier.size(56.dp),
                            )
                        }
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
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
                                    containerColor = cs.onPrimaryContainer.copy(alpha = 0.12f),
                                    contentColor = cs.onPrimaryContainer,
                                    compact = true,
                                )
                                StatusPill(
                                    text = abi,
                                    containerColor = cs.onPrimaryContainer.copy(alpha = 0.12f),
                                    contentColor = cs.onPrimaryContainer,
                                    compact = true,
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        SettingsMiniPod(stringResource(R.string.settings_pod_device), "${Build.BRAND} ${Build.MODEL}", Modifier.weight(1.1f))
                        SettingsMiniPod(stringResource(R.string.settings_pod_os), "A${Build.VERSION.RELEASE} · API ${Build.VERSION.SDK_INT}", Modifier.weight(1f))
                        SettingsMiniPod(stringResource(R.string.settings_pod_page), "${pageSizeKb} KB", Modifier.weight(0.6f))
                    }
                }
            }
        }

        // 2. Manual Update Check (update.json) Card
        item(key = "app_update") {
            SettingsSectionCard(title = stringResource(R.string.settings_section_update)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.SystemUpdate,
                        contentDescription = null,
                        tint = cs.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = stringResource(R.string.settings_update_current_fmt, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = cs.onSurface,
                        )
                        Text(
                            text = stringResource(R.string.settings_update_hint),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                            color = cs.onSurfaceVariant,
                        )
                    }
                    FilledTonalButton(
                        onClick = onCheckUpdate,
                        enabled = updateState !is UpdateCheckState.Checking,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        if (updateState is UpdateCheckState.Checking) {
                            LoadingIndicator(modifier = Modifier.size(16.dp))
                        } else {
                            Text(
                                text = stringResource(R.string.btn_check_update),
                                style = MaterialTheme.typography.labelMedium,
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
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            StatusPill(
                                text = stringResource(R.string.update_status_latest),
                                containerColor = cs.secondaryContainer,
                                contentColor = cs.onSecondaryContainer,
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
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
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
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.sp),
                                color = cs.onSurfaceVariant,
                            )
                        }
                        if (info.sha256.isNotBlank() && info.sha256 != "PENDING_RELEASE_BUILD") {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(MaterialTheme.shapes.small)
                                    .clickable { onCopyText("ApkSha256", info.sha256, copiedSha256Toast) }
                                    .padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = "SHA-256: ${info.sha256.take(24)}…",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace, fontSize = 10.5.sp),
                                    color = cs.primary,
                                    modifier = Modifier.weight(1f),
                                )
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_details),
                                    tint = cs.primary,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilledTonalButton(
                                onClick = { onOpenUrl(info.apkUrl) },
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 8.dp),
                            ) {
                                Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(stringResource(R.string.btn_download_apk), style = MaterialTheme.typography.labelMedium)
                            }
                            OutlinedButton(
                                onClick = { onOpenUrl(info.releaseUrl) },
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 8.dp),
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(stringResource(R.string.btn_open_releases), style = MaterialTheme.typography.labelMedium)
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
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.sp),
                            color = cs.error,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = { onOpenUrl(UpdateChecker.RELEASES_URL) },
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 6.dp),
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(stringResource(R.string.btn_open_releases), style = MaterialTheme.typography.labelSmall)
                            }
                            OutlinedButton(
                                onClick = { onCopyText("UpdateJsonUrl", UpdateChecker.UPDATE_JSON_URL, copiedUpdateUrlToast) },
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 6.dp),
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.size(6.dp))
                                Text("update.json", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
        }

        // 3. Compact Appearance (System / Light / Dark + Dynamic Color) & Language Card
        item(key = "appearance") {
            SettingsSectionCard(title = stringResource(R.string.settings_section_appearance)) {
                ExpressiveSegmentedGroup(
                    items = ThemeMode.entries,
                    selected = themeMode,
                    labelOf = { themeLabels[it] ?: it.key },
                    onSelect = onThemeModeChange,
                )

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .toggleable(
                                value = dynamicColor,
                                role = Role.Switch,
                                onValueChange = onDynamicColorChange,
                            )
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Palette,
                            contentDescription = null,
                            tint = cs.primary,
                            modifier = Modifier.size(18.dp),
                        )
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                            Text(
                                text = stringResource(R.string.settings_dynamic_color),
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = cs.onSurface,
                            )
                            Text(
                                text = stringResource(R.string.settings_dynamic_color_sub),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                color = cs.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = dynamicColor,
                            onCheckedChange = null,
                        )
                    }
                }

                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                val canOpenAppLocale = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.small)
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
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Translate,
                        contentDescription = null,
                        tint = cs.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text(
                            text = stringResource(R.string.settings_language_label),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = cs.onSurface,
                        )
                        Text(
                            text = stringResource(
                                if (canOpenAppLocale) R.string.settings_language_tap_hint else R.string.settings_language_follow_sys,
                            ),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                            color = cs.onSurfaceVariant,
                        )
                    }
                    if (canOpenAppLocale) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = null,
                            tint = cs.onSurfaceVariant,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }

        // 3. Disclaimer Card (Gemini Neon attribution & research-only statement)
        item(key = "disclaimer") {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = cs.tertiaryContainer.copy(alpha = 0.55f),
                contentColor = cs.onTertiaryContainer,
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = null,
                        tint = cs.tertiary,
                        modifier = Modifier.size(18.dp).padding(top = 1.dp),
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = stringResource(R.string.settings_disclaimer_title),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = stringResource(R.string.settings_disclaimer_body),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.5.sp),
                            color = cs.onTertiaryContainer.copy(alpha = 0.90f),
                        )
                    }
                }
            }
        }

        // 4. Project Introduction & Architecture Summary Card
        item(key = "intro") {
            SettingsSectionCard(title = stringResource(R.string.settings_section_intro)) {
                Text(
                    text = stringResource(R.string.settings_intro_body),
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp, lineHeight = 17.sp),
                    color = cs.onSurfaceVariant,
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                SettingsKvRow(stringResource(R.string.settings_kv_domains), stringResource(R.string.settings_kv_domains_val))
                SettingsKvRow(stringResource(R.string.settings_kv_arch), stringResource(R.string.settings_kv_arch_val))
                SettingsKvRow(stringResource(R.string.settings_kv_compat), stringResource(R.string.settings_kv_compat_val))
                SettingsKvRow(stringResource(R.string.settings_kv_sandbox), stringResource(R.string.settings_kv_sandbox_val))
            }
        }

        // 5. Repository, Open-Source License & Data Sources Card
        item(key = "repo_and_sources") {
            SettingsSectionCard(title = stringResource(R.string.settings_section_repo)) {
                SettingsActionRow(
                    icon = Icons.Rounded.Code,
                    title = stringResource(R.string.settings_repo_title),
                    subtitle = REPO_URL,
                    onClick = { onOpenUrl(REPO_URL) },
                    trailing = {
                        Row {
                            IconButton(
                                onClick = { onCopyText("RepoURL", REPO_URL, copiedRepoToast) },
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_link),
                                    tint = cs.primary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                            IconButton(
                                onClick = { onOpenUrl(REPO_URL) },
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                    contentDescription = stringResource(R.string.cd_open_repo),
                                    tint = cs.primary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    },
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                SettingsActionRow(
                    icon = Icons.Rounded.Gavel,
                    title = stringResource(R.string.settings_license_title),
                    subtitle = "MIT License",
                    onClick = { onCopyText("License", "MIT License — $REPO_URL", copiedLicenseToast) },
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                val refDocPath = if (isZh) "docs/REFERENCES_AND_SOURCES.md" else "docs/REFERENCES_AND_SOURCES.en.md"
                SettingsActionRow(
                    icon = Icons.Rounded.Description,
                    title = stringResource(R.string.settings_sources_title),
                    subtitle = stringResource(R.string.settings_sources_sub),
                    onClick = { onOpenUrl("$REPO_URL/blob/main/$refDocPath") },
                )
            }
        }

        // 6. Runtime Diagnostics & Latest Report Export Card
        item(key = "runtime_diag") {
            SettingsSectionCard(title = stringResource(R.string.settings_section_runtime)) {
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
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilledTonalButton(
                            onClick = { onShareMarkdown(report) },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(vertical = 8.dp),
                        ) {
                            Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(stringResource(R.string.btn_share_report), style = MaterialTheme.typography.labelMedium)
                        }
                        FilledTonalButton(
                            onClick = { onCopyMarkdown(report) },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(vertical = 8.dp),
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(stringResource(R.string.btn_copy_md), style = MaterialTheme.typography.labelMedium)
                        }
                    }
                    OutlinedButton(
                        onClick = { onCopyText("HoneypotReport", report.rawJson, copiedJsonToast) },
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(vertical = 6.dp),
                    ) {
                        Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(stringResource(R.string.btn_copy_full_json), style = MaterialTheme.typography.labelSmall)
                    }
                } else {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Terminal,
                            contentDescription = null,
                            tint = cs.onSurfaceVariant,
                            modifier = Modifier.size(16.dp),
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

        item(key = "settings_bottom_spacer") { Spacer(Modifier.height(8.dp)) }
    }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = cs.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = cs.primary,
            )
            content()
        }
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
        shape = MaterialTheme.shapes.small,
        color = cs.surface.copy(alpha = 0.65f),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = cs.onSurfaceVariant,
                maxLines = 1,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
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
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = cs.onSurface,
            modifier = Modifier.weight(0.28f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.sp),
            color = cs.onSurfaceVariant,
            modifier = Modifier.weight(0.72f),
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
            .clip(MaterialTheme.shapes.small)
            .clickable(onClick = onClick)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = cs.primary,
            modifier = Modifier.size(18.dp),
        )
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = cs.onSurface,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontSize = 11.sp,
                    lineHeight = 15.sp,
                    fontFamily = if (subtitle.startsWith("http")) FontFamily.Monospace else FontFamily.Default,
                ),
                color = cs.onSurfaceVariant,
            )
        }
        trailing?.invoke()
    }
}
