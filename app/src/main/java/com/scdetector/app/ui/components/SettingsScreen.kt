package com.scdetector.app.ui.components

import android.os.Build
import android.system.Os
import android.system.OsConstants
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scdetector.app.BuildConfig
import com.scdetector.app.UnifiedHoneyBadgerReport

const val REPO_URL = "https://github.com/mingzun09/HoneyBadger-Detector"

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    report: UnifiedHoneyBadgerReport?,
    onOpenUrl: (String) -> Unit,
    onCopyText: (label: String, text: String, toast: String) -> Unit,
    onShareJson: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val pageSizeKb = remember {
        runCatching { (Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L).toInt() }.getOrDefault(4)
    }
    val abi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }

    LazyColumn(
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
                                .size(46.dp)
                                .clip(MaterialShapes.Cookie9Sided.toShape())
                                .background(cs.primary),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = cs.onPrimary,
                                modifier = Modifier.size(24.dp),
                            )
                        }
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(
                                text = "HoneyBadger Detector",
                                style = MaterialTheme.typography.titleLargeEmphasized,
                                color = cs.onPrimaryContainer,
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
                        SettingsMiniPod("设备", "${Build.BRAND} ${Build.MODEL}", Modifier.weight(1.1f))
                        SettingsMiniPod("系统", "A${Build.VERSION.RELEASE} · API ${Build.VERSION.SDK_INT}", Modifier.weight(1f))
                        SettingsMiniPod("页粒度", "${pageSizeKb} KB", Modifier.weight(0.6f))
                    }
                }
            }
        }

        // 2. Disclaimer Card (Gemini Neon attribution & research-only statement)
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
                            text = "生成声明与免责说明",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = "本项目代码、架构与文档由 Gemini Neon 生成，仅供 Android 安全机制、系统完整性校验原理与兼容性工程研究学习参考，不代表任何正式、商业或生产级检测能力，亦不构成对任何设备的安全背书。",
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.5.sp),
                            color = cs.onTertiaryContainer.copy(alpha = 0.90f),
                        )
                    }
                }
            }
        }

        // 3. Project Introduction & Architecture Summary Card
        item(key = "intro") {
            SettingsSectionCard(title = "软件简介与架构") {
                Text(
                    text = "面向 Android 13–18（ARM64, 无 Root untrusted_app 沙盒, Seccomp=2）的确定性系统不变量研究框架。采用「6 阶段归拢式快照 + 分段式隔离挑衅」流水线，零路径黑名单、零高噪全局时间侧信道。",
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp, lineHeight = 17.sp),
                    color = cs.onSurfaceVariant,
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                SettingsKvRow("覆盖领域", "TEE/KeyMint · Zygisk/Bionic/HMA · VFS/元模块 · 内核/SELinux")
                SettingsKvRow("执行架构", "Phase 0–2 归拢快照 + Phase 3–5 独立 fork() / :probe_b2 / AppZygote")
                SettingsKvRow("兼容范围", "Android 13–18 (API 33–38) · GKI 5.10–6.18+ · 4KB/16KB 页 · ARMv8–v9")
                SettingsKvRow("权限边界", "零 Root · 零特殊权限 · 仅公开 SDK/NDK 与系统合法接口")
            }
        }

        // 4. Repository, Open-Source License & Data Sources Card
        item(key = "repo_and_sources") {
            SettingsSectionCard(title = "项目地址与开源信息") {
                SettingsActionRow(
                    icon = Icons.Rounded.Code,
                    title = "GitHub 仓库",
                    subtitle = REPO_URL,
                    onClick = { onOpenUrl(REPO_URL) },
                    trailing = {
                        Row {
                            IconButton(
                                onClick = { onCopyText("RepoURL", REPO_URL, "已复制项目地址") },
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "复制链接",
                                    tint = cs.primary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                            IconButton(
                                onClick = { onOpenUrl(REPO_URL) },
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                    contentDescription = "打开仓库",
                                    tint = cs.primary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                    },
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                SettingsActionRow(
                    icon = Icons.Rounded.Gavel,
                    title = "开源协议",
                    subtitle = "MIT License",
                    onClick = { onCopyText("License", "MIT License — $REPO_URL", "已复制协议信息") },
                )
                HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                SettingsActionRow(
                    icon = Icons.Rounded.Description,
                    title = "规范依据与数据来源",
                    subtitle = "Google android/keyattestation (2016–2026 roots.json) · AOSP Bionic/Keystore2/SEPolicy · Linux 5.10–6.18+ · 开源社区误报基线（详见 docs/REFERENCES_AND_SOURCES.md）",
                    onClick = { onOpenUrl("$REPO_URL/blob/main/docs/REFERENCES_AND_SOURCES.md") },
                )
            }
        }

        // 5. Runtime Diagnostics & Latest Report Export Card
        item(key = "runtime_diag") {
            SettingsSectionCard(title = "运行态信息与报告导出") {
                if (report != null) {
                    SettingsKvRow("最近判定", "${report.overallVerdict} (T1=${report.totalTier1Hits}, Score=${report.totalScore}/100)")
                    SettingsKvRow("进程沙盒", "PID ${report.pid} · UID ${report.uid} · Seccomp ${report.seccompMode}/${report.seccompFilters}")
                    SettingsKvRow("SELinux 域", report.selinuxCtx.ifBlank { "-" })
                    SettingsKvRow("内核版本", report.unameRelease.ifBlank { "-" })
                    SettingsKvRow("探针数量", "${report.findings.size} 项（JSON ${report.rawJson.length} B）")
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilledTonalButton(
                            onClick = {
                                onCopyText(
                                    "HoneyBadgerReport",
                                    report.rawJson,
                                    "已复制完整 JSON (${report.rawJson.length} B)",
                                )
                            },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(vertical = 8.dp),
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("复制完整 JSON", style = MaterialTheme.typography.labelMedium)
                        }
                        FilledTonalButton(
                            onClick = { onShareJson(report.rawJson) },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(vertical = 8.dp),
                        ) {
                            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("分享报告", style = MaterialTheme.typography.labelMedium)
                        }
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
                            text = "尚未执行本次探测；在「检测」页点击「开始探测」后将在此显示完整沙盒与导出选项。",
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
