package com.scdetector.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.ButtonGroupDefaults
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalToggleButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.ToggleButtonDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scdetector.app.AttestationTelemetry
import com.scdetector.app.DomainSummary
import com.scdetector.app.HoneyBadgerFinding
import com.scdetector.app.UnifiedHoneyBadgerReport
import org.json.JSONArray
import org.json.JSONObject

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun <T> ExpressiveSegmentedGroup(
    items: List<T>,
    selected: T,
    labelOf: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(ButtonGroupDefaults.ConnectedSpaceBetween),
    ) {
        items.forEachIndexed { index, item ->
            val isChecked = item == selected
            val shapes = when {
                items.size == 1 -> ToggleButtonDefaults.shapesFor(ToggleButtonDefaults.MinHeight)
                index == 0 -> ButtonGroupDefaults.connectedLeadingButtonShapes()
                index == items.lastIndex -> ButtonGroupDefaults.connectedTrailingButtonShapes()
                else -> ButtonGroupDefaults.connectedMiddleButtonShapes()
            }
            FilledTonalToggleButton(
                checked = isChecked,
                onCheckedChange = { checked -> if (checked) onSelect(item) },
                shapes = shapes,
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp),
            ) {
                Text(
                    text = labelOf(item),
                    style = if (isChecked) {
                        MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold)
                    } else {
                        MaterialTheme.typography.labelMedium
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun StatusPill(
    text: String,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier,
    compact: Boolean = false,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = containerColor,
        contentColor = contentColor,
    ) {
        Text(
            text = text,
            style = if (compact) {
                MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
            } else {
                MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold)
            },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(
                horizontal = if (compact) 7.dp else 8.dp,
                vertical = if (compact) 2.dp else 3.dp,
            ),
        )
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ExpressiveScanningCard(modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ContainedLoadingIndicator(modifier = Modifier.size(38.dp))
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "正在执行 6 阶段蜜獾探针流水线",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = "依次执行零污染快照、VFS、KeyMint 矩阵、Binder AIDL 与隔离进程探测…",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.85f),
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ExpressiveIntroCard(modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(MaterialShapes.Cookie9Sided.toShape())
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Column {
                    Text(
                        text = "无 Root 蜜獾系统完整性研究",
                        style = MaterialTheme.typography.titleMediumEmphasized,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "4 大技术域 · 26 组探针 · 6 阶段归拢/分段零污染流水线",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            IntroPillarRow(
                icon = Icons.Rounded.Key,
                shape = MaterialShapes.SoftBurst.toShape(),
                title = "TEE / KeyMint / Keystore2 (A1–A7)",
                desc = "AttestKey 双引擎、Google 2016–2026 根与 AKI↔SKI、Tag 710–717 + Vulkan GPU、libbinder_ndk AIDL、StrongBox 槽位与持久哨兵。",
            )
            IntroPillarRow(
                icon = Icons.Rounded.Memory,
                shape = MaterialShapes.Clover4Leaf.toShape(),
                title = "Zygisk / Bionic / HMA-OSS (B1–B8)",
                desc = "RELRO CoW + ARMv9 BTI、无 UI 进程 Linker LIFO、atexit 回调、VMA↔Linker 闭环、全量 GOT/.text、Settings↔adbd 裂脑与锚点 UID。",
            )
            IntroPillarRow(
                icon = Icons.Rounded.Security,
                shape = MaterialShapes.Cookie7Sided.toShape(),
                title = "VFS / 元模块与内核底座 (C1–C6 · D1–D5)",
                desc = "EROFS statx/getdents64、子进程 mmap+W_OK、renameat2、STATX_MNT_ID_UNIQUE、AppZygote SELinux、property_info 差集与 [vdso]/__NR_truncate。",
            )
        }
    }
}

@Composable
private fun IntroPillarRow(
    icon: ImageVector,
    shape: Shape,
    title: String,
    desc: String,
) {
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(30.dp)
                .clip(shape)
                .background(MaterialTheme.colorScheme.secondaryContainer),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.size(16.dp),
            )
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(title, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
            Text(desc, style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun ExpressiveHeroVerdictCard(
    report: UnifiedHoneyBadgerReport,
    elapsedMs: Long,
    onDomainClick: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val containerColor = when (report.overallVerdict) {
        "CLEAN" -> cs.tertiaryContainer
        "SUSPICIOUS" -> cs.secondaryContainer
        else -> cs.errorContainer
    }
    val onContainerColor = when (report.overallVerdict) {
        "CLEAN" -> cs.onTertiaryContainer
        "SUSPICIOUS" -> cs.onSecondaryContainer
        else -> cs.onErrorContainer
    }
    val badgeBg = when (report.overallVerdict) {
        "CLEAN" -> cs.tertiary
        "SUSPICIOUS" -> cs.secondary
        else -> cs.error
    }
    val badgeFg = when (report.overallVerdict) {
        "CLEAN" -> cs.onTertiary
        "SUSPICIOUS" -> cs.onSecondary
        else -> cs.onError
    }
    val badgeShape = when (report.overallVerdict) {
        "CLEAN" -> MaterialShapes.Cookie9Sided.toShape()
        "SUSPICIOUS" -> MaterialShapes.SoftBurst.toShape()
        else -> MaterialShapes.Gem.toShape()
    }
    val badgeIcon = when (report.overallVerdict) {
        "CLEAN" -> Icons.Rounded.VerifiedUser
        "SUSPICIOUS" -> Icons.Rounded.GppMaybe
        else -> Icons.Rounded.GppBad
    }
    val heroTitle = when (report.overallVerdict) {
        "CLEAN" -> "环境纯净 · 全域通过"
        "SUSPICIOUS" -> "发现启发式异常信号"
        else -> "检出 ${report.totalTier1Hits} 项硬不变量突破"
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
        shape = MaterialTheme.shapes.medium,
        color = containerColor,
        contentColor = onContainerColor,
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
                        .size(44.dp)
                        .clip(badgeShape)
                        .background(badgeBg),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = badgeIcon,
                        contentDescription = null,
                        tint = badgeFg,
                        modifier = Modifier.size(22.dp),
                    )
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = heroTitle,
                        style = MaterialTheme.typography.titleLargeEmphasized,
                        color = onContainerColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "风险 ${report.totalScore}/100 · UID ${report.uid} · Seccomp ${report.seccompMode}/${report.seccompFilters}",
                        style = MaterialTheme.typography.labelSmall,
                        color = onContainerColor.copy(alpha = 0.85f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                StatusPill("T1: ${report.totalTier1Hits}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                StatusPill("探针: ${report.findings.size}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                StatusPill("ELF: ${report.elfLibsChecked}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                StatusPill("RO: ${report.roFilesScanned}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                val secStr = if (elapsedMs >= 1000L) String.format("%.1fs", elapsedMs / 1000.0) else "${elapsedMs}ms"
                StatusPill(secStr, onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
            }

            HorizontalDivider(color = onContainerColor.copy(alpha = 0.14f))

            // 3-column compact domain tiles (saves ~45% vertical space vs 3 tall stacked rows)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                report.domains.forEach { dom ->
                    DomainCompactTile(
                        domain = dom,
                        onContainerColor = onContainerColor,
                        onClick = { onDomainClick(dom.key) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

@Composable
private fun DomainCompactTile(
    domain: DomainSummary,
    onContainerColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val (pillBg, pillFg, icon) = when (domain.verdict) {
        "CLEAN" -> Triple(cs.tertiary, cs.onTertiary, Icons.Rounded.CheckCircle)
        "SUSPICIOUS" -> Triple(cs.secondary, cs.onSecondary, Icons.Rounded.WarningAmber)
        "UNAVAILABLE" -> Triple(cs.outline, cs.surface, Icons.Rounded.Shield)
        else -> Triple(cs.error, cs.onError, Icons.Rounded.BugReport)
    }
    val shortTitle = when (domain.key) {
        "attestation" -> "证书链/TEE"
        "zygisk" -> "Zygisk/ART"
        "ksu" -> "KSU/内核"
        else -> domain.title
    }
    val badgeText = when (domain.verdict) {
        "CLEAN" -> "通过"
        "UNAVAILABLE" -> "跳过"
        "SUSPICIOUS" -> "S:${domain.score}"
        else -> "T1:${domain.tier1Hits}"
    }

    Surface(
        modifier = modifier
            .clip(MaterialTheme.shapes.small)
            .clickable(onClick = onClick),
        shape = MaterialTheme.shapes.small,
        color = onContainerColor.copy(alpha = 0.08f),
        contentColor = onContainerColor,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = pillBg,
                    modifier = Modifier.size(14.dp),
                )
                Text(
                    text = shortTitle,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            StatusPill(
                text = badgeText,
                containerColor = pillBg,
                contentColor = pillFg,
                compact = true,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ExpressiveAttestationCard(
    telemetry: AttestationTelemetry,
    kernelRelease: String,
    onCopyTelemetry: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
        shape = MaterialTheme.shapes.medium,
        color = cs.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(MaterialShapes.Clover4Leaf.toShape())
                        .background(cs.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        tint = cs.onPrimaryContainer,
                        modifier = Modifier.size(16.dp),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "硬件密钥认证遥测",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = cs.onSurface,
                    )
                    Text(
                        text = telemetry.rootClassification,
                        style = MaterialTheme.typography.labelSmall,
                        color = cs.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = if (expanded) "收起" else "展开",
                    tint = cs.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                TelemetryPod(
                    label = "安全级别",
                    value = telemetry.attestationSecLevel,
                    sub = "v${telemetry.attestationVersion}/${telemetry.keyMintVersion}",
                    modifier = Modifier.weight(1f),
                )
                TelemetryPod(
                    label = "启动校验",
                    value = telemetry.verifiedBootState,
                    sub = if (telemetry.deviceLocked == true) "Locked" else "Unlocked",
                    modifier = Modifier.weight(1f),
                )
                TelemetryPod(
                    label = "密钥矩阵",
                    value = "${if (telemetry.teeEcOk) "EC" else "-"}·${if (telemetry.teeRsaOk) "RSA" else "-"}·${if (telemetry.strongBoxOk) "SB" else "-"}",
                    sub = "${telemetry.chainLength}级 · DER ${if (telemetry.derOrderValid) "OK" else "ERR"}",
                    modifier = Modifier.weight(1f),
                )
            }

            // Expanded section: NEVER truncate — show every single full hex hash & hardware property!
            AnimatedVisibility(visible = expanded) {
                val rawBlock = buildString {
                    appendLine("Root       : ${telemetry.rootClassification}")
                    appendLine("VBH (TEE)  : ${telemetry.verifiedBootHashHex.ifBlank { "(none)" }}")
                    appendLine("vbmeta     : ${telemetry.propVbmetaDigest.ifBlank { "(none)" }}")
                    appendLine("VBK (TEE)  : ${telemetry.verifiedBootKeyHex.ifBlank { "(none)" }}")
                    appendLine("prop VBK   : ${telemetry.propVbmetaPubKeyDigest.ifBlank { "(none)" }}")
                    appendLine("Patches    : OS=${telemetry.osPatchLevel ?: "-"}  Boot=${telemetry.bootPatchLevel ?: "-"}  Vendor=${telemetry.vendorPatchLevel ?: "-"}")
                    appendLine("ModHash724 : ${telemetry.hasModuleHash}   OSVer=${telemetry.osVersion ?: "-"}   DER=${telemetry.derOrderValid}")
                    append("Kernel     : $kernelRelease")
                }
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = cs.surfaceContainerHigh,
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "完整 RootOfTrust 与内核指纹明细",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = cs.primary,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = { onCopyTelemetry(rawBlock) },
                                modifier = Modifier.size(28.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "复制明细",
                                    tint = cs.primary,
                                    modifier = Modifier.size(15.dp),
                                )
                            }
                        }
                        SelectionContainer {
                            Text(
                                text = rawBlock,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    lineHeight = 16.sp,
                                ),
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TelemetryPod(
    label: String,
    value: String,
    sub: String,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.small,
        color = cs.surfaceContainerHigh,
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
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                ),
                color = cs.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = sub,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, fontFamily = FontFamily.Monospace),
                color = cs.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

private fun formatDurationLabel(durationUs: Long): String = when {
    durationUs <= 0L -> ""
    durationUs < 1000L -> "${durationUs}us"
    durationUs < 1_000_000L -> String.format("%.1fms", durationUs / 1000.0)
    else -> String.format("%.2fs", durationUs / 1_000_000.0)
}

private fun parseRawEvidenceRows(rawJson: String?): List<Pair<String, String>> {
    if (rawJson.isNullOrBlank()) return emptyList()
    return runCatching {
        val obj = JSONObject(rawJson)
        val rows = mutableListOf<Pair<String, String>>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.opt(k)
            val formatted = when (v) {
                is JSONObject -> v.toString(2)
                is JSONArray -> v.toString()
                null, JSONObject.NULL -> "null"
                is String -> v.ifEmpty { "(empty)" }
                else -> v.toString()
            }
            rows += k to formatted
        }
        rows
    }.getOrDefault(emptyList())
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun ExpressiveFindingCard(
    finding: HoneyBadgerFinding,
    onCopyEvidence: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var expanded by rememberSaveable(finding.id) {
        mutableStateOf(finding.verdict == "DETECTED" || finding.verdict == "SUSPICIOUS")
    }
    val cs = MaterialTheme.colorScheme

    val (cardBg, badgeBg, badgeFg, badgeShape, icon) = when (finding.verdict) {
        "DETECTED" -> Tuple5(
            cs.errorContainer.copy(alpha = 0.42f),
            cs.error,
            cs.onError,
            MaterialShapes.Gem.toShape(),
            Icons.Rounded.GppBad,
        )
        "SUSPICIOUS" -> Tuple5(
            cs.secondaryContainer.copy(alpha = 0.50f),
            cs.secondary,
            cs.onSecondary,
            MaterialShapes.SoftBurst.toShape(),
            Icons.Rounded.WarningAmber,
        )
        "UNAVAILABLE" -> Tuple5(
            cs.surfaceContainerLow,
            cs.surfaceContainerHighest,
            cs.onSurfaceVariant,
            MaterialShapes.Cookie7Sided.toShape(),
            Icons.Rounded.Shield,
        )
        else -> Tuple5(
            cs.surfaceContainerLow,
            cs.tertiaryContainer,
            cs.onTertiaryContainer,
            MaterialShapes.Cookie9Sided.toShape(),
            Icons.Rounded.CheckCircle,
        )
    }

    val domainText = when {
        finding.domain == "attestation" -> "证书链/TEE"
        finding.domain.startsWith("zygisk_") -> "Zygisk/ART"
        finding.domain.startsWith("ksu_") -> "KSU/内核"
        else -> finding.domain
    }
    val shortVerdict = when (finding.verdict) {
        "CLEAN" -> "通过"
        "UNAVAILABLE" -> "不可用"
        "SUSPICIOUS" -> if (finding.score > 0) "疑 +${finding.score}" else "可疑"
        else -> if (finding.score > 0) "命中 +${finding.score}" else "命中"
    }
    val durStr = formatDurationLabel(finding.durationUs)
    val rawRows = remember(finding.rawEvidence) { parseRawEvidenceRows(finding.rawEvidence) }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec())
            .clip(MaterialTheme.shapes.medium)
            .clickable { expanded = !expanded },
        shape = MaterialTheme.shapes.medium,
        color = cardBg,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Compact collapsed header (saves ~45% vertical space while keeping clear hierarchy)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(badgeShape)
                        .background(badgeBg),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = badgeFg,
                        modifier = Modifier.size(16.dp),
                    )
                }

                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        if (finding.code.isNotEmpty()) {
                            StatusPill(
                                text = finding.code,
                                containerColor = cs.surfaceContainerHighest,
                                contentColor = cs.primary,
                                compact = true,
                            )
                        }
                        Text(
                            text = finding.title,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = cs.onSurface,
                            maxLines = if (expanded) Int.MAX_VALUE else 1,
                            overflow = if (expanded) TextOverflow.Clip else TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (!expanded) {
                        Text(
                            text = finding.summary,
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp),
                            color = cs.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        val metaLine = buildString {
                            append(if (finding.tier == 1) "T1" else "T2")
                            append(" · ")
                            append(domainText)
                            append(" · P")
                            append(finding.phase)
                            if (durStr.isNotEmpty()) {
                                append(" · ")
                                append(durStr)
                            }
                            if (rawRows.isNotEmpty()) {
                                append(" · ")
                                append("${rawRows.size} 项取证字段")
                            }
                        }
                        Text(
                            text = metaLine,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                            ),
                            color = cs.onSurfaceVariant.copy(alpha = 0.78f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    StatusPill(
                        text = shortVerdict,
                        containerColor = badgeBg,
                        contentColor = badgeFg,
                        compact = true,
                    )
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (expanded) "收起" else "展开",
                        tint = cs.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            // Expanded Content: ZERO truncation! Show full summary, full metadata, full evidence & ALL raw fields!
            AnimatedVisibility(visible = expanded) {
                val copyBundle = buildString {
                    appendLine("[${finding.code.ifEmpty { "-" }}] ${finding.id} (${finding.verdict}, T${finding.tier}, +${finding.score})")
                    appendLine("Title    : ${finding.title}")
                    appendLine("Domain   : ${finding.domain} | Phase: P${finding.phase} | Isolation: ${finding.isolation}${if (durStr.isNotEmpty()) " | Time: $durStr" else ""}")
                    appendLine("Summary  : ${finding.summary}")
                    if (finding.evidence.isNotBlank()) {
                        appendLine("Evidence : ${finding.evidence}")
                    }
                    if (!finding.rawEvidence.isNullOrBlank()) {
                        val pretty = runCatching { JSONObject(finding.rawEvidence).toString(2) }.getOrDefault(finding.rawEvidence)
                        appendLine("RawEvidence:")
                        append(pretty)
                    }
                }

                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    // 1. Full metadata badges
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        StatusPill(
                            text = if (finding.tier == 1) "Tier 1 硬不变量" else "Tier 2 启发式",
                            containerColor = cs.surfaceContainerHigh,
                            contentColor = cs.onSurface,
                            compact = true,
                        )
                        StatusPill(
                            text = domainText,
                            containerColor = cs.surfaceContainerHigh,
                            contentColor = cs.onSurfaceVariant,
                            compact = true,
                        )
                        StatusPill(
                            text = "Phase ${finding.phase} · ${finding.isolation}",
                            containerColor = cs.surfaceContainerHigh,
                            contentColor = cs.onSurfaceVariant,
                            compact = true,
                        )
                        if (durStr.isNotEmpty()) {
                            StatusPill(
                                text = durStr,
                                containerColor = cs.surfaceContainerHigh,
                                contentColor = cs.primary,
                                compact = true,
                            )
                        }
                    }

                    // 2. Full untruncated summary + evidence + structured raw telemetry
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = cs.surfaceContainerHighest.copy(alpha = 0.78f),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "完整取证明细 · ${finding.id}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = cs.primary,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    onClick = { onCopyEvidence(copyBundle) },
                                    modifier = Modifier.size(28.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.ContentCopy,
                                        contentDescription = "复制完整取证",
                                        tint = cs.primary,
                                        modifier = Modifier.size(15.dp),
                                    )
                                }
                            }

                            SelectionContainer {
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    // Full summary (never ellipsized)
                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Text(
                                            text = "结论摘要",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            color = cs.onSurface,
                                        )
                                        Text(
                                            text = finding.summary,
                                            style = MaterialTheme.typography.bodySmall.copy(lineHeight = 17.sp),
                                            color = cs.onSurfaceVariant,
                                        )
                                    }

                                    // Full evidence string (never ellipsized)
                                    if (finding.evidence.isNotBlank()) {
                                        HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.5f))
                                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                            Text(
                                                text = "核心证据串",
                                                style = MaterialTheme.typography.labelSmall,
                                                fontWeight = FontWeight.SemiBold,
                                                color = cs.onSurface,
                                            )
                                            Text(
                                                text = finding.evidence,
                                                style = MaterialTheme.typography.bodySmall.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 11.sp,
                                                    lineHeight = 16.sp,
                                                ),
                                                color = cs.onSurfaceVariant,
                                            )
                                        }
                                    }

                                    // Full rawEvidence key-value telemetry (shows EVERY field collected, even on CLEAN!)
                                    if (rawRows.isNotEmpty()) {
                                        HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.5f))
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(
                                                text = "原始采样字段 (${rawRows.size} 项)",
                                                style = MaterialTheme.typography.labelSmall,
                                                fontWeight = FontWeight.SemiBold,
                                                color = cs.onSurface,
                                            )
                                            rawRows.forEach { (k, v) ->
                                                if (v.contains('\n')) {
                                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                        Text(
                                                            text = k,
                                                            style = MaterialTheme.typography.labelSmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontWeight = FontWeight.SemiBold,
                                                                fontSize = 11.sp,
                                                            ),
                                                            color = cs.primary,
                                                        )
                                                        Text(
                                                            text = v,
                                                            style = MaterialTheme.typography.bodySmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontSize = 10.5.sp,
                                                                lineHeight = 15.sp,
                                                            ),
                                                            color = cs.onSurfaceVariant,
                                                            modifier = Modifier.padding(start = 8.dp),
                                                        )
                                                    }
                                                } else {
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth(),
                                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                        verticalAlignment = Alignment.Top,
                                                    ) {
                                                        Text(
                                                            text = k,
                                                            style = MaterialTheme.typography.labelSmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontSize = 11.sp,
                                                            ),
                                                            color = cs.primary,
                                                            modifier = Modifier.weight(0.44f),
                                                        )
                                                        Text(
                                                            text = v,
                                                            style = MaterialTheme.typography.bodySmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontSize = 11.sp,
                                                                lineHeight = 15.sp,
                                                            ),
                                                            color = cs.onSurfaceVariant,
                                                            modifier = Modifier.weight(0.56f),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class Tuple5<A, B, C, D, E>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D,
    val fifth: E,
)
