package com.scdetector.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearWavyProgressIndicator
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
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scdetector.app.AttestationTelemetry
import com.scdetector.app.DomainSummary
import com.scdetector.app.HoneyBadgerFinding
import com.scdetector.app.R
import com.scdetector.app.UnifiedHoneyBadgerReport
import com.scdetector.app.ui.i18n.ProbeLocalizer
import com.scdetector.app.ui.theme.ExpressiveGroupShapes
import com.scdetector.app.ui.theme.ExpressiveSpacing
import com.scdetector.app.ui.theme.expressiveCard
import com.scdetector.app.ui.theme.expressiveInset
import com.scdetector.app.ui.theme.isLightPalette
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

@Composable
fun SectionGroupLabel(
    text: String,
    color: Color = MaterialTheme.colorScheme.primary,
    modifier: Modifier = Modifier,
) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
        color = color,
        modifier = modifier.padding(start = 4.dp, top = 2.dp, bottom = 4.dp),
    )
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun <T> ExpressiveSegmentedGroup(
    items: List<T>,
    selected: T,
    labelOf: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val fontScale = LocalDensity.current.fontScale
    if (fontScale >= 1.15f && items.size >= 4) {
        // Under large accessibility font scales, switch to horizontally scrollable FilterChips so labels never clip.
        Row(
            modifier = modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items.forEach { item ->
                val isChecked = item == selected
                FilterChip(
                    selected = isChecked,
                    onClick = { onSelect(item) },
                    label = {
                        Text(
                            text = labelOf(item),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                        )
                    },
                )
            }
        }
        return
    }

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
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 38.dp),
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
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
                MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
            } else {
                MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold)
            },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(
                horizontal = if (compact) 8.dp else 10.dp,
                vertical = if (compact) 2.dp else 3.dp,
            ),
        )
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ExpressiveScanningCard(
    stageKey: String = "",
    elapsedSec: Int = 0,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val titleText = stringResource(R.string.scanning_title)
    val subText = when (stageKey) {
        "native" -> stringResource(R.string.scanning_stage_native)
        "rkpd_fallback" -> stringResource(R.string.scanning_stage_rkpd_fallback)
        "fanout" -> stringResource(R.string.scanning_stage_fanout)
        else -> stringResource(R.string.scanning_subtitle)
    }
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = cs.secondaryContainer,
        contentColor = cs.onSecondaryContainer,
    ) {
        Column(
            modifier = Modifier.padding(ExpressiveSpacing.HeroPadding),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ContainedLoadingIndicator(modifier = Modifier.size(38.dp))
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = titleText,
                        style = MaterialTheme.typography.titleSmall,
                        color = cs.onSecondaryContainer,
                    )
                    Text(
                        text = subText,
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSecondaryContainer.copy(alpha = 0.85f),
                    )
                }
                if (elapsedSec > 0) {
                    StatusPill(
                        text = "${elapsedSec}s",
                        containerColor = cs.onSecondaryContainer.copy(alpha = 0.14f),
                        contentColor = cs.onSecondaryContainer,
                        compact = true,
                    )
                }
            }
            LinearWavyProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = cs.secondary,
                trackColor = cs.onSecondaryContainer.copy(alpha = 0.16f),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun ExpressiveIntroCard(modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    val cookie9Shape = MaterialShapes.Cookie9Sided.toShape()
    val pillars = listOf(
        Triple(
            Icons.Rounded.Key,
            stringResource(R.string.intro_pillar_att_title),
            stringResource(R.string.intro_pillar_att_desc),
        ),
        Triple(
            Icons.Rounded.Memory,
            stringResource(R.string.intro_pillar_zygisk_title),
            stringResource(R.string.intro_pillar_zygisk_desc),
        ),
        Triple(
            Icons.Rounded.Security,
            stringResource(R.string.intro_pillar_ksu_title),
            stringResource(R.string.intro_pillar_ksu_desc),
        ),
    )

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.CardGap),
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.medium,
            color = cs.primaryContainer.copy(alpha = if (cs.isLightPalette()) 0.60f else 0.42f),
            contentColor = cs.onPrimaryContainer,
        ) {
            Row(
                modifier = Modifier.padding(ExpressiveSpacing.HeroPadding),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(cookie9Shape)
                        .background(cs.primary),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = cs.onPrimary,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = stringResource(R.string.intro_title),
                        style = MaterialTheme.typography.titleMediumEmphasized,
                        color = cs.onPrimaryContainer,
                    )
                    Text(
                        text = stringResource(R.string.intro_subtitle),
                        style = MaterialTheme.typography.labelSmall,
                        color = cs.onPrimaryContainer.copy(alpha = 0.85f),
                    )
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.GroupItemGap)) {
            pillars.forEachIndexed { idx, (icon, title, desc) ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = ExpressiveGroupShapes.forIndex(idx, pillars.size),
                    color = cs.expressiveCard(),
                ) {
                    Row(
                        modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(cs.secondaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = cs.onSecondaryContainer,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = title,
                                style = MaterialTheme.typography.titleSmall,
                                color = cs.onSurface,
                            )
                            Text(
                                text = desc,
                                style = MaterialTheme.typography.bodySmall,
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalLayoutApi::class)
@Composable
fun ExpressiveHeroVerdictCard(
    report: UnifiedHoneyBadgerReport,
    elapsedMs: Long,
    selectedDomainKey: String = "all",
    onDomainClick: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var envExpanded by rememberSaveable { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    val containerColor = when (report.overallVerdict) {
        "CLEAN" -> cs.tertiaryContainer
        "SUSPICIOUS" -> cs.secondaryContainer
        "UNAVAILABLE" -> cs.surfaceContainerHigh
        else -> cs.errorContainer
    }
    val onContainerColor = when (report.overallVerdict) {
        "CLEAN" -> cs.onTertiaryContainer
        "SUSPICIOUS" -> cs.onSecondaryContainer
        "UNAVAILABLE" -> cs.onSurfaceVariant
        else -> cs.onErrorContainer
    }
    val badgeBg = when (report.overallVerdict) {
        "CLEAN" -> cs.tertiary
        "SUSPICIOUS" -> cs.secondary
        "UNAVAILABLE" -> cs.outline
        else -> cs.error
    }
    val badgeFg = when (report.overallVerdict) {
        "CLEAN" -> cs.onTertiary
        "SUSPICIOUS" -> cs.onSecondary
        "UNAVAILABLE" -> cs.surface
        else -> cs.onError
    }
    val badgeShape = when (report.overallVerdict) {
        "CLEAN" -> MaterialShapes.Cookie9Sided.toShape()
        "SUSPICIOUS" -> MaterialShapes.SoftBurst.toShape()
        "UNAVAILABLE" -> MaterialShapes.Cookie7Sided.toShape()
        else -> MaterialShapes.Gem.toShape()
    }
    val badgeIcon = when (report.overallVerdict) {
        "CLEAN" -> Icons.Rounded.VerifiedUser
        "SUSPICIOUS" -> Icons.Rounded.GppMaybe
        "UNAVAILABLE" -> Icons.Rounded.Shield
        else -> Icons.Rounded.GppBad
    }
    val heroTitle = when (report.overallVerdict) {
        "CLEAN" -> stringResource(R.string.hero_clean)
        "SUSPICIOUS" -> stringResource(R.string.hero_suspicious)
        "UNAVAILABLE" -> stringResource(R.string.hero_unavailable)
        else -> stringResource(R.string.hero_detected_fmt, report.totalTier1Hits)
    }
    val secStr = if (elapsedMs >= 1000L) {
        String.format(Locale.US, "%.1fs", elapsedMs / 1000.0)
    } else {
        "${elapsedMs}ms"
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
            modifier = Modifier.padding(ExpressiveSpacing.HeroPadding),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Layer 1: Compact Expressive verdict header (tapping toggles low-level telemetry pills)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable { envExpanded = !envExpanded },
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
                        text = "${stringResource(R.string.hero_score_fmt, report.totalScore)} · ${stringResource(R.string.pill_probes_fmt, report.findings.size)} · $secStr",
                        style = MaterialTheme.typography.labelSmall,
                        color = onContainerColor.copy(alpha = 0.85f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Icon(
                    imageVector = if (envExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = stringResource(if (envExpanded) R.string.cd_collapse else R.string.cd_expand),
                    tint = onContainerColor.copy(alpha = 0.72f),
                    modifier = Modifier.size(20.dp),
                )
            }

            // Optional progressive telemetry strip (collapsed by default so Hero stays compact!)
            AnimatedVisibility(visible = envExpanded) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    StatusPill("T1: ${report.totalTier1Hits}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                    StatusPill("UID: ${report.uid}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                    StatusPill("Seccomp: ${report.seccompMode}/${report.seccompFilters}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                    StatusPill("ELF: ${report.elfLibsChecked}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                    StatusPill("RO: ${report.roFilesScanned}", onContainerColor.copy(alpha = 0.12f), onContainerColor, compact = true)
                }
            }

            // Layer 2: Compact 3-domain tiles (full domain titles, zero ellipsis!)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                report.domains.forEach { dom ->
                    DomainCompactTile(
                        domain = dom,
                        selected = selectedDomainKey == dom.key,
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
    selected: Boolean,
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
        "attestation" -> stringResource(R.string.domain_short_attestation)
        "zygisk" -> stringResource(R.string.domain_short_zygisk)
        "ksu" -> stringResource(R.string.domain_short_ksu)
        else -> domain.title
    }
    val badgeText = when (domain.verdict) {
        "CLEAN" -> stringResource(R.string.badge_clean)
        "UNAVAILABLE" -> stringResource(R.string.badge_unavailable)
        "SUSPICIOUS" -> "S:${domain.score}"
        else -> "T1:${domain.tier1Hits}"
    }
    val tileShape = RoundedCornerShape(12.dp)

    Surface(
        modifier = modifier
            .clip(tileShape)
            .clickable(onClick = onClick),
        shape = tileShape,
        color = onContainerColor.copy(alpha = if (selected) 0.16f else 0.08f),
        contentColor = onContainerColor,
        border = if (selected) BorderStroke(1.5.dp, onContainerColor.copy(alpha = 0.55f)) else null,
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
                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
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
    val rawBlock = remember(telemetry, kernelRelease) {
        buildString {
            appendLine("BootClass  : ${telemetry.bootStateClass}")
            appendLine("Root       : ${telemetry.rootClassification}")
            appendLine("RKP Info   : entity=${telemetry.rkpAttestedEntity.ifBlank { "(none)" }}  vb_state=${telemetry.rkpVbState.ifBlank { "(none)" }}")
            appendLine("Google CRL : ${telemetry.crlStatus}")
            appendLine("VBH (TEE)  : ${telemetry.verifiedBootHashHex.ifBlank { "(none)" }}")
            appendLine("vbmeta     : ${telemetry.propVbmetaDigest.ifBlank { "(none)" }}")
            appendLine("VBK (TEE)  : ${telemetry.verifiedBootKeyHex.ifBlank { "(none)" }}")
            appendLine("prop VBK   : ${telemetry.propVbmetaPubKeyDigest.ifBlank { "(none)" }}")
            appendLine("Patches    : OS=${telemetry.osPatchLevel ?: "-"}  Boot=${telemetry.bootPatchLevel ?: "-"}  Vendor=${telemetry.vendorPatchLevel ?: "-"}")
            appendLine("ModHash724 : ${telemetry.hasModuleHash}   OSVer=${telemetry.osVersion ?: "-"}   DER=${telemetry.derOrderValid}")
            append("Kernel     : $kernelRelease")
        }
    }

    val bootPillColors = when {
        telemetry.bootStateClass.contains("GREEN", ignoreCase = true) && !telemetry.bootStateClass.contains("SPOOF", ignoreCase = true) ->
            cs.tertiaryContainer to cs.onTertiaryContainer
        telemetry.bootStateClass.contains("YELLOW", ignoreCase = true) || telemetry.bootStateClass.contains("UNPINNED", ignoreCase = true) ->
            cs.secondaryContainer to cs.onSecondaryContainer
        else -> cs.errorContainer to cs.onErrorContainer
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
        shape = ExpressiveGroupShapes.Single,
        color = cs.expressiveCard(),
    ) {
        Column(
            modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable { expanded = !expanded }
                    .heightIn(min = 40.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(10.dp))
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
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(1.dp),
                ) {
                    Text(
                        text = stringResource(R.string.att_card_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = cs.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${telemetry.bootStateClass} · ${telemetry.rootClassification}",
                        style = MaterialTheme.typography.labelSmall,
                        color = bootPillColors.second.takeIf { !telemetry.bootStateClass.contains("GREEN", ignoreCase = true) }
                            ?: cs.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = stringResource(if (expanded) R.string.cd_collapse else R.string.cd_expand),
                    tint = cs.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }

            // Clean compact 3-pod summary strip (2 lines per pod, zero clutter)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                TelemetryPod(
                    label = stringResource(R.string.att_pod_sec_level),
                    value = telemetry.attestationSecLevel,
                    modifier = Modifier.weight(1f),
                )
                TelemetryPod(
                    label = stringResource(R.string.att_pod_boot),
                    value = when (telemetry.deviceLocked) {
                        true -> stringResource(R.string.att_locked)
                        false -> stringResource(R.string.att_unlocked)
                        null -> telemetry.verifiedBootState
                    },
                    modifier = Modifier.weight(1f),
                )
                TelemetryPod(
                    label = stringResource(R.string.att_pod_matrix),
                    value = "${if (telemetry.teeEcOk) "EC" else "-"}·${if (telemetry.teeRsaOk) "RSA" else "-"}·${if (telemetry.strongBoxOk) "SB" else "-"}",
                    modifier = Modifier.weight(1f),
                )
            }

            AnimatedVisibility(visible = expanded) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = cs.expressiveInset(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(ExpressiveSpacing.InnerPadding),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.att_expanded_title),
                                style = MaterialTheme.typography.labelLarge,
                                color = cs.primary,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { onCopyTelemetry(rawBlock) }) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_details),
                                    tint = cs.primary,
                                    modifier = Modifier.size(19.dp),
                                )
                            }
                        }

                        SelectionContainer {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                StructuredKvRow("Boot / Lock", "${telemetry.verifiedBootState} · ${telemetry.bootStateClass}")
                                StructuredKvRow("Attest / KeyMint", "v${telemetry.attestationVersion} / v${telemetry.keyMintVersion} · ${stringResource(R.string.att_chain_der_fmt, telemetry.chainLength, if (telemetry.derOrderValid) "OK" else "ERR")}")
                                StructuredKvRow("RKP / CRL", "vb=${telemetry.rkpVbState.ifBlank { "-" }} · CRL=${telemetry.crlStatus}")
                                StructuredKvRow("Patches", "OS=${telemetry.osPatchLevel ?: "-"} · Boot=${telemetry.bootPatchLevel ?: "-"} · Vendor=${telemetry.vendorPatchLevel ?: "-"}")
                                StructuredKvRow("ModHash724", "${telemetry.hasModuleHash} · OSVer=${telemetry.osVersion ?: "-"}")
                                StructuredKvRow("Kernel", kernelRelease.ifBlank { "-" })

                                HorizontalDivider(
                                    modifier = Modifier.padding(vertical = 2.dp),
                                    color = cs.outlineVariant.copy(alpha = 0.45f),
                                )

                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = cs.expressiveCard(),
                                ) {
                                    Text(
                                        text = buildString {
                                            appendLine("VBH    : ${telemetry.verifiedBootHashHex.ifBlank { "(none)" }}")
                                            appendLine("vbmeta : ${telemetry.propVbmetaDigest.ifBlank { "(none)" }}")
                                            appendLine("VBK    : ${telemetry.verifiedBootKeyHex.ifBlank { "(none)" }}")
                                            append("pVBK   : ${telemetry.propVbmetaPubKeyDigest.ifBlank { "(none)" }}")
                                        },
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 11.5.sp,
                                            lineHeight = 17.sp,
                                        ),
                                        color = cs.onSurfaceVariant,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(10.dp),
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

@Composable
private fun StructuredKvRow(key: String, value: String) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
            color = cs.onSurface,
            modifier = Modifier.weight(0.36f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
            color = cs.onSurfaceVariant,
            modifier = Modifier.weight(0.64f),
        )
    }
}

@Composable
private fun TelemetryPod(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = cs.expressiveInset(),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                color = cs.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                ),
                color = cs.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

private fun formatDurationLabel(durationUs: Long): String = when {
    durationUs <= 0L -> ""
    durationUs < 1000L -> "${durationUs}us"
    durationUs < 1_000_000L -> String.format(Locale.US, "%.1fms", durationUs / 1000.0)
    else -> String.format(Locale.US, "%.2fs", durationUs / 1_000_000.0)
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

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun ExpressiveFindingCard(
    finding: HoneyBadgerFinding,
    onCopyEvidence: (String) -> Unit,
    modifier: Modifier = Modifier,
    shape: Shape = ExpressiveGroupShapes.Single,
) {
    var expanded by rememberSaveable(finding.id) { mutableStateOf(false) }
    var showAllRaw by rememberSaveable(finding.id) { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    val isLight = cs.isLightPalette()
    val config = LocalConfiguration.current
    val isZh = remember(config) { ProbeLocalizer.isChinese(config) }
    val displayTitle = remember(finding.id, finding.title, isZh) { ProbeLocalizer.title(finding, isZh) }
    val displaySummary = remember(finding.id, finding.summary, finding.verdict, isZh) { ProbeLocalizer.summary(finding, isZh) }
    val isAlert = finding.verdict == "DETECTED" || finding.verdict == "SUSPICIOUS"

    val (cardBg, badgeBg, badgeFg, icon) = when (finding.verdict) {
        "DETECTED" -> Tuple4(
            cs.errorContainer.copy(alpha = if (isLight) 0.50f else 0.36f),
            cs.error,
            cs.onError,
            Icons.Rounded.GppBad,
        )
        "SUSPICIOUS" -> Tuple4(
            cs.secondaryContainer.copy(alpha = if (isLight) 0.58f else 0.38f),
            cs.secondary,
            cs.onSecondary,
            Icons.Rounded.WarningAmber,
        )
        "UNAVAILABLE" -> Tuple4(
            cs.expressiveCard(),
            cs.surfaceContainerHighest,
            cs.onSurfaceVariant,
            Icons.Rounded.Shield,
        )
        else -> Tuple4(
            cs.expressiveCard(),
            cs.tertiaryContainer,
            cs.onTertiaryContainer,
            Icons.Rounded.CheckCircle,
        )
    }

    val domainText = when {
        finding.domain == "attestation" -> stringResource(R.string.domain_short_attestation)
        finding.domain.startsWith("zygisk_") -> stringResource(R.string.domain_short_zygisk)
        finding.domain.startsWith("ksu_") -> stringResource(R.string.domain_short_ksu)
        else -> finding.domain
    }
    val shortVerdict = when (finding.verdict) {
        "CLEAN" -> stringResource(R.string.verdict_clean)
        "UNAVAILABLE" -> stringResource(R.string.verdict_unavailable)
        "SUSPICIOUS" -> if (finding.score > 0) {
            stringResource(R.string.verdict_suspicious_score_fmt, finding.score)
        } else {
            stringResource(R.string.verdict_suspicious)
        }
        else -> if (finding.score > 0) {
            stringResource(R.string.verdict_detected_score_fmt, finding.score)
        } else {
            stringResource(R.string.verdict_detected)
        }
    }
    val durStr = formatDurationLabel(finding.durationUs)
    val rawRows = remember(finding.rawEvidence) { parseRawEvidenceRows(finding.rawEvidence) }
    val rawFieldsLabel = if (rawRows.isNotEmpty()) {
        stringResource(R.string.finding_fields_count_fmt, rawRows.size)
    } else {
        ""
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .clickable { expanded = !expanded }
            .animateContentSize(animationSpec = MaterialTheme.motionScheme.defaultSpatialSpec()),
        shape = shape,
        color = cardBg,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Compact primary row matching original height with reduced visual density
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(10.dp))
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

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (finding.code.isNotEmpty()) {
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = cs.surfaceContainerHighest,
                                contentColor = cs.primary,
                            ) {
                                Text(
                                    text = finding.code,
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontSize = 10.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                    ),
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                            }
                        }
                        Text(
                            text = displayTitle,
                            style = MaterialTheme.typography.titleSmall,
                            color = cs.onSurface,
                            maxLines = if (expanded) Int.MAX_VALUE else 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                    }

                    if (!expanded) {
                        // Show 1 concise summary line for alerts (preserving compact card height); keep passing rows at 2 lines.
                        if (isAlert) {
                            Text(
                                text = displaySummary,
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 16.sp),
                                color = cs.onSurface.copy(alpha = 0.82f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        val metaLine = buildString {
                            append(if (finding.tier == 1) "T1" else "T2")
                            append(" · ")
                            append(domainText)
                            if (durStr.isNotEmpty()) {
                                append(" · ")
                                append(durStr)
                            }
                            if (rawFieldsLabel.isNotEmpty() && !isAlert) {
                                append(" · ")
                                append(rawFieldsLabel)
                            }
                        }
                        Text(
                            text = metaLine,
                            style = MaterialTheme.typography.labelSmall,
                            color = cs.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    StatusPill(
                        text = shortVerdict,
                        containerColor = badgeBg,
                        contentColor = badgeFg,
                        compact = true,
                    )
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = stringResource(if (expanded) R.string.cd_collapse else R.string.cd_expand),
                        tint = cs.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            // Expanded progressive forensics panel
            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    // Clean metadata summary line instead of 4 redundant pill boxes
                    Text(
                        text = buildString {
                            append(stringResource(if (finding.tier == 1) R.string.tier1_label else R.string.tier2_label))
                            append(" · ")
                            append(domainText)
                            append(" · P")
                            append(finding.phase)
                            append(" (")
                            append(finding.isolation)
                            append(")")
                            if (durStr.isNotEmpty()) {
                                append(" · ")
                                append(durStr)
                            }
                        },
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        color = cs.onSurfaceVariant,
                    )

                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = cs.expressiveInset(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(ExpressiveSpacing.InnerPadding),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.finding_forensics_title_fmt, ProbeLocalizer.displayId(finding)),
                                    style = MaterialTheme.typography.labelLarge,
                                    color = cs.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    onClick = {
                                        val copyBundle = buildString {
                                            appendLine("[${finding.code.ifEmpty { "-" }}] ${ProbeLocalizer.displayId(finding)} (${finding.verdict}, T${finding.tier}, +${finding.score})")
                                            appendLine("Title    : $displayTitle")
                                            appendLine("Domain   : ${finding.domain} | Phase: P${finding.phase} | Isolation: ${finding.isolation}${if (durStr.isNotEmpty()) " | Time: $durStr" else ""}")
                                            appendLine("Summary  : $displaySummary")
                                            if (finding.evidence.isNotBlank()) {
                                                appendLine("Evidence : ${finding.evidence}")
                                            }
                                            if (!finding.rawEvidence.isNullOrBlank()) {
                                                val pretty = runCatching { JSONObject(finding.rawEvidence).toString(2) }.getOrDefault(finding.rawEvidence)
                                                appendLine("RawEvidence:")
                                                append(pretty)
                                            }
                                        }
                                        onCopyEvidence(copyBundle)
                                    },
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.ContentCopy,
                                        contentDescription = stringResource(R.string.cd_copy_forensics),
                                        tint = cs.primary,
                                        modifier = Modifier.size(19.dp),
                                    )
                                }
                            }

                            SelectionContainer {
                                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(
                                            text = stringResource(R.string.section_summary),
                                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                            color = cs.onSurface,
                                        )
                                        Text(
                                            text = displaySummary,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = cs.onSurfaceVariant,
                                        )
                                    }

                                    if (finding.evidence.isNotBlank()) {
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(
                                                text = stringResource(R.string.section_evidence),
                                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                                color = cs.onSurface,
                                            )
                                            Surface(
                                                shape = RoundedCornerShape(10.dp),
                                                color = cs.expressiveCard(),
                                            ) {
                                                Text(
                                                    text = finding.evidence,
                                                    style = MaterialTheme.typography.bodySmall.copy(
                                                        fontFamily = FontFamily.Monospace,
                                                        fontSize = 11.5.sp,
                                                        lineHeight = 17.sp,
                                                    ),
                                                    color = cs.onSurfaceVariant,
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .padding(10.dp),
                                                )
                                            }
                                        }
                                    }

                                    if (rawRows.isNotEmpty()) {
                                        HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.45f))
                                        val needsCollapse = rawRows.size > 6
                                        val displayedRows = if (needsCollapse && !showAllRaw) rawRows.take(4) else rawRows

                                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text(
                                                text = stringResource(R.string.section_raw_fields_fmt, rawRows.size),
                                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                                color = cs.onSurface,
                                            )
                                            displayedRows.forEach { (k, v) ->
                                                val stackVertically = v.contains('\n') || v.length > 36 || k.length > 22
                                                if (stackVertically) {
                                                    Column(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .padding(vertical = 2.dp),
                                                        verticalArrangement = Arrangement.spacedBy(2.dp),
                                                    ) {
                                                        Text(
                                                            text = k,
                                                            style = MaterialTheme.typography.labelSmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontWeight = FontWeight.SemiBold,
                                                            ),
                                                            color = cs.primary,
                                                        )
                                                        Text(
                                                            text = v,
                                                            style = MaterialTheme.typography.bodySmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontSize = 11.5.sp,
                                                                lineHeight = 17.sp,
                                                            ),
                                                            color = cs.onSurfaceVariant,
                                                            modifier = Modifier.padding(start = 8.dp),
                                                        )
                                                    }
                                                } else {
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .padding(vertical = 1.dp),
                                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                                        verticalAlignment = Alignment.Top,
                                                    ) {
                                                        Text(
                                                            text = k,
                                                            style = MaterialTheme.typography.labelSmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontWeight = FontWeight.Medium,
                                                            ),
                                                            color = cs.primary,
                                                            modifier = Modifier.weight(0.45f),
                                                        )
                                                        Text(
                                                            text = v,
                                                            style = MaterialTheme.typography.bodySmall.copy(
                                                                fontFamily = FontFamily.Monospace,
                                                                fontSize = 11.5.sp,
                                                                lineHeight = 17.sp,
                                                            ),
                                                            color = cs.onSurfaceVariant,
                                                            modifier = Modifier.weight(0.55f),
                                                        )
                                                    }
                                                }
                                            }
                                            if (needsCollapse) {
                                                Spacer(Modifier.height(2.dp))
                                                Surface(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clip(RoundedCornerShape(10.dp))
                                                        .clickable { showAllRaw = !showAllRaw }
                                                        .heightIn(min = 42.dp),
                                                    shape = RoundedCornerShape(10.dp),
                                                    color = cs.expressiveCard(),
                                                ) {
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.Center,
                                                    ) {
                                                        Text(
                                                            text = if (showAllRaw) {
                                                                stringResource(R.string.raw_fields_hide_all)
                                                            } else {
                                                                stringResource(R.string.raw_fields_show_all_fmt, rawRows.size)
                                                            },
                                                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                                            color = cs.primary,
                                                        )
                                                        Spacer(Modifier.size(4.dp))
                                                        Icon(
                                                            imageVector = if (showAllRaw) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                                            contentDescription = null,
                                                            tint = cs.primary,
                                                            modifier = Modifier.size(18.dp),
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

private data class Tuple4<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D,
)
