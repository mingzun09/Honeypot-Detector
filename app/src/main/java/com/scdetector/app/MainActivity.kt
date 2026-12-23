package com.scdetector.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.StringRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.scdetector.app.ui.components.ExpressiveAttestationCard
import com.scdetector.app.ui.components.ExpressiveFindingCard
import com.scdetector.app.ui.components.ExpressiveHeroVerdictCard
import com.scdetector.app.ui.components.ExpressiveIntroCard
import com.scdetector.app.ui.components.ExpressiveScanningCard
import com.scdetector.app.ui.components.ExpressiveSegmentedGroup
import com.scdetector.app.ui.components.SettingsScreen
import com.scdetector.app.ui.theme.HoneyBadgerExpressiveTheme
import com.scdetector.app.ui.theme.ThemeMode
import com.scdetector.app.ui.theme.ThemePreferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val externalScanTrigger = mutableIntStateOf(0)
    private val externalProbeCsv = mutableStateOf("")
    private val externalPhaseMask = mutableIntStateOf(0)
    private val externalIncludeRaw = mutableStateOf(true)
    private val externalTab = mutableStateOf("")
    private val externalThemeOverride = mutableStateOf("")

    private fun consumeIntent(intent: Intent?) {
        val tab = intent?.getStringExtra("tab")
        if (!tab.isNullOrBlank()) {
            externalTab.value = tab.lowercase()
        }
        val theme = intent?.getStringExtra("theme")
        if (!theme.isNullOrBlank()) {
            externalThemeOverride.value = theme.lowercase()
        }
        if (intent?.getBooleanExtra("auto_run", false) == true) {
            externalProbeCsv.value = intent.getStringExtra("probe") ?: ""
            val ph = intent.getIntExtra("phase", -1)
            externalPhaseMask.intValue = if (ph in 0..5) (1 shl ph) else 0
            externalIncludeRaw.value = intent.getBooleanExtra("raw", true)
            externalScanTrigger.intValue += 1
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        consumeIntent(intent)
        setContent {
            var themeMode by remember { mutableStateOf(ThemePreferences.loadThemeMode(this)) }
            var dynamicColor by remember { mutableStateOf(ThemePreferences.loadDynamicColor(this)) }

            val extTheme = externalThemeOverride.value
            LaunchedEffect(extTheme) {
                if (extTheme.isNotEmpty()) {
                    val parsed = ThemeMode.fromKey(extTheme)
                    themeMode = parsed
                    ThemePreferences.saveThemeMode(this@MainActivity, parsed)
                }
            }

            val isDark = when (themeMode) {
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }

            DisposableEffect(isDark) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(
                        AndroidColor.TRANSPARENT,
                        AndroidColor.TRANSPARENT,
                    ) { isDark },
                    navigationBarStyle = SystemBarStyle.auto(
                        AndroidColor.TRANSPARENT,
                        AndroidColor.TRANSPARENT,
                    ) { isDark },
                )
                onDispose {}
            }

            HoneyBadgerExpressiveTheme(
                darkTheme = isDark,
                dynamicColor = dynamicColor,
            ) {
                HoneypotApp(
                    themeMode = themeMode,
                    isDark = isDark,
                    dynamicColor = dynamicColor,
                    onThemeModeChange = { next ->
                        themeMode = next
                        ThemePreferences.saveThemeMode(this@MainActivity, next)
                    },
                    onDynamicColorChange = { enabled ->
                        dynamicColor = enabled
                        ThemePreferences.saveDynamicColor(this@MainActivity, enabled)
                    },
                    externalTrigger = externalScanTrigger.intValue,
                    externalProbeCsv = externalProbeCsv.value,
                    externalPhaseMask = externalPhaseMask.intValue,
                    externalIncludeRaw = externalIncludeRaw.value,
                    externalTab = externalTab.value,
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeIntent(intent)
    }
}

private enum class AppTab(@param:StringRes val labelRes: Int) {
    HOME(R.string.nav_home),
    SETTINGS(R.string.nav_settings),
}

private enum class DomainFilter(val key: String, @param:StringRes val labelRes: Int) {
    ALL("all", R.string.filter_all),
    ATTESTATION("attestation", R.string.filter_attestation),
    ZYGISK("zygisk", R.string.filter_zygisk),
    KSU("ksu", R.string.filter_ksu),
}

private fun verdictRank(verdict: String): Int = when (verdict) {
    "DETECTED" -> 0
    "SUSPICIOUS" -> 1
    "UNAVAILABLE" -> 2
    else -> 3
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun HoneypotApp(
    themeMode: ThemeMode,
    isDark: Boolean,
    dynamicColor: Boolean,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    externalTrigger: Int,
    externalProbeCsv: String,
    externalPhaseMask: Int,
    externalIncludeRaw: Boolean,
    externalTab: String,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    var currentTab by rememberSaveable { mutableStateOf(AppTab.HOME) }
    var isRunning by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<UnifiedHoneyBadgerReport?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var elapsedMs by remember { mutableStateOf(0L) }
    var updateState by remember { mutableStateOf<UpdateCheckState>(UpdateCheckState.Idle) }
    var selectedFilter by rememberSaveable { mutableStateOf(DomainFilter.ALL) }
    var anomaliesOnly by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(externalTab) {
        when (externalTab) {
            "settings" -> currentTab = AppTab.SETTINGS
            "home" -> currentTab = AppTab.HOME
        }
    }

    fun copyText(label: String, text: String, toast: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, toast, Toast.LENGTH_SHORT).show()
    }

    fun openUrl(url: String) {
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            context.startActivity(intent)
        }.onFailure {
            copyText("URL", url, context.getString(R.string.toast_no_browser_copied))
        }
    }

    fun copyMarkdown(target: UnifiedHoneyBadgerReport) {
        val md = MarkdownReportFormatter.format(context, target)
        copyText(
            "HoneypotMarkdownReport",
            md,
            context.getString(R.string.toast_copied_md_fmt, md.toByteArray(Charsets.UTF_8).size),
        )
    }

    fun shareMarkdown(target: UnifiedHoneyBadgerReport) {
        runCatching {
            val md = MarkdownReportFormatter.format(context, target)
            val dir = File(context.cacheDir, "reports").apply { mkdirs() }
            // Prune stale temporary .md exports so cache stays tiny
            dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(5)?.forEach { it.delete() }
            val safeModel = Build.MODEL.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val outFile = File(dir, "Honeypot_Report_${safeModel}_$ts.md")
            outFile.writeText(md, Charsets.UTF_8)
            val uri = FileProvider.getUriForFile(
                context,
                "${BuildConfig.APPLICATION_ID}.fileprovider",
                outFile,
            )
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/markdown"
                putExtra(Intent.EXTRA_SUBJECT, context.getString(R.string.share_subject_fmt, Build.MODEL))
                putExtra(Intent.EXTRA_STREAM, uri)
                clipData = ClipData.newRawUri(outFile.name, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(Intent.createChooser(intent, context.getString(R.string.share_chooser_title)))
        }.onFailure { err ->
            Toast.makeText(
                context,
                context.getString(R.string.toast_share_md_failed_fmt, err.message ?: err.javaClass.simpleName),
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    fun triggerScan(probeCsv: String = "", phaseMask: Int = 0, includeRaw: Boolean = true) {
        if (isRunning) return
        currentTab = AppTab.HOME
        isRunning = true
        errorMsg = null
        val t0 = System.currentTimeMillis()
        Thread(
            {
                val result = runCatching {
                    val flags = if (includeRaw) ProbeBridge.OPT_RAW_EVIDENCE else 0
                    val probeTokens = probeCsv.trim().uppercase().split(',', ';', ' ').filter { it.isNotEmpty() }.toSet()
                    val isBatch2Single = probeTokens.isNotEmpty() && probeTokens.all { it in setOf("B2", "B9", "D1", "D2") }
                    val isAttSingle = probeTokens.isNotEmpty() && probeTokens.all { it in setOf("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9") }
                    val isHmaSingle = probeTokens.isNotEmpty() && probeTokens.all { it in setOf("B6A", "B7", "B8") }
                    val isSingleNative = !isBatch2Single && !isAttSingle && !isHmaSingle && (probeCsv.isNotEmpty() || phaseMask != 0)
                    val nativeJson = when {
                        isBatch2Single || isAttSingle || isHmaSingle -> "{\"process\":{},\"metrics\":{},\"findings\":[]}"
                        isSingleNative -> ProbeBridge.nativeRunScanEx(probeCsv, phaseMask, flags)
                        else -> ProbeBridge.nativeRunHoneyBadger()
                    }
                    val natObj = runCatching { org.json.JSONObject(nativeJson) }.getOrNull()
                    val natMet = natObj?.optJSONObject("metrics")
                    val mainMiLines = natMet?.optInt("mountinfoLines", -1) ?: -1
                    val mainRoLines = natMet?.optInt("roMountLines", -1) ?: -1
                    val mainRoHash = natMet?.optString("roMountHash", "") ?: ""

                    val (attTel, attFindings) = when {
                        isAttSingle -> KeyAttestationHoneyBadger.run(context, onlyCodes = probeTokens)
                        isSingleNative || isBatch2Single || isHmaSingle -> AttestationTelemetry(
                            teeEcOk = false, teeRsaOk = false, strongBoxSupported = false, strongBoxOk = false,
                            rootClassification = "SKIPPED", chainLength = 0, attestationVersion = 0,
                            keyMintVersion = 0, attestationSecLevel = "-", keyMintSecLevel = "-",
                            deviceLocked = null, verifiedBootState = "-", verifiedBootKeyHex = "",
                            verifiedBootHashHex = "", propVbmetaDigest = "", propVbmetaPubKeyDigest = "",
                            osVersion = null, osPatchLevel = null, bootPatchLevel = null, vendorPatchLevel = null,
                            hasModuleHash = false, derOrderValid = true,
                        ) to emptyList()
                        else -> KeyAttestationHoneyBadger.run(context)
                    }
                    val artFindings = if (isSingleNative || isBatch2Single || isAttSingle || isHmaSingle) {
                        emptyList()
                    } else {
                        ZygiskArtHoneyBadger.run(context)
                    }
                    val hmaFindings = when {
                        isHmaSingle -> HmaRemoteHoneyBadger.run(context, onlyCodes = probeTokens)
                        isSingleNative || isBatch2Single || isAttSingle -> emptyList()
                        else -> HmaRemoteHoneyBadger.run(context)
                    }
                    val batch2Findings = when {
                        isBatch2Single -> Batch2IsolatedRunner.run(
                            context = context,
                            mainMountinfoLines = mainMiLines,
                            mainRoMountLines = mainRoLines,
                            mainRoMountHash = mainRoHash,
                            runB2 = "B2" in probeTokens,
                            runD1D2 = "D1" in probeTokens || "D2" in probeTokens || "B9" in probeTokens,
                        )
                        isSingleNative || isAttSingle || isHmaSingle -> emptyList()
                        else -> Batch2IsolatedRunner.run(
                            context = context,
                            mainMountinfoLines = mainMiLines,
                            mainRoMountLines = mainRoLines,
                            mainRoMountHash = mainRoHash,
                            runB2 = true,
                            runD1D2 = true,
                        )
                    }
                    val unified = UnifiedHoneyBadgerReport.combine(
                        nativeJson = nativeJson,
                        attestationTelemetry = attTel,
                        attestationFindings = attFindings,
                        artFindings = artFindings,
                        timestampUtc = Instant.now().toString(),
                        extraFindings = hmaFindings + batch2Findings,
                    )
                    runCatching {
                        val outName = if (probeCsv.isNotEmpty()) {
                            "probe_${probeCsv.replace(',', '_')}_raw.json"
                        } else if (phaseMask != 0) {
                            "phase_${phaseMask}_raw.json"
                        } else {
                            "latest_report.json"
                        }
                        File(context.filesDir, outName).writeText(unified.rawJson)
                        if (outName == "latest_report.json") {
                            File(context.filesDir, "latest_report.md").writeText(
                                MarkdownReportFormatter.format(context, unified),
                                Charsets.UTF_8,
                            )
                        }
                        val domStr = unified.domains.joinToString(" ") {
                            "${it.key}=${it.verdict}(T1=${it.tier1Hits},S=${it.score})"
                        }
                        Log.i(
                            "Honeypot",
                            "SCAN_DONE file=$outName overall=${unified.overallVerdict} T1=${unified.totalTier1Hits} " +
                                "score=${unified.totalScore} $domStr uid=${unified.uid} pid=${unified.pid} " +
                                "seccomp=${unified.seccompMode}/${unified.seccompFilters} " +
                                "root=${attTel.rootClassification} locked=${attTel.deviceLocked} " +
                                "vb=${attTel.verifiedBootState} erofs=${unified.erofsRedirectHits} " +
                                "prioApp=${unified.prioAppVisible}/${unified.prioSysVisible}",
                        )
                    }
                    unified
                }
                val dt = System.currentTimeMillis() - t0
                scope.launch(Dispatchers.Main) {
                    elapsedMs = dt
                    result.onSuccess { report = it }
                        .onFailure { errorMsg = it.message ?: "Scan failed" }
                    isRunning = false
                }
            },
            "hb-probe-worker",
        ).start()
    }

    LaunchedEffect(externalTrigger) {
        if (externalTrigger > 0) {
            triggerScan(externalProbeCsv, externalPhaseMask, externalIncludeRaw)
        }
    }

    val rep = report
    val visibleFindings = remember(rep, selectedFilter, anomaliesOnly) {
        if (rep == null) {
            emptyList()
        } else {
            val byDomain = when (selectedFilter) {
                DomainFilter.ALL -> rep.findings
                DomainFilter.ATTESTATION -> rep.findings.filter { it.domain == "attestation" }
                DomainFilter.ZYGISK -> rep.findings.filter { it.domain.startsWith("zygisk_") }
                DomainFilter.KSU -> rep.findings.filter { it.domain.startsWith("ksu_") }
            }
            val filtered = if (anomaliesOnly) {
                byDomain.filter { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
            } else {
                byDomain
            }
            filtered.sortedWith(compareBy<HoneyBadgerFinding> { verdictRank(it.verdict) }.thenBy { it.tier })
        }
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .nestedScroll(scrollBehavior.nestedScrollConnection),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
        topBar = {
            TopAppBar(
                scrollBehavior = scrollBehavior,
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
                    scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                ),
                navigationIcon = {
                    Box(
                        modifier = Modifier
                            .padding(start = 12.dp, end = 6.dp)
                            .size(34.dp)
                            .clip(MaterialShapes.Cookie9Sided.toShape())
                            .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        if (currentTab == AppTab.HOME) {
                            Image(
                                painter = painterResource(R.drawable.ic_launcher_foreground),
                                contentDescription = null,
                                modifier = Modifier.size(40.dp),
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.Settings,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                },
                title = {
                    Column {
                        Text(
                            text = stringResource(
                                if (currentTab == AppTab.HOME) R.string.top_bar_home_title else R.string.top_bar_settings_title,
                            ),
                            style = MaterialTheme.typography.titleMediumEmphasized,
                        )
                        Text(
                            text = "${Build.MODEL} · Android ${Build.VERSION.RELEASE} · v${BuildConfig.VERSION_NAME}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    if (currentTab == AppTab.HOME && rep != null) {
                        FilledTonalIconButton(
                            onClick = { copyMarkdown(rep) },
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                Icons.Rounded.ContentCopy,
                                contentDescription = stringResource(R.string.cd_copy_json),
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        Spacer(Modifier.size(6.dp))
                        FilledTonalIconButton(
                            onClick = { shareMarkdown(rep) },
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                Icons.Rounded.Share,
                                contentDescription = stringResource(R.string.cd_share_json),
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        Spacer(Modifier.size(6.dp))
                    }
                    // Quick 1-tap Light/Dark switcher in TopAppBar (flips active visual theme immediately)
                    FilledTonalIconButton(
                        onClick = {
                            val next = if (isDark) ThemeMode.LIGHT else ThemeMode.DARK
                            onThemeModeChange(next)
                            val msgRes = if (next == ThemeMode.DARK) {
                                R.string.toast_theme_switched_dark
                            } else {
                                R.string.toast_theme_switched_light
                            }
                            Toast.makeText(context, context.getString(msgRes), Toast.LENGTH_SHORT).show()
                        },
                        modifier = Modifier.padding(end = 8.dp).size(36.dp),
                    ) {
                        Icon(
                            imageVector = if (isDark) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = stringResource(R.string.cd_toggle_theme),
                            modifier = Modifier.size(18.dp),
                        )
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surfaceContainer,
                tonalElevation = 2.dp,
            ) {
                val homeLabel = stringResource(AppTab.HOME.labelRes)
                val settingsLabel = stringResource(AppTab.SETTINGS.labelRes)
                NavigationBarItem(
                    selected = currentTab == AppTab.HOME,
                    onClick = { currentTab = AppTab.HOME },
                    icon = { Icon(Icons.Rounded.Shield, contentDescription = homeLabel) },
                    label = { Text(homeLabel, style = MaterialTheme.typography.labelMedium) },
                )
                NavigationBarItem(
                    selected = currentTab == AppTab.SETTINGS,
                    onClick = { currentTab = AppTab.SETTINGS },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = settingsLabel) },
                    label = { Text(settingsLabel, style = MaterialTheme.typography.labelMedium) },
                )
            }
        },
        floatingActionButton = {
            if (currentTab == AppTab.HOME) {
                ExtendedFloatingActionButton(
                    onClick = { if (!isRunning) triggerScan() },
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    icon = {
                        if (isRunning) {
                            LoadingIndicator(modifier = Modifier.size(20.dp))
                        } else {
                            Icon(
                                imageVector = if (rep == null) Icons.Rounded.PlayArrow else Icons.Rounded.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    },
                    text = {
                        Text(
                            text = stringResource(
                                when {
                                    isRunning -> R.string.fab_scanning
                                    rep == null -> R.string.fab_start
                                    else -> R.string.fab_rescan
                                },
                            ),
                            style = MaterialTheme.typography.labelLargeEmphasized,
                        )
                    },
                )
            }
        },
    ) { innerPadding ->
        if (currentTab == AppTab.SETTINGS) {
            SettingsScreen(
                report = rep,
                themeMode = themeMode,
                dynamicColor = dynamicColor,
                updateState = updateState,
                onCheckUpdate = {
                    if (updateState !is UpdateCheckState.Checking) {
                        updateState = UpdateCheckState.Checking
                        scope.launch {
                            updateState = UpdateChecker.check(BuildConfig.VERSION_CODE)
                        }
                    }
                },
                onThemeModeChange = onThemeModeChange,
                onDynamicColorChange = onDynamicColorChange,
                onOpenUrl = ::openUrl,
                onCopyText = ::copyText,
                onCopyMarkdown = ::copyMarkdown,
                onShareMarkdown = ::shareMarkdown,
                modifier = Modifier.padding(innerPadding),
            )
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 6.dp, bottom = 84.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (isRunning) {
                    item(key = "scanning") { ExpressiveScanningCard() }
                }

                if (errorMsg != null) {
                    item(key = "error") {
                        Surface(
                            shape = MaterialTheme.shapes.medium,
                            color = MaterialTheme.colorScheme.errorContainer,
                            contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        ) {
                            Text(
                                text = stringResource(R.string.error_execution_fmt, errorMsg ?: ""),
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.padding(12.dp),
                            )
                        }
                    }
                }

                if (rep == null && !isRunning) {
                    item(key = "intro") { ExpressiveIntroCard() }
                }

                if (rep != null) {
                    item(key = "hero") {
                        ExpressiveHeroVerdictCard(
                            report = rep,
                            elapsedMs = elapsedMs,
                            onDomainClick = { key ->
                                selectedFilter = when (key) {
                                    "attestation" -> DomainFilter.ATTESTATION
                                    "zygisk" -> DomainFilter.ZYGISK
                                    "ksu" -> DomainFilter.KSU
                                    else -> DomainFilter.ALL
                                }
                            },
                        )
                    }

                    item(key = "attestation_telemetry") {
                        ExpressiveAttestationCard(
                            telemetry = rep.attestationTelemetry,
                            kernelRelease = rep.unameRelease,
                            onCopyTelemetry = { text ->
                                copyText(
                                    "AttestationTelemetry",
                                    text,
                                    context.getString(R.string.toast_copied_telemetry),
                                )
                            },
                        )
                    }

                    item(key = "filter_bar") {
                        val allCountLabel = stringResource(R.string.filter_all_count_fmt, rep.findings.size)
                        val filterLabels = mapOf(
                            DomainFilter.ALL to allCountLabel,
                            DomainFilter.ATTESTATION to stringResource(DomainFilter.ATTESTATION.labelRes),
                            DomainFilter.ZYGISK to stringResource(DomainFilter.ZYGISK.labelRes),
                            DomainFilter.KSU to stringResource(DomainFilter.KSU.labelRes),
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            ExpressiveSegmentedGroup(
                                items = DomainFilter.entries,
                                selected = selectedFilter,
                                labelOf = { f -> filterLabels[f] ?: f.key },
                                onSelect = { selectedFilter = it },
                            )

                            val anomalyCount = rep.findings.count {
                                it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS"
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.findings_header_fmt, visibleFindings.size),
                                    style = MaterialTheme.typography.labelLargeEmphasized,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                )
                                if (anomalyCount > 0) {
                                    FilterChip(
                                        selected = anomaliesOnly,
                                        onClick = { anomaliesOnly = !anomaliesOnly },
                                        label = {
                                            Text(
                                                text = stringResource(R.string.filter_anomalies_only_fmt, anomalyCount),
                                                style = MaterialTheme.typography.labelSmall,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                        },
                                    )
                                }
                            }
                        }
                    }

                    if (visibleFindings.isEmpty()) {
                        item(key = "empty_filter") {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                            ) {
                                Text(
                                    text = stringResource(R.string.empty_filter_msg),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        items(visibleFindings, key = { it.id }) { finding ->
                            ExpressiveFindingCard(
                                finding = finding,
                                onCopyEvidence = { ev ->
                                    copyText(
                                        "HoneypotEvidence",
                                        ev,
                                        context.getString(R.string.toast_copied_evidence_fmt, finding.id),
                                    )
                                },
                            )
                        }
                    }

                    item(key = "footer_spacer") { Spacer(Modifier.height(8.dp)) }
                }
            }
        }
    }
}
