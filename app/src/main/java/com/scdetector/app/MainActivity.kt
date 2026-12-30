package com.scdetector.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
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
import androidx.compose.foundation.lazy.rememberLazyListState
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
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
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
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val viewModel: HoneypotViewModel by viewModels()
    private val externalTab = mutableStateOf("")
    private val externalThemeOverride = mutableStateOf("")
    private val safeProbeRegex = Regex("^[A-Za-z0-9_,]{1,64}$")

    private fun consumeIntent(intent: Intent?) {
        if (intent == null) return
        val tab = intent.getStringExtra("tab")
        if (!tab.isNullOrBlank()) {
            externalTab.value = tab.lowercase()
            intent.removeExtra("tab")
        }
        val theme = intent.getStringExtra("theme")
        if (!theme.isNullOrBlank()) {
            // Session-only override (never mutates persisted user preference!)
            externalThemeOverride.value = theme.lowercase()
            intent.removeExtra("theme")
        }
        if (BuildConfig.DEBUG && intent.getBooleanExtra("auto_run", false)) {
            val rawProbe = intent.getStringExtra("probe")?.trim().orEmpty()
            val probeCsv = if (rawProbe.isEmpty() || safeProbeRegex.matches(rawProbe)) rawProbe else ""
            val ph = intent.getIntExtra("phase", -1)
            val phaseMask = if (ph in 0..5) (1 shl ph) else 0
            val includeRaw = intent.getBooleanExtra("raw", true)
            intent.removeExtra("auto_run")
            intent.removeExtra("probe")
            intent.removeExtra("phase")
            intent.removeExtra("raw")
            viewModel.triggerScan(
                rawProbeCsv = probeCsv,
                phaseMask = phaseMask,
                includeRaw = includeRaw,
                isExternalIntent = true,
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Consume automation extras ONLY on fresh launch (prevents replay on screen rotation!)
        if (savedInstanceState == null) {
            consumeIntent(intent)
        }
        setContent {
            var themeMode by remember { mutableStateOf(ThemePreferences.loadThemeMode(this)) }
            var dynamicColor by remember { mutableStateOf(ThemePreferences.loadDynamicColor(this)) }

            val extTheme = externalThemeOverride.value
            LaunchedEffect(extTheme) {
                if (extTheme.isNotEmpty()) {
                    themeMode = ThemeMode.fromKey(extTheme)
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
                    viewModel = viewModel,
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
    viewModel: HoneypotViewModel,
    themeMode: ThemeMode,
    isDark: Boolean,
    dynamicColor: Boolean,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    externalTab: String,
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()

    var currentTab by rememberSaveable { mutableStateOf(AppTab.HOME) }
    var selectedFilter by rememberSaveable { mutableStateOf(DomainFilter.ALL) }
    var anomaliesOnly by rememberSaveable { mutableStateOf(false) }
    val homeListState = rememberLazyListState()
    val settingsListState = rememberLazyListState()
    val navIconShape = MaterialShapes.Cookie9Sided.toShape()

    val isRunning = uiState.isRunning
    val rep = uiState.report
    val errorMsg = uiState.errorMsg
    val elapsedMs = uiState.elapsedMs
    val updateState = uiState.updateState

    LaunchedEffect(externalTab) {
        when (externalTab) {
            "settings" -> currentTab = AppTab.SETTINGS
            "home" -> currentTab = AppTab.HOME
        }
    }

    // Prevent filter deadlock: if a fresh scan comes back clean while anomaliesOnly was checked, reset it.
    LaunchedEffect(rep) {
        if (rep != null && anomaliesOnly) {
            val count = rep.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
            if (count == 0) anomaliesOnly = false
        }
    }

    fun copyText(label: String, text: String, toast: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, toast, Toast.LENGTH_SHORT).show()
    }

    fun openUrl(url: String) {
        if (!url.startsWith("https://", ignoreCase = true)) {
            copyText("URL", url, resources.getString(R.string.toast_no_browser_copied))
            return
        }
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            context.startActivity(intent)
        }.onFailure {
            copyText("URL", url, resources.getString(R.string.toast_no_browser_copied))
        }
    }

    fun copyMarkdown(target: UnifiedHoneyBadgerReport) {
        scope.launch {
            val md = viewModel.formatMarkdownAsync(target)
            copyText(
                "HoneypotMarkdownReport",
                md,
                resources.getString(R.string.toast_copied_md_fmt, md.toByteArray(Charsets.UTF_8).size),
            )
        }
    }

    fun shareMarkdown(target: UnifiedHoneyBadgerReport) {
        scope.launch {
            runCatching {
                val outFile = viewModel.exportMarkdownFileAsync(target)
                val uri = FileProvider.getUriForFile(
                    context,
                    "${BuildConfig.APPLICATION_ID}.fileprovider",
                    outFile,
                )
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/markdown"
                    putExtra(Intent.EXTRA_SUBJECT, resources.getString(R.string.share_subject_fmt, Build.MODEL))
                    putExtra(Intent.EXTRA_STREAM, uri)
                    clipData = ClipData.newRawUri(outFile.name, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(intent, resources.getString(R.string.share_chooser_title)))
            }.onFailure { err ->
                Toast.makeText(
                    context,
                    resources.getString(R.string.toast_share_md_failed_fmt, err.message ?: err.javaClass.simpleName),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }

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
                            .clip(navIconShape)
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
                        ) {
                            Icon(
                                Icons.Rounded.ContentCopy,
                                contentDescription = stringResource(R.string.cd_copy_json),
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        FilledTonalIconButton(
                            onClick = { shareMarkdown(rep) },
                        ) {
                            Icon(
                                Icons.Rounded.Share,
                                contentDescription = stringResource(R.string.cd_share_json),
                                modifier = Modifier.size(18.dp),
                            )
                        }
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
                            Toast.makeText(context, resources.getString(msgRes), Toast.LENGTH_SHORT).show()
                        },
                        modifier = Modifier.padding(end = 4.dp),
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
                    onClick = {
                        if (!isRunning) {
                            currentTab = AppTab.HOME
                            viewModel.triggerScan()
                        }
                    },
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
                listState = settingsListState,
                onCheckUpdate = { viewModel.checkUpdate() },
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
                state = homeListState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 6.dp, bottom = 84.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (isRunning) {
                    item(key = "scanning") {
                        ExpressiveScanningCard(
                            stageKey = uiState.scanStageKey,
                            elapsedSec = uiState.scanElapsedSec,
                        )
                    }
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
                                    resources.getString(R.string.toast_copied_telemetry),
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
                                if (anomalyCount > 0 || anomaliesOnly) {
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
                                        resources.getString(R.string.toast_copied_evidence_fmt, finding.id),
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
