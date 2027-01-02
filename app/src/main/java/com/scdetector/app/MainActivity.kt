package com.scdetector.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color as AndroidColor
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
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.scdetector.app.ui.components.ExpressiveAttestationCard
import com.scdetector.app.ui.components.ExpressiveFindingCard
import com.scdetector.app.ui.components.ExpressiveHeroVerdictCard
import com.scdetector.app.ui.components.ExpressiveIntroCard
import com.scdetector.app.ui.components.ExpressiveScanningCard
import com.scdetector.app.ui.components.ExpressiveSegmentedGroup
import com.scdetector.app.ui.components.SectionGroupLabel
import com.scdetector.app.ui.components.SettingsScreen
import com.scdetector.app.ui.theme.ExpressiveGroupShapes
import com.scdetector.app.ui.theme.ExpressiveSpacing
import com.scdetector.app.ui.theme.HoneyBadgerExpressiveTheme
import com.scdetector.app.ui.theme.ThemeMode
import com.scdetector.app.ui.theme.ThemePreferences
import com.scdetector.app.ui.theme.expressiveCanvas
import com.scdetector.app.ui.theme.expressiveCard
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

private data class FindingSection(
    val key: String,
    @param:StringRes val headerRes: Int,
    val items: List<HoneyBadgerFinding>,
    val isAlertSection: Boolean,
)

private fun verdictRank(verdict: String): Int = when (verdict) {
    "DETECTED" -> 0
    "SUSPICIOUS" -> 1
    "CLEAN" -> 2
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
    var exportMenuOpen by remember { mutableStateOf(false) }
    val homeListState = rememberLazyListState()
    val settingsListState = rememberLazyListState()
    val navIconShape = MaterialShapes.Cookie9Sided.toShape()

    val isRunning = uiState.isRunning
    val rep = uiState.report
    val errorMsg = uiState.errorMsg
    val elapsedMs = uiState.elapsedMs
    val updateState = uiState.updateState

    val fabExpanded by remember {
        derivedStateOf {
            homeListState.firstVisibleItemIndex == 0 && homeListState.firstVisibleItemScrollOffset < 60
        }
    }

    LaunchedEffect(externalTab) {
        when (externalTab) {
            "settings" -> currentTab = AppTab.SETTINGS
            "home" -> currentTab = AppTab.HOME
        }
    }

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
            val intent = Intent(Intent.ACTION_VIEW, url.toUri())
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

    val findingSections = remember(visibleFindings) {
        buildList {
            val alerts = visibleFindings.filter { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
            val clean = visibleFindings.filter { it.verdict == "CLEAN" }
            val unavailable = visibleFindings.filter { it.verdict == "UNAVAILABLE" }
            if (alerts.isNotEmpty()) {
                add(FindingSection("alerts", R.string.group_anomalies_fmt, alerts, isAlertSection = true))
            }
            if (clean.isNotEmpty()) {
                add(FindingSection("clean", R.string.group_clean_fmt, clean, isAlertSection = false))
            }
            if (unavailable.isNotEmpty()) {
                add(FindingSection("unavail", R.string.group_unavailable_fmt, unavailable, isAlertSection = false))
            }
        }
    }

    val onDomainSelect: (String) -> Unit = { key ->
        val next = when (key) {
            "attestation" -> DomainFilter.ATTESTATION
            "zygisk" -> DomainFilter.ZYGISK
            "ksu" -> DomainFilter.KSU
            else -> DomainFilter.ALL
        }
        selectedFilter = if (selectedFilter == next) DomainFilter.ALL else next
    }

    val cs = MaterialTheme.colorScheme
    val canvasColor = cs.expressiveCanvas()

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(canvasColor),
    ) {
        val isMediumOrWider = maxWidth >= 600.dp
        val isExpanded = maxWidth >= 840.dp
        val hPadding = if (isMediumOrWider) ExpressiveSpacing.PageHorizontalWide else ExpressiveSpacing.PageHorizontalCompact

        Row(modifier = Modifier.fillMaxSize()) {
            // Medium / Expanded responsive NavigationRail with integrated scan FAB
            if (isMediumOrWider) {
                NavigationRail(
                    containerColor = cs.surfaceContainer,
                    header = {
                        Spacer(Modifier.height(10.dp))
                        FloatingActionButton(
                            onClick = {
                                if (!isRunning) {
                                    currentTab = AppTab.HOME
                                    viewModel.triggerScan()
                                }
                            },
                            containerColor = cs.primaryContainer,
                            contentColor = cs.onPrimaryContainer,
                        ) {
                            if (isRunning) {
                                LoadingIndicator(modifier = Modifier.size(22.dp))
                            } else {
                                Icon(
                                    imageVector = if (rep == null) Icons.Rounded.PlayArrow else Icons.Rounded.Refresh,
                                    contentDescription = stringResource(
                                        if (rep == null) R.string.fab_start else R.string.fab_rescan,
                                    ),
                                )
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                    },
                ) {
                    val homeLabel = stringResource(AppTab.HOME.labelRes)
                    val settingsLabel = stringResource(AppTab.SETTINGS.labelRes)
                    NavigationRailItem(
                        selected = currentTab == AppTab.HOME,
                        onClick = { currentTab = AppTab.HOME },
                        icon = { Icon(Icons.Rounded.Shield, contentDescription = homeLabel) },
                        label = { Text(homeLabel, style = MaterialTheme.typography.labelMedium) },
                    )
                    NavigationRailItem(
                        selected = currentTab == AppTab.SETTINGS,
                        onClick = { currentTab = AppTab.SETTINGS },
                        icon = { Icon(Icons.Rounded.Settings, contentDescription = settingsLabel) },
                        label = { Text(settingsLabel, style = MaterialTheme.typography.labelMedium) },
                    )
                }
            }

            Scaffold(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .nestedScroll(scrollBehavior.nestedScrollConnection),
                containerColor = canvasColor,
                topBar = {
                    TopAppBar(
                        scrollBehavior = scrollBehavior,
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = canvasColor,
                            scrolledContainerColor = cs.surfaceContainer,
                        ),
                        navigationIcon = {
                            Box(
                                modifier = Modifier
                                    .padding(start = 14.dp, end = 8.dp)
                                    .size(36.dp)
                                    .clip(navIconShape)
                                    .background(cs.primaryContainer),
                                contentAlignment = Alignment.Center,
                            ) {
                                if (currentTab == AppTab.HOME) {
                                    Image(
                                        painter = painterResource(R.drawable.ic_launcher_foreground),
                                        contentDescription = null,
                                        modifier = Modifier.size(42.dp),
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Rounded.Settings,
                                        contentDescription = null,
                                        tint = cs.onPrimaryContainer,
                                        modifier = Modifier.size(19.dp),
                                    )
                                }
                            }
                        },
                        title = {
                            Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                Text(
                                    text = stringResource(
                                        if (currentTab == AppTab.HOME) R.string.top_bar_home_title else R.string.top_bar_settings_title,
                                    ),
                                    style = MaterialTheme.typography.titleMediumEmphasized,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${Build.MODEL} · v${BuildConfig.VERSION_NAME}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = cs.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        },
                        actions = {
                            if (currentTab == AppTab.HOME && rep != null) {
                                Box {
                                    FilledTonalIconButton(onClick = { exportMenuOpen = true }) {
                                        Icon(
                                            Icons.Rounded.Share,
                                            contentDescription = stringResource(R.string.menu_export_report),
                                            modifier = Modifier.size(19.dp),
                                        )
                                    }
                                    DropdownMenu(
                                        expanded = exportMenuOpen,
                                        onDismissRequest = { exportMenuOpen = false },
                                    ) {
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.btn_share_report)) },
                                            leadingIcon = { Icon(Icons.Rounded.Description, contentDescription = null) },
                                            onClick = {
                                                exportMenuOpen = false
                                                shareMarkdown(rep)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.btn_copy_md)) },
                                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                                            onClick = {
                                                exportMenuOpen = false
                                                copyMarkdown(rep)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.btn_copy_full_json)) },
                                            leadingIcon = { Icon(Icons.Rounded.Code, contentDescription = null) },
                                            onClick = {
                                                exportMenuOpen = false
                                                copyText(
                                                    "HoneypotReport",
                                                    rep.rawJson,
                                                    resources.getString(R.string.toast_copied_json_fmt, rep.rawJson.length),
                                                )
                                            },
                                        )
                                    }
                                }
                            }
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
                                modifier = Modifier.padding(end = 6.dp),
                            ) {
                                Icon(
                                    imageVector = if (isDark) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                    contentDescription = stringResource(R.string.cd_toggle_theme),
                                    modifier = Modifier.size(19.dp),
                                )
                            }
                        },
                    )
                },
                bottomBar = {
                    if (!isMediumOrWider) {
                        NavigationBar(
                            containerColor = cs.surfaceContainer,
                            tonalElevation = 0.dp,
                        ) {
                            val homeLabel = stringResource(AppTab.HOME.labelRes)
                            val settingsLabel = stringResource(AppTab.SETTINGS.labelRes)
                            NavigationBarItem(
                                selected = currentTab == AppTab.HOME,
                                onClick = { currentTab = AppTab.HOME },
                                icon = { Icon(Icons.Rounded.Shield, contentDescription = homeLabel) },
                                label = {
                                    Text(
                                        homeLabel,
                                        style = if (currentTab == AppTab.HOME) {
                                            MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold)
                                        } else {
                                            MaterialTheme.typography.labelMedium
                                        },
                                    )
                                },
                            )
                            NavigationBarItem(
                                selected = currentTab == AppTab.SETTINGS,
                                onClick = { currentTab = AppTab.SETTINGS },
                                icon = { Icon(Icons.Rounded.Settings, contentDescription = settingsLabel) },
                                label = {
                                    Text(
                                        settingsLabel,
                                        style = if (currentTab == AppTab.SETTINGS) {
                                            MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold)
                                        } else {
                                            MaterialTheme.typography.labelMedium
                                        },
                                    )
                                },
                            )
                        }
                    }
                },
                floatingActionButton = {
                    if (!isMediumOrWider && currentTab == AppTab.HOME) {
                        ExtendedFloatingActionButton(
                            expanded = fabExpanded || isRunning || rep == null,
                            onClick = {
                                if (!isRunning) {
                                    currentTab = AppTab.HOME
                                    viewModel.triggerScan()
                                }
                            },
                            containerColor = cs.primaryContainer,
                            contentColor = cs.onPrimaryContainer,
                            icon = {
                                if (isRunning) {
                                    LoadingIndicator(modifier = Modifier.size(20.dp))
                                } else {
                                    Icon(
                                        imageVector = if (rep == null) Icons.Rounded.PlayArrow else Icons.Rounded.Refresh,
                                        contentDescription = stringResource(
                                            when {
                                                isRunning -> R.string.fab_scanning
                                                rep == null -> R.string.fab_start
                                                else -> R.string.fab_rescan
                                            },
                                        ),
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
                        isWideTwoColumn = isExpanded,
                        horizontalPadding = hPadding,
                        maxContentWidth = if (isExpanded) 1040.dp else if (isMediumOrWider) 680.dp else Dp.Unspecified,
                        modifier = Modifier.padding(innerPadding),
                    )
                } else if (isExpanded && rep != null) {
                    // Expanded (>= 840dp) two-pane dashboard: pinned summary/filter left + independent findings list right
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        Row(
                            modifier = Modifier
                                .widthIn(max = 1200.dp)
                                .fillMaxSize()
                                .padding(horizontal = hPadding, vertical = 12.dp),
                            horizontalArrangement = Arrangement.spacedBy(20.dp),
                        ) {
                            Column(
                                modifier = Modifier
                                    .width(380.dp)
                                    .fillMaxHeight()
                                    .verticalScroll(rememberScrollState())
                                    .padding(bottom = 24.dp),
                                verticalArrangement = Arrangement.spacedBy(ExpressiveSpacing.SectionGap),
                            ) {
                                if (isRunning) {
                                    ExpressiveScanningCard(
                                        stageKey = uiState.scanStageKey,
                                        elapsedSec = uiState.scanElapsedSec,
                                    )
                                }
                                if (errorMsg != null) {
                                    ErrorBanner(errorMsg)
                                }
                                ExpressiveHeroVerdictCard(
                                    report = rep,
                                    elapsedMs = elapsedMs,
                                    selectedDomainKey = selectedFilter.key,
                                    onDomainClick = onDomainSelect,
                                )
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
                                ProbeFilterHeader(
                                    report = rep,
                                    selectedFilter = selectedFilter,
                                    anomaliesOnly = anomaliesOnly,
                                    visibleCount = visibleFindings.size,
                                    onSelectFilter = { selectedFilter = it },
                                    onToggleAnomalies = { anomaliesOnly = !anomaliesOnly },
                                )
                            }

                            LazyColumn(
                                state = homeListState,
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxHeight(),
                                contentPadding = PaddingValues(bottom = 28.dp),
                            ) {
                                findingsSectionsContent(
                                    sections = findingSections,
                                    emptyVisible = visibleFindings.isEmpty(),
                                    onCopyEvidence = { findingId, ev ->
                                        copyText(
                                            "HoneypotEvidence",
                                            ev,
                                            resources.getString(R.string.toast_copied_evidence_fmt, findingId),
                                        )
                                    },
                                )
                            }
                        }
                    }
                } else {
                    // Compact (< 600dp) and Medium (600-839dp) single-column flow with spacious section cadence
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        val listMod = if (isMediumOrWider) {
                            Modifier.widthIn(max = 720.dp).fillMaxSize()
                        } else {
                            Modifier.fillMaxSize()
                        }
                        LazyColumn(
                            state = homeListState,
                            modifier = listMod,
                            contentPadding = PaddingValues(
                                start = hPadding,
                                end = hPadding,
                                top = 10.dp,
                                bottom = if (isMediumOrWider) 28.dp else ExpressiveSpacing.BottomFabClearance,
                            ),
                        ) {
                            if (isRunning) {
                                item(key = "scanning") {
                                    ExpressiveScanningCard(
                                        stageKey = uiState.scanStageKey,
                                        elapsedSec = uiState.scanElapsedSec,
                                    )
                                    Spacer(Modifier.height(ExpressiveSpacing.SectionGap))
                                }
                            }

                            if (errorMsg != null) {
                                item(key = "error") {
                                    ErrorBanner(errorMsg)
                                    Spacer(Modifier.height(ExpressiveSpacing.SectionGap))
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
                                        selectedDomainKey = selectedFilter.key,
                                        onDomainClick = onDomainSelect,
                                    )
                                    Spacer(Modifier.height(ExpressiveSpacing.CardGap))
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
                                    Spacer(Modifier.height(ExpressiveSpacing.SectionGap))
                                }

                                item(key = "filter_bar") {
                                    ProbeFilterHeader(
                                        report = rep,
                                        selectedFilter = selectedFilter,
                                        anomaliesOnly = anomaliesOnly,
                                        visibleCount = visibleFindings.size,
                                        onSelectFilter = { selectedFilter = it },
                                        onToggleAnomalies = { anomaliesOnly = !anomaliesOnly },
                                    )
                                    Spacer(Modifier.height(6.dp))
                                }

                                findingsSectionsContent(
                                    sections = findingSections,
                                    emptyVisible = visibleFindings.isEmpty(),
                                    onCopyEvidence = { findingId, ev ->
                                        copyText(
                                            "HoneypotEvidence",
                                            ev,
                                            resources.getString(R.string.toast_copied_evidence_fmt, findingId),
                                        )
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ErrorBanner(errorMsg: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = ExpressiveGroupShapes.Single,
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
    ) {
        Text(
            text = stringResource(R.string.error_execution_fmt, errorMsg),
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.padding(ExpressiveSpacing.CardPadding),
        )
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ProbeFilterHeader(
    report: UnifiedHoneyBadgerReport,
    selectedFilter: DomainFilter,
    anomaliesOnly: Boolean,
    visibleCount: Int,
    onSelectFilter: (DomainFilter) -> Unit,
    onToggleAnomalies: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val allCountLabel = stringResource(R.string.filter_all_count_fmt, report.findings.size)
    val filterLabels = mapOf(
        DomainFilter.ALL to allCountLabel,
        DomainFilter.ATTESTATION to stringResource(DomainFilter.ATTESTATION.labelRes),
        DomainFilter.ZYGISK to stringResource(DomainFilter.ZYGISK.labelRes),
        DomainFilter.KSU to stringResource(DomainFilter.KSU.labelRes),
    )
    val anomalyCount = report.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        ExpressiveSegmentedGroup(
            items = DomainFilter.entries,
            selected = selectedFilter,
            labelOf = { f -> filterLabels[f] ?: f.key },
            onSelect = onSelectFilter,
        )

        // Keep anomaly toggle adjacent on the LEFT side so it NEVER collides with the bottom-right FAB!
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.findings_header_fmt, visibleCount),
                style = MaterialTheme.typography.titleSmall,
                color = cs.onSurfaceVariant,
            )
            if (anomalyCount > 0 || anomaliesOnly) {
                FilterChip(
                    selected = anomaliesOnly,
                    onClick = onToggleAnomalies,
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = cs.errorContainer,
                        selectedLabelColor = cs.onErrorContainer,
                    ),
                    label = {
                        Text(
                            text = stringResource(R.string.filter_anomalies_only_fmt, anomalyCount),
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                        )
                    },
                )
            }
        }
    }
}

private fun LazyListScope.findingsSectionsContent(
    sections: List<FindingSection>,
    emptyVisible: Boolean,
    onCopyEvidence: (findingId: String, evidence: String) -> Unit,
) {
    if (emptyVisible) {
        item(key = "empty_filter") {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = ExpressiveGroupShapes.Single,
                color = MaterialTheme.colorScheme.expressiveCard(),
            ) {
                Text(
                    text = stringResource(R.string.empty_filter_msg),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(ExpressiveSpacing.HeroPadding),
                )
            }
        }
        return
    }

    val showSectionHeaders = sections.size > 1
    sections.forEachIndexed { secIdx, sec ->
        if (showSectionHeaders) {
            item(key = "sec_hdr_${sec.key}") {
                if (secIdx > 0) Spacer(Modifier.height(ExpressiveSpacing.SectionGap))
                val labelColor: Color = if (sec.isAlertSection) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                }
                SectionGroupLabel(
                    text = stringResource(sec.headerRes, sec.items.size),
                    color = labelColor,
                )
            }
        }
        itemsIndexed(sec.items, key = { _, f -> f.id }) { idx, finding ->
            ExpressiveFindingCard(
                finding = finding,
                shape = ExpressiveGroupShapes.forIndex(idx, sec.items.size),
                onCopyEvidence = { ev -> onCopyEvidence(finding.id, ev) },
            )
            if (idx < sec.items.lastIndex) {
                Spacer(Modifier.height(ExpressiveSpacing.GroupItemGap))
            }
        }
    }
}
