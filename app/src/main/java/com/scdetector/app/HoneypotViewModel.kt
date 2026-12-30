package com.scdetector.app

import android.app.Application
import android.os.Build
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

data class HoneypotUiState(
    val isRunning: Boolean = false,
    val report: UnifiedHoneyBadgerReport? = null,
    val errorMsg: String? = null,
    val elapsedMs: Long = 0L,
    val updateState: UpdateCheckState = UpdateCheckState.Idle,
)

class HoneypotViewModel @JvmOverloads constructor(
    application: Application,
    private val gateway: NativeProbeGateway = ProbeBridge,
) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(HoneypotUiState())
    val uiState: StateFlow<HoneypotUiState> = _uiState.asStateFlow()

    private val scanMutex = Mutex()

    fun checkUpdate() {
        if (_uiState.value.updateState is UpdateCheckState.Checking) return
        _uiState.update { it.copy(updateState = UpdateCheckState.Checking) }
        viewModelScope.launch {
            val next = UpdateChecker.check(BuildConfig.VERSION_CODE)
            _uiState.update { it.copy(updateState = next) }
        }
    }

    fun triggerScan(
        rawProbeCsv: String = "",
        phaseMask: Int = 0,
        includeRaw: Boolean = true,
        @Suppress("UNUSED_PARAMETER") isExternalIntent: Boolean = false,
    ) {
        val plan = ProbePipelinePlanner.plan(rawProbeCsv, phaseMask, includeRaw)
        val appCtx = getApplication<Application>()

        viewModelScope.launch {
            if (!scanMutex.tryLock()) return@launch
            try {
                _uiState.update { it.copy(isRunning = true, errorMsg = null) }
                val t0 = System.currentTimeMillis()
                try {
                    val rep = withContext(Dispatchers.Default) {
                        executePipeline(appCtx, plan)
                    }
                    val dt = System.currentTimeMillis() - t0
                    _uiState.update { cur ->
                        cur.copy(isRunning = false, report = rep, errorMsg = null, elapsedMs = dt)
                    }
                } catch (ce: CancellationException) {
                    _uiState.update { cur -> cur.copy(isRunning = false) }
                    throw ce
                } catch (t: Throwable) {
                    val dt = System.currentTimeMillis() - t0
                    _uiState.update { cur ->
                        cur.copy(isRunning = false, errorMsg = t.message ?: "Scan failed", elapsedMs = dt)
                    }
                }
            } finally {
                scanMutex.unlock()
            }
        }
    }

    private suspend fun executePipeline(
        appCtx: Application,
        plan: ProbeExecutionPlan,
    ): UnifiedHoneyBadgerReport = coroutineScope {
        val probeCsv = plan.probeCsv
        val phaseMask = plan.phaseMask

        // Stage 1: Native C probes run FIRST so Phase 0a smaps/VMA/FD snapshot stays 100% unpolluted
        // (before KeyAttestation loads libvulkan.so or Java engines allocate/bind).
        val nativeJson = when {
            !plan.shouldRunNative -> "{\"process\":{},\"metrics\":{},\"findings\":[]}"
            !plan.isFullScan -> gateway.runScanEx(plan.nativeProbeCsv, phaseMask, plan.flags)
            else -> gateway.runHoneyBadger()
        }
        val natObj = runCatching { JSONObject(nativeJson) }.getOrNull()
        val nativeHasError = natObj == null || natObj.has("error")
        val natMet = natObj?.optJSONObject("metrics")
        val mainMiLines = natMet?.optInt("mountinfoLines", -1) ?: -1
        val mainRoLines = natMet?.optInt("roMountLines", -1) ?: -1
        val mainRoHash = natMet?.optString("roMountHash", "") ?: ""

        val skippedTelemetry = AttestationTelemetry(
            teeEcOk = false, teeRsaOk = false, strongBoxSupported = false, strongBoxOk = false,
            rootClassification = "SKIPPED", chainLength = 0, attestationVersion = 0,
            keyMintVersion = 0, attestationSecLevel = "-", keyMintSecLevel = "-",
            deviceLocked = null, verifiedBootState = "-", verifiedBootKeyHex = "",
            verifiedBootHashHex = "", propVbmetaDigest = "", propVbmetaPubKeyDigest = "",
            osVersion = null, osPatchLevel = null, bootPatchLevel = null, vendorPatchLevel = null,
            hasModuleHash = false, derOrderValid = true,
        )

        // Stage 2: Fan out independent Binder/IPC & isolated-process engines concurrently (~50-70% speedup!)
        val attDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunAttestation) {
                KeyAttestationHoneyBadger.run(appCtx, onlyCodes = plan.attestationOnlyCodes)
            } else {
                skippedTelemetry to emptyList()
            }
        }
        val soterDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunSoter) listOf(SoterProtocolProbes.run(appCtx)) else emptyList()
        }
        val artDeferred = async(Dispatchers.Default) {
            if (plan.shouldRunArt) ZygiskArtHoneyBadger.run(appCtx) else emptyList()
        }
        val hmaDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunHma) HmaRemoteHoneyBadger.run(appCtx, onlyCodes = plan.hmaOnlyCodes) else emptyList()
        }
        val b2Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB2) {
                Batch2IsolatedRunner.run(
                    context = appCtx,
                    mainMountinfoLines = mainMiLines,
                    mainRoMountLines = mainRoLines,
                    mainRoMountHash = mainRoHash,
                    runB2 = true,
                    runD1D2 = false,
                )
            } else {
                emptyList()
            }
        }
        val d1d2Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunD1D2) {
                val mainRoScopeJson = runCatching { gateway.runMainRoScopeFp() }.getOrDefault("{}")
                Batch2IsolatedRunner.run(
                    context = appCtx,
                    mainMountinfoLines = mainMiLines,
                    mainRoMountLines = mainRoLines,
                    mainRoMountHash = mainRoHash,
                    mainRoScopeJson = mainRoScopeJson,
                    runB2 = false,
                    runD1D2 = true,
                )
            } else {
                emptyList()
            }
        }

        val b15Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB15) listOf(EarlyIoProbeRunner.run(appCtx)) else emptyList()
        }

        val b16Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB16) PackageInstallerSideChannelProbe.run(appCtx) else null
        }

        // Run B17 strictly AFTER HMA (B8) and B16 finish so system_server PMS Binder has zero self-contention!
        val hmaFindings = hmaDeferred.await()
        val b16Res = b16Deferred.await()
        val b17Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB17) listOf(PackageVisibilityAuditProbe.run(appCtx, gateway)) else emptyList()
        }

        val (attTel, attFindings) = attDeferred.await()
        val rawSoterFindings = soterDeferred.await()
        val artFindings = artDeferred.await()
        val batch2Findings = b2Deferred.await() + d1d2Deferred.await() + b15Deferred.await() +
            listOfNotNull(b16Res?.finding) + b17Deferred.await()

        val soterSignals = ProbePipelinePlanner.extractSoterSignals(
            natObj = natObj,
            batch2Findings = batch2Findings,
            piSoterInstalled = b16Res?.piSoterInstalled == true,
        )
        val soterFindings = rawSoterFindings.map { f ->
            if (f.code == "A11") {
                SoterProtocolProbes.applyJointCorroboration(
                    soterFinding = f,
                    attTel = attTel,
                    c3SoterDirAnom = soterSignals.c3SoterDirAnom,
                    c5SoterMountAnom = soterSignals.c5SoterMountAnom,
                    d2ExactSoterSplit = soterSignals.d2ExactSoterSplit,
                    piSoterInstalled = soterSignals.piSoterInstalled,
                    d2GenericAppDirSplit = soterSignals.d2GenericAppDirSplit,
                )
            } else {
                f
            }
        }

        val unified = UnifiedHoneyBadgerReport.combine(
            nativeJson = nativeJson,
            attestationTelemetry = attTel,
            attestationFindings = attFindings + soterFindings,
            artFindings = artFindings,
            timestampUtc = Instant.now().toString(),
            extraFindings = hmaFindings + batch2Findings,
        )

        // Persist ADB diagnostics & SCAN_DONE logcat STRICTLY on debug builds (zero Release dump/logcat leak!)
        if (BuildConfig.DEBUG && !nativeHasError) {
            withContext(Dispatchers.IO) {
                runCatching {
                    val outName = when {
                        probeCsv.isNotEmpty() -> "probe_${probeCsv.replace(',', '_')}_raw.json"
                        phaseMask != 0 -> "phase_${phaseMask}_raw.json"
                        else -> "latest_report.json"
                    }
                    File(appCtx.filesDir, outName).writeText(unified.rawJson, Charsets.UTF_8)
                    if (outName == "latest_report.json") {
                        File(appCtx.filesDir, "latest_report.md").writeText(
                            MarkdownReportFormatter.format(appCtx, unified),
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
            }
        }

        unified
    }

    suspend fun formatMarkdownAsync(report: UnifiedHoneyBadgerReport): String =
        withContext(Dispatchers.IO) {
            MarkdownReportFormatter.format(getApplication(), report)
        }

    suspend fun exportMarkdownFileAsync(report: UnifiedHoneyBadgerReport): File =
        withContext(Dispatchers.IO) {
            val appCtx = getApplication<Application>()
            val md = MarkdownReportFormatter.format(appCtx, report)
            val dir = File(appCtx.cacheDir, "reports").apply { mkdirs() }
            dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(5)?.forEach { it.delete() }
            val safeModel = Build.MODEL.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val outFile = File(dir, "Honeypot_Report_${safeModel}_$ts.md")
            outFile.writeText(md, Charsets.UTF_8)
            outFile
        }
}
