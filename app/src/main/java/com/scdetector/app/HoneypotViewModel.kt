package com.scdetector.app

import android.app.Application
import android.os.Build
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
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

class HoneypotViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(HoneypotUiState())
    val uiState: StateFlow<HoneypotUiState> = _uiState.asStateFlow()

    private val scanMutex = Mutex()
    private val safeProbeRegex = Regex("^[A-Za-z0-9_,]{1,64}$")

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
        isExternalIntent: Boolean = false,
    ) {
        if (!scanMutex.tryLock()) return
        val probeCsv = rawProbeCsv.trim().takeIf { it.isEmpty() || safeProbeRegex.matches(it) } ?: ""
        val validPhaseMask = if (phaseMask in 0..63) phaseMask else 0

        _uiState.update { it.copy(isRunning = true, errorMsg = null) }
        val appCtx = getApplication<Application>()
        val t0 = System.currentTimeMillis()

        viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.Default) {
                    runCatching {
                        executePipeline(appCtx, probeCsv, validPhaseMask, includeRaw, isExternalIntent)
                    }
                }
                val dt = System.currentTimeMillis() - t0
                _uiState.update { cur ->
                    result.fold(
                        onSuccess = { rep ->
                            cur.copy(isRunning = false, report = rep, errorMsg = null, elapsedMs = dt)
                        },
                        onFailure = { err ->
                            cur.copy(isRunning = false, errorMsg = err.message ?: "Scan failed", elapsedMs = dt)
                        },
                    )
                }
            } finally {
                scanMutex.unlock()
            }
        }
    }

    private suspend fun executePipeline(
        appCtx: Application,
        probeCsv: String,
        phaseMask: Int,
        includeRaw: Boolean,
        isExternalIntent: Boolean,
    ): UnifiedHoneyBadgerReport = coroutineScope {
        val flags = if (includeRaw) ProbeBridge.OPT_RAW_EVIDENCE else 0
        val probeTokens = probeCsv.uppercase(Locale.US).split(',').filter { it.isNotEmpty() }.toSet()
        val attCodes = setOf("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10")
        val soterCodes = setOf("A11")
        val hmaCodes = setOf("B6A", "B7", "B8")
        val artCodes = setOf("B8A")
        val batch2Codes = setOf("B2", "B9", "B13", "B15", "D1", "D2")

        val isBatch2Single = probeTokens.isNotEmpty() && probeTokens.all { it in batch2Codes }
        val isAttSingle = probeTokens.isNotEmpty() && probeTokens.all { it in attCodes }
        val isSoterSingle = probeTokens.isNotEmpty() && probeTokens.all { it in soterCodes }
        val isHmaSingle = probeTokens.isNotEmpty() && probeTokens.all { it in hmaCodes }
        val isArtSingle = probeTokens.isNotEmpty() && probeTokens.all { it in artCodes }
        val isSingleNative = !isBatch2Single && !isAttSingle && !isSoterSingle && !isHmaSingle && !isArtSingle &&
            (probeCsv.isNotEmpty() || phaseMask != 0)

        // Stage 1: Native C probes run FIRST so Phase 0a smaps/VMA/FD snapshot stays 100% unpolluted
        // (before KeyAttestation loads libvulkan.so or Java engines allocate/bind).
        val nativeJson = when {
            isBatch2Single || isAttSingle || isSoterSingle || isHmaSingle || isArtSingle -> "{\"process\":{},\"metrics\":{},\"findings\":[]}"
            isSingleNative -> ProbeBridge.nativeRunScanEx(probeCsv, phaseMask, flags)
            else -> ProbeBridge.nativeRunHoneyBadger()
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
            when {
                isAttSingle -> KeyAttestationHoneyBadger.run(appCtx, onlyCodes = probeTokens)
                isSingleNative || isBatch2Single || isSoterSingle || isHmaSingle || isArtSingle -> skippedTelemetry to emptyList()
                else -> KeyAttestationHoneyBadger.run(appCtx)
            }
        }
        val soterDeferred = async(Dispatchers.IO) {
            val runA11 = when {
                isSoterSingle -> true
                isSingleNative || isBatch2Single || isAttSingle || isHmaSingle || isArtSingle -> false
                else -> true
            }
            if (runA11) listOf(SoterProtocolProbes.run(appCtx)) else emptyList()
        }
        val artDeferred = async(Dispatchers.Default) {
            when {
                isArtSingle -> ZygiskArtHoneyBadger.run(appCtx)
                isHmaSingle && "B8" in probeTokens -> ZygiskArtHoneyBadger.run(appCtx)
                isSingleNative || isBatch2Single || isAttSingle || isSoterSingle || isHmaSingle -> emptyList()
                else -> ZygiskArtHoneyBadger.run(appCtx)
            }
        }
        val hmaDeferred = async(Dispatchers.IO) {
            when {
                isHmaSingle -> HmaRemoteHoneyBadger.run(appCtx, onlyCodes = probeTokens)
                isSingleNative || isBatch2Single || isAttSingle || isSoterSingle || isArtSingle -> emptyList()
                else -> HmaRemoteHoneyBadger.run(appCtx)
            }
        }
        val b2Deferred = async(Dispatchers.IO) {
            val runB2 = when {
                isBatch2Single -> "B2" in probeTokens
                isSingleNative || isAttSingle || isSoterSingle || isHmaSingle || isArtSingle -> false
                else -> true
            }
            if (runB2) {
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
            val runD1D2 = when {
                isBatch2Single -> "D1" in probeTokens || "D2" in probeTokens || "B9" in probeTokens || "B13" in probeTokens
                isSingleNative || isAttSingle || isSoterSingle || isHmaSingle || isArtSingle -> false
                else -> true
            }
            if (runD1D2) {
                val mainRoScopeJson = runCatching { ProbeBridge.nativeRunMainRoScopeFp() }.getOrDefault("{}")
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
            val runB15 = when {
                isBatch2Single -> "B15" in probeTokens
                isSingleNative || isAttSingle || isSoterSingle || isHmaSingle || isArtSingle -> false
                else -> true
            }
            if (runB15) listOf(EarlyIoProbeRunner.run(appCtx)) else emptyList()
        }

        val (attTel, attFindings) = attDeferred.await()
        val rawSoterFindings = soterDeferred.await()
        val artFindings = artDeferred.await()
        val hmaFindings = hmaDeferred.await()
        val batch2Findings = b2Deferred.await() + d1d2Deferred.await() + b15Deferred.await()

        var c3SoterDirAnom = false
        var c5SoterMountAnom = false
        natObj?.optJSONArray("findings")?.let { arr ->
            for (i in 0 until arr.length()) {
                val f = arr.optJSONObject(i) ?: continue
                when (f.optString("code")) {
                    "C3" -> if (f.optJSONObject("rawEvidence")?.optBoolean("soterAppDirAnom", false) == true) {
                        c3SoterDirAnom = true
                    }
                    "C5" -> if (f.optJSONObject("rawEvidence")?.optBoolean("soterMountAnom", false) == true) {
                        c5SoterMountAnom = true
                    }
                }
            }
        }
        val d2SoterScopeSplit = batch2Findings.any { f ->
            if (f.code != "D2" || f.verdict != "DETECTED") false
            else {
                val rawD2 = f.rawEvidence?.let { runCatching { JSONObject(it) }.getOrNull() }
                rawD2?.optBoolean("soterScopeSplit", false) == true ||
                    f.evidence.contains("/system_ext/app", ignoreCase = true) ||
                    f.evidence.contains("/product/app", ignoreCase = true) ||
                    f.evidence.contains("SoterService", ignoreCase = true)
            }
        }
        val soterFindings = rawSoterFindings.map { f ->
            if (f.code == "A11") {
                SoterProtocolProbes.applyJointCorroboration(
                    f, attTel, c3SoterDirAnom, c5SoterMountAnom, d2SoterScopeSplit,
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

        // Persist ADB diagnostics ONLY on debug builds or explicit ADB auto_run (never dump error JSON!)
        if ((BuildConfig.DEBUG || isExternalIntent) && !nativeHasError) {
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
