package com.scdetector.app

import android.app.Application
import android.os.Build
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

data class HoneypotUiState(
    val isRunning: Boolean = false,
    val scanStageKey: String = "",
    val scanElapsedSec: Int = 0,
    val report: UnifiedHoneyBadgerReport? = null,
    val errorMsg: String? = null,
    val elapsedMs: Long = 0L,
    val updateState: UpdateCheckState = UpdateCheckState.Idle,
)

class HoneypotViewModel @JvmOverloads constructor(
    application: Application,
    private val gateway: NativeProbeGateway = ProbeBridge,
) : AndroidViewModel(application) {

    companion object {
        private const val ENGINE_TIMEOUT_ATTESTATION_MS = 45_000L
        private const val ENGINE_TIMEOUT_IPC_MS = 18_000L
        private val watchdogThreadIdx = AtomicInteger(1)
        private val watchdogExecutor = Executors.newCachedThreadPool { r ->
            Thread(r, "hb-watchdog-${watchdogThreadIdx.getAndIncrement()}").apply { isDaemon = true }
        }
    }

    /**
     * Runs a blocking Binder/JNI probe outside structured coroutineScope cancellation blocking:
     * if an uncancellable remote IBinder.transact() hangs beyond [timeoutMs], this returns
     * [onTimeout] immediately so the pipeline and UI NEVER lock up indefinitely.
     */
    private suspend fun <T> runGuardedBlocking(
        timeoutMs: Long,
        onTimeout: () -> T,
        block: () -> T,
    ): T {
        val done = CompletableDeferred<T>()
        watchdogExecutor.execute {
            try {
                done.complete(block())
            } catch (t: Throwable) {
                done.completeExceptionally(t)
            }
        }
        return withTimeoutOrNull(timeoutMs) { done.await() } ?: onTimeout()
    }

    private fun timeoutFinding(
        id: String,
        code: String,
        domain: String,
        title: String,
        stageLabel: String,
        timeoutMs: Long,
    ): HoneyBadgerFinding = HoneyBadgerFinding(
        id = id,
        domain = domain,
        title = title,
        tier = 2,
        score = 0,
        verdict = "UNAVAILABLE",
        summary = "$stageLabel 执行超时 (${timeoutMs / 1000L}s)，已触发看门狗保护并安全降级跳过",
        evidence = "watchdogTimeoutMs=$timeoutMs stage=$stageLabel",
        code = code,
        phase = 5,
        isolation = "watchdog",
    )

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
            val t0 = System.currentTimeMillis()
            val ticker = launch {
                while (true) {
                    delay(1000L)
                    val sec = ((System.currentTimeMillis() - t0) / 1000L).toInt().coerceAtLeast(1)
                    _uiState.update { cur -> if (cur.isRunning) cur.copy(scanElapsedSec = sec) else cur }
                }
            }
            try {
                _uiState.update {
                    it.copy(
                        isRunning = true,
                        scanStageKey = "native",
                        scanElapsedSec = 0,
                        errorMsg = null,
                    )
                }
                try {
                    val rep = withContext(Dispatchers.Default) {
                        executePipeline(appCtx, plan) { stage ->
                            _uiState.update { cur -> if (cur.isRunning) cur.copy(scanStageKey = stage) else cur }
                        }
                    }
                    val dt = System.currentTimeMillis() - t0
                    _uiState.update { cur ->
                        cur.copy(
                            isRunning = false,
                            scanStageKey = "",
                            scanElapsedSec = 0,
                            report = rep,
                            errorMsg = null,
                            elapsedMs = dt,
                        )
                    }
                } catch (ce: CancellationException) {
                    _uiState.update { cur -> cur.copy(isRunning = false, scanStageKey = "", scanElapsedSec = 0) }
                    throw ce
                } catch (t: Throwable) {
                    val dt = System.currentTimeMillis() - t0
                    _uiState.update { cur ->
                        cur.copy(
                            isRunning = false,
                            scanStageKey = "",
                            scanElapsedSec = 0,
                            errorMsg = t.message ?: "Scan failed",
                            elapsedMs = dt,
                        )
                    }
                }
            } finally {
                ticker.cancel()
                scanMutex.unlock()
            }
        }
    }

    private suspend fun executePipeline(
        appCtx: Application,
        plan: ProbeExecutionPlan,
        onStage: (String) -> Unit = {},
    ): UnifiedHoneyBadgerReport = coroutineScope {
        val probeCsv = plan.probeCsv
        val phaseMask = plan.phaseMask

        // Stage 1: Native C probes run FIRST so Phase 0a smaps/VMA/FD snapshot stays 100% unpolluted
        // (before KeyAttestation loads libvulkan.so or Java engines allocate/bind).
        onStage("native")
        val nativeJson = when {
            !plan.shouldRunNative -> "{\"process\":{},\"metrics\":{},\"findings\":[]}"
            !plan.isFullScan -> runGuardedBlocking(
                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                onTimeout = { "{\"error\":\"native_engine_timeout_${ENGINE_TIMEOUT_IPC_MS}ms\",\"process\":{},\"metrics\":{},\"findings\":[]}" },
            ) { gateway.runScanEx(plan.nativeProbeCsv, phaseMask, plan.flags) }
            else -> runGuardedBlocking(
                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                onTimeout = { "{\"error\":\"native_engine_timeout_${ENGINE_TIMEOUT_IPC_MS}ms\",\"process\":{},\"metrics\":{},\"findings\":[]}" },
            ) { gateway.runHoneyBadger() }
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
        onStage("fanout")
        val attDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunAttestation) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_ATTESTATION_MS,
                    onTimeout = {
                        skippedTelemetry.copy(rootClassification = "TIMEOUT") to listOf(
                            timeoutFinding(
                                id = "att_chain_root",
                                code = "A2",
                                domain = "attestation",
                                title = "硬件证书链签名与信任根校验",
                                stageLabel = "Keystore2/KeyMint 证明引擎",
                                timeoutMs = ENGINE_TIMEOUT_ATTESTATION_MS,
                            ),
                        )
                    },
                ) {
                    KeyAttestationHoneyBadger.run(
                        context = appCtx,
                        onlyCodes = plan.attestationOnlyCodes,
                        onStatusHint = { hint -> onStage(hint) },
                    )
                }
            } else {
                skippedTelemetry to emptyList()
            }
        }
        val soterDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunSoter) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = {
                        listOf(
                            timeoutFinding(
                                id = "att_soter_protocol_audit",
                                code = "A11",
                                domain = "attestation",
                                title = "生物认证硬件密钥协议与边界校验",
                                stageLabel = "SOTER 跨进程服务",
                                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                            ),
                        )
                    },
                ) { listOf(SoterProtocolProbes.run(appCtx)) }
            } else {
                emptyList()
            }
        }
        val artDeferred = async(Dispatchers.Default) {
            if (plan.shouldRunArt) ZygiskArtHoneyBadger.run(appCtx) else emptyList()
        }
        val hmaDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunHma) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = { emptyList() },
                ) { HmaRemoteHoneyBadger.run(appCtx, onlyCodes = plan.hmaOnlyCodes) }
            } else {
                emptyList()
            }
        }
        val b2Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB2) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = {
                        listOf(
                            timeoutFinding(
                                id = "zygisk_linker_lifo",
                                code = "B2",
                                domain = "zygisk_mem",
                                title = "隔离进程链接器槽位分配与匿名页校验",
                                stageLabel = ":probe_b2 隔离进程",
                                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                            ),
                        )
                    },
                ) {
                    Batch2IsolatedRunner.run(
                        context = appCtx,
                        mainMountinfoLines = mainMiLines,
                        mainRoMountLines = mainRoLines,
                        mainRoMountHash = mainRoHash,
                        runB2 = true,
                        runD1D2 = false,
                    )
                }
            } else {
                emptyList()
            }
        }
        val d1d2Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunD1D2) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = {
                        listOf(
                            timeoutFinding(
                                id = "ksu_appzygote_selinux",
                                code = "D1",
                                domain = "ksu_abi",
                                title = "隔离孵化器安全策略与状态页一致性",
                                stageLabel = "AppZygote 隔离服务",
                                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                            ),
                        )
                    },
                ) {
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
                }
            } else {
                emptyList()
            }
        }

        val b15Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB15) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = {
                        listOf(
                            timeoutFinding(
                                id = "early_io_accounting",
                                code = "B15",
                                domain = "zygisk_mem",
                                title = "进程早期读写记账与通道自检",
                                stageLabel = "早期 I/O 对比进程",
                                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                            ),
                        )
                    },
                ) { listOf(EarlyIoProbeRunner.run(appCtx)) }
            } else {
                emptyList()
            }
        }

        val b16Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB16) {
                withTimeoutOrNull(ENGINE_TIMEOUT_IPC_MS) {
                    PackageInstallerSideChannelProbe.run(appCtx)
                } ?: PackageInstallerSideChannelProbe.AuditResult(
                    finding = timeoutFinding(
                        id = "pkg_installer_oracle",
                        code = "B16",
                        domain = "zygisk_art",
                        title = "安装会话包存在性与侧载记录闭环审计",
                        stageLabel = "PackageInstaller 会话通道",
                        timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    ),
                    piSoterInstalled = false,
                )
            } else {
                null
            }
        }

        val b18SnapDeferred = async(Dispatchers.IO) {
            if (plan.shouldRunB18) {
                runGuardedBlocking<CrossServiceVisibilityProbe.ChannelSnapshot?>(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = { null },
                ) { CrossServiceVisibilityProbe.collect(appCtx) }
            } else {
                null
            }
        }

        // Run B17 strictly AFTER HMA (B8), B16, and B18 sampling finish so system_server PMS Binder has zero self-contention!
        val hmaFindings = hmaDeferred.await()
        val b16Res = b16Deferred.await()
        val b18Snap = if (plan.shouldRunB18) b18SnapDeferred.await() else null
        val b17Deferred = async(Dispatchers.IO) {
            if (plan.shouldRunB17) {
                runGuardedBlocking(
                    timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    onTimeout = {
                        listOf(
                            timeoutFinding(
                                id = "pkg_visibility_correlator",
                                code = "B17",
                                domain = "zygisk_art",
                                title = "应用可见性时序与存储元数据联合审计",
                                stageLabel = "可见性时序审计",
                                timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                            ),
                        )
                    },
                ) { listOf(PackageVisibilityAuditProbe.run(appCtx, gateway)) }
            } else {
                emptyList()
            }
        }

        val (attTel, attFindings) = attDeferred.await()
        val rawSoterFindings = soterDeferred.await()
        val artFindings = artDeferred.await()
        val b17Findings = b17Deferred.await()
        val b17TimingPkgHits = b17Findings.firstOrNull { it.code == "B17" }?.rawEvidence?.let { raw ->
            runCatching {
                val arr = JSONObject(raw).optJSONArray("timingPkgHits") ?: return@runCatching emptySet()
                buildSet {
                    for (i in 0 until arr.length()) {
                        val s = arr.optString(i, "")
                        if (s.isNotEmpty()) add(s)
                    }
                }
            }.getOrDefault(emptySet())
        }.orEmpty()
        val b18Res = if (plan.shouldRunB18) {
            if (b18Snap != null) {
                CrossServiceVisibilityProbe.finalize(
                    snap = b18Snap,
                    b16PiCalibrated = b16Res?.piCalibrated == true,
                    b16PiConfirmedAbsent = b16Res?.piConfirmedAbsent.orEmpty(),
                    b16PiLiveT1Hits = b16Res?.piLiveT1Hits.orEmpty(),
                    b17TimingPkgHits = b17TimingPkgHits,
                )
            } else {
                CrossServiceVisibilityProbe.AuditResult(
                    finding = timeoutFinding(
                        id = "cross_service_pkg_oracle",
                        code = "B18",
                        domain = "zygisk_art",
                        title = "跨服务包可见性与系统配置账本审计",
                        stageLabel = "跨服务可见性审计",
                        timeoutMs = ENGINE_TIMEOUT_IPC_MS,
                    ),
                    crossSvcSoterInstalled = false,
                )
            }
        } else {
            null
        }
        val batch2Findings = b2Deferred.await() + d1d2Deferred.await() + b15Deferred.await() +
            listOfNotNull(b16Res?.finding, b18Res?.finding) + b17Findings

        val soterSignals = ProbePipelinePlanner.extractSoterSignals(
            natObj = natObj,
            batch2Findings = batch2Findings,
            piSoterInstalled = (b16Res?.piSoterInstalled == true) || (b18Res?.crossSvcSoterInstalled == true),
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
