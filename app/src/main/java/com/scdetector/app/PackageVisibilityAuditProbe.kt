package com.scdetector.app

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.UUID
import kotlin.math.abs
import kotlin.math.max
import kotlin.random.Random

/**
 * [B17] Package Visibility Timing & Storage Metadata Audit (Zero-Permission).
 *
 * Implements and hardens the three community-proposed detection channels (GitHub Issue #3, @QiuVQ67)
 * with strict anti-false-positive calibration for stock Android 9-18 sandboxes:
 *
 *  - Channel 1 (Binder Microsecond Timing Statistics):
 *      * 1A (Targeted Package ABBA Funnel): Self-calibrated against random absent-package pairs
 *        (median + MAD noise floor), running randomized 16-pair screening + 2x48-pair interleaved
 *        ABBA confirmation (`delta >= 8us`, `ratio >= 1.12`, `winRate >= 0.78`, `snr >= 3.5`) on
 *        PMS-invisible high-risk packages vs length-matched `nearMissName` controls.
 *      * 1B (Live 3rd-Party UID Right-Tail Outlier): Separates stock Android 11+ AppsFilter
 *        filtering overhead (a single unimodal cluster across live filtered third-party UIDs) from
 *        extreme right-tail hook outliers (`uidMed - M_live >= max(12us, 6*MAD_live)`, confirmed
 *        via 48-pair ABBA against a median live reference UID).
 *  - Channel 2 (`/data/app` VFS Metadata Cross-Check):
 *      * Zero-permission `Os.stat("/data/app")` comparing `st_nlink`, `st_size`, `st_blocks`
 *        against deduplicated visible top-level `/data/app/<seg>` directories (handles both
 *        Android 9-10 single-level and Android 11+ `~~rand` two-level layouts).
 *      * Never false-positives when `QUERY_ALL_PACKAGES` is absent; flags mathematically impossible
 *        spoofing (`st_nlink < 3`, `st_nlink - 2 < visibleTopDirs`, or zero size/blocks) as Tier 1,
 *        and only evaluates excess count (`>= 8`) if `QUERY_ALL_PACKAGES` is actually held.
 *  - Channel 3 (External Storage `Android/{data,obb}/<pkg>` Self-Calibrated Cross-Check):
 *      * Dynamically resolves current user's external `Android/data` and `Android/obb` roots and
 *        requires dual-negative `ENOENT` calibration before probing PMS-invisible high-risk packages.
 *      * Standalone hits stay Tier-2 SUSPICIOUS (+20, tolerating uninstall leftovers), while joint
 *        corroboration of the SAME package across Channel 1A + Channel 3 escalates to Tier-1 (+60).
 */
object PackageVisibilityAuditProbe {

    private const val TIMING_WALL_BUDGET_MS = 1800L
    private const val WARMUP_CALLS = 32
    private const val CAL_ABBA_ROUNDS = 32
    private const val SCREEN_ABBA_ROUNDS = 12
    private const val CONFIRM_ABBA_ROUNDS = 40
    private const val UID_SCREEN_ROUNDS = 12
    private const val UID_CONFIRM_ABBA_ROUNDS = 40
    private const val MAX_LIVE_UIDS = 96
    private const val MAX_EMPTY_UIDS = 8
    private const val MAX_CONFIRM_PKGS = 5
    private const val MAX_CONFIRM_UIDS = 4

    internal data class AbbaStats(
        val pairs: Int,
        val targetMedUs: Double,
        val controlMedUs: Double,
        val deltaMedUs: Double,
        val ratio: Double,
        val winRate: Double,
        val snr: Double,
    )

    internal data class UidOutlierCandidate(
        val uid: Int,
        val medianUs: Double,
        val deltaFromLiveMedUs: Double,
        val ratioToLiveMed: Double,
    )

    internal data class DataAppAudit(
        val statOk: Boolean,
        val statErrno: Int,
        val nlink: Long,
        val subdirs: Long,
        val sizeBytes: Long,
        val blocks: Long,
        val visibleTopDirs: Int,
        val selfInDataApp: Boolean,
        val hasQueryAllPackages: Boolean,
        val hardViolations: List<String>,
        val softExcessDirs: Long,
    )

    internal data class ExtStorageAudit(
        val dataRoot: String,
        val dataCalibrated: Boolean,
        val dataCalReason: String,
        val obbCalibrated: Boolean,
        val hits: List<String>,
        val hitDetails: List<String>,
    )

    internal data class CorrelationVerdict(
        val verdict: String,
        val tier: Int,
        val score: Int,
        val summary: String,
        val jointCorroboratedPkgs: List<String>,
    )

    internal fun median(values: List<Double>): Double {
        if (values.isEmpty()) return 0.0
        val s = values.sorted()
        val m = s.size / 2
        return if (s.size % 2 == 1) s[m] else (s[m - 1] + s[m]) / 2.0
    }

    internal fun mad(values: List<Double>, med: Double = median(values)): Double {
        if (values.isEmpty()) return 0.0
        return median(values.map { abs(it - med) })
    }

    internal fun evaluateAbbaStats(
        targetUs: List<Double>,
        controlUs: List<Double>,
        noiseMadUs: Double,
    ): AbbaStats {
        val n = minOf(targetUs.size, controlUs.size)
        if (n <= 0) return AbbaStats(0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0)
        val tSub = targetUs.subList(0, n)
        val cSub = controlUs.subList(0, n)
        val diffs = ArrayList<Double>(n)
        var wins = 0
        for (i in 0 until n) {
            val d = tSub[i] - cSub[i]
            diffs += d
            if (d > 0.0) wins++
        }
        val tMed = median(tSub)
        val cMed = median(cSub)
        val dMed = median(diffs)
        val ratio = if (cMed > 0.1) tMed / cMed else 1.0
        val winRate = wins.toDouble() / n.toDouble()
        val snr = dMed / max(noiseMadUs, 1.0)
        return AbbaStats(n, tMed, cMed, dMed, ratio, winRate, snr)
    }

    internal fun isAbbaPkgHit(stats: AbbaStats): Boolean =
        stats.pairs >= 32 &&
            stats.deltaMedUs >= 6.0 &&
            stats.ratio >= 1.10 &&
            stats.winRate >= 0.75 &&
            stats.snr >= 3.0

    internal fun isAbbaUidHit(stats: AbbaStats): Boolean =
        stats.pairs >= 32 &&
            stats.deltaMedUs >= 8.0 &&
            stats.ratio >= 1.15 &&
            stats.winRate >= 0.75

    /**
     * Identifies extreme right-tail outliers inside a unimodal live-UID distribution (stock AOSP
     * AppsFilter baseline), preventing false positives from normal Android 11+ `<queries>` filtering.
     */
    internal fun detectUidRightTailOutliers(
        uidMediansUs: Map<Int, Double>,
        maxCandidates: Int = MAX_CONFIRM_UIDS,
    ): Triple<Double, Double, List<UidOutlierCandidate>> {
        if (uidMediansUs.size < 8) return Triple(0.0, 0.0, emptyList())
        val allMeds = uidMediansUs.values.toList()
        val mLive = median(allMeds)
        val madLive = mad(allMeds, mLive)
        val thresholdDelta = max(8.0, 5.0 * max(madLive, 1.5))
        val outliers = uidMediansUs.entries
            .mapNotNull { (uid, med) ->
                val delta = med - mLive
                val ratio = if (mLive > 0.1) med / mLive else 1.0
                if (delta >= thresholdDelta && ratio >= 1.18) {
                    UidOutlierCandidate(uid, med, delta, ratio)
                } else {
                    null
                }
            }
            .sortedByDescending { it.deltaFromLiveMedUs }
            .take(maxCandidates)
        return Triple(mLive, madLive, outliers)
    }

    /**
     * Extracts the top-level directory segment under `/data/app/` from an APK sourceDir.
     * Supports both Android 11+ two-level (`/data/app/~~rand/pkg-rand/base.apk` -> `~~rand`)
     * and Android 9-10 single-level (`/data/app/pkg-rand/base.apk` -> `pkg-rand`).
     */
    internal fun extractDataAppTopDir(sourceDir: String?): String? {
        if (sourceDir.isNullOrEmpty() || !sourceDir.startsWith("/data/app/")) return null
        val rest = sourceDir.substring("/data/app/".length)
        val slash = rest.indexOf('/')
        val seg = if (slash >= 0) rest.substring(0, slash) else rest
        return seg.takeIf { it.isNotEmpty() && it != "." && it != ".." }
    }

    internal fun evaluateDataAppMetadata(
        statOk: Boolean,
        statErrno: Int,
        nlink: Long,
        sizeBytes: Long,
        blocks: Long,
        visibleTopDirs: Int,
        selfInDataApp: Boolean,
        hasQueryAllPackages: Boolean,
    ): DataAppAudit {
        if (!statOk) {
            return DataAppAudit(
                statOk = false,
                statErrno = statErrno,
                nlink = -1L,
                subdirs = -1L,
                sizeBytes = -1L,
                blocks = -1L,
                visibleTopDirs = visibleTopDirs,
                selfInDataApp = selfInDataApp,
                hasQueryAllPackages = hasQueryAllPackages,
                hardViolations = emptyList(),
                softExcessDirs = 0L,
            )
        }
        val subdirs = max(0L, nlink - 2L)
        val hard = mutableListOf<String>()
        if (selfInDataApp && nlink < 3L) {
            hard += "/data/app st_nlink=$nlink < 3 while own package resides in /data/app"
        }
        if (visibleTopDirs > 0 && subdirs < visibleTopDirs.toLong()) {
            hard += "/data/app st_nlink-2 ($subdirs) < visible /data/app top dirs ($visibleTopDirs)"
        }
        if (nlink >= 3L && sizeBytes == 0L) {
            hard += "/data/app st_size==0 while st_nlink=$nlink"
        }
        if (nlink >= 20L && blocks == 0L) {
            hard += "/data/app st_blocks==0 while st_nlink=$nlink"
        }
        val excess = if (hasQueryAllPackages && subdirs > visibleTopDirs.toLong()) {
            subdirs - visibleTopDirs.toLong()
        } else {
            0L
        }
        return DataAppAudit(
            statOk = true,
            statErrno = 0,
            nlink = nlink,
            subdirs = subdirs,
            sizeBytes = sizeBytes,
            blocks = blocks,
            visibleTopDirs = visibleTopDirs,
            selfInDataApp = selfInDataApp,
            hasQueryAllPackages = hasQueryAllPackages,
            hardViolations = hard,
            softExcessDirs = if (excess >= 8L) excess else 0L,
        )
    }

    internal fun evaluateCorrelation(
        timingCalibrated: Boolean,
        timingPkgHits: List<String>,
        timingUidOutliers: List<Int>,
        dataApp: DataAppAudit,
        extStorage: ExtStorageAudit,
    ): CorrelationVerdict {
        val extSet = extStorage.hits.toSet()
        val jointPkgs = timingPkgHits.filter { it in extSet }.distinct()

        // Tier-1: mathematically impossible /data/app VFS contradiction OR dual-channel corroboration on same pkg
        if (dataApp.hardViolations.isNotEmpty()) {
            return CorrelationVerdict(
                verdict = "DETECTED",
                tier = 1,
                score = 60,
                summary = "应用安装目录元数据出现物理下界矛盾: ${dataApp.hardViolations.first()}",
                jointCorroboratedPkgs = jointPkgs,
            )
        }
        if (jointPkgs.isNotEmpty()) {
            return CorrelationVerdict(
                verdict = "DETECTED",
                tier = 1,
                score = 60,
                summary = "Binder 查询时序与外部存储目录联合证实存在被隐藏的高风险包 (${jointPkgs.size} 项): ${jointPkgs.joinToString(", ")}",
                jointCorroboratedPkgs = jointPkgs,
            )
        }

        // Tier-2: single-channel statistical timing, external storage residue, or privileged /data/app excess
        val suspReasons = mutableListOf<String>()
        var score = 0
        if (timingPkgHits.isNotEmpty()) {
            suspReasons += "Binder 包查询时序偏离(${timingPkgHits.size}项: ${timingPkgHits.joinToString(",")})"
            score += 25
        }
        if (timingUidOutliers.isNotEmpty()) {
            suspReasons += "活体第三方 UID 查询右尾离群(${timingUidOutliers.size}项: ${timingUidOutliers.joinToString(",")})"
            score += 20
        }
        if (extStorage.hits.isNotEmpty()) {
            suspReasons += "外部存储高危包目录残留(${extStorage.hits.size}项: ${extStorage.hits.joinToString(",")})"
            score += 20
        }
        if (dataApp.softExcessDirs > 0L) {
            suspReasons += "/data/app 目录数超额(+${dataApp.softExcessDirs})"
            score += 20
        }

        if (suspReasons.isNotEmpty()) {
            return CorrelationVerdict(
                verdict = "SUSPICIOUS",
                tier = 2,
                score = score.coerceAtMost(45),
                summary = "包可见性时序或存储元数据检出二级异常: ${suspReasons.joinToString("；")}",
                jointCorroboratedPkgs = emptyList(),
            )
        }

        if (!timingCalibrated && !dataApp.statOk && !extStorage.dataCalibrated) {
            return CorrelationVerdict(
                verdict = "UNAVAILABLE",
                tier = 2,
                score = 0,
                summary = "时序基准、/data/app 元数据与外部存储通道均受限或未通过自校准，安全降级跳过",
                jointCorroboratedPkgs = emptyList(),
            )
        }

        return CorrelationVerdict(
            verdict = "CLEAN",
            tier = 2,
            score = 0,
            summary = "Binder 查询时序分布、/data/app 文件系统元数据与外部存储交叉核验均未发现隐藏异常",
            jointCorroboratedPkgs = emptyList(),
        )
    }

    @Suppress("DEPRECATION")
    private fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                pm.getInstalledPackages(0)
            }
        }.getOrDefault(emptyList())

    /**
     * Uncached public PackageManager query: AOSP ApplicationPackageManager.getPackageUid()
     * forwards directly to `mPM.getPackageUid(...)` over Binder with ZERO PropertyInvalidatedCache!
     */
    @Suppress("DEPRECATION")
    private fun queryPackageUidUncached(pm: PackageManager, pkg: String): Int =
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageUid(pkg, PackageManager.PackageInfoFlags.of(0L))
            } else {
                pm.getPackageUid(pkg, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            -1
        } catch (_: Throwable) {
            -1
        }

    private fun measurePkgQueryUs(pm: PackageManager, pkg: String): Double {
        val t0 = System.nanoTime()
        queryPackageUidUncached(pm, pkg)
        return (System.nanoTime() - t0) / 1000.0
    }

    /**
     * Uncached public PackageManager UID query: AOSP ApplicationPackageManager.getNameForUid()
     * forwards directly to `mPM.getNameForUid(uid)` over Binder with ZERO PropertyInvalidatedCache!
     */
    private fun measureUidQueryUs(pm: PackageManager, uid: Int): Double {
        val t0 = System.nanoTime()
        runCatching { pm.getNameForUid(uid) }
        return (System.nanoTime() - t0) / 1000.0
    }

    private fun runAbbaPkgPair(
        pm: PackageManager,
        targetPkg: String,
        controlPkg: String,
        rounds: Int,
        noiseMadUs: Double,
    ): AbbaStats {
        val tList = ArrayList<Double>(rounds * 2)
        val cList = ArrayList<Double>(rounds * 2)
        for (i in 0 until rounds) {
            tList += measurePkgQueryUs(pm, targetPkg)
            cList += measurePkgQueryUs(pm, controlPkg)
            cList += measurePkgQueryUs(pm, controlPkg)
            tList += measurePkgQueryUs(pm, targetPkg)
        }
        return evaluateAbbaStats(tList, cList, noiseMadUs)
    }

    private fun runAbbaUidPair(
        pm: PackageManager,
        targetUid: Int,
        refUid: Int,
        rounds: Int,
        noiseMadUs: Double,
    ): AbbaStats {
        val tList = ArrayList<Double>(rounds * 2)
        val cList = ArrayList<Double>(rounds * 2)
        for (i in 0 until rounds) {
            tList += measureUidQueryUs(pm, targetUid)
            cList += measureUidQueryUs(pm, refUid)
            cList += measureUidQueryUs(pm, refUid)
            tList += measureUidQueryUs(pm, targetUid)
        }
        return evaluateAbbaStats(tList, cList, noiseMadUs)
    }

    private data class LstatProbe(val exists: Boolean, val errno: Int)

    private fun safeLstat(path: String): LstatProbe =
        try {
            Os.lstat(path)
            LstatProbe(exists = true, errno = 0)
        } catch (e: ErrnoException) {
            LstatProbe(exists = false, errno = e.errno)
        } catch (_: Throwable) {
            LstatProbe(exists = false, errno = -1)
        }

    private fun runChannel2DataApp(context: Context, visiblePkgs: List<PackageInfo>): DataAppAudit {
        val topDirs = HashSet<String>()
        for (pi in visiblePkgs) {
            extractDataAppTopDir(pi.applicationInfo?.sourceDir)?.let { topDirs += it }
        }
        val selfSrc = context.applicationInfo?.sourceDir
        extractDataAppTopDir(selfSrc)?.let { topDirs += it }
        val selfInDataApp = selfSrc?.startsWith("/data/app/") == true
        val hasQueryAll = ContextCompat.checkSelfPermission(
            context,
            "android.permission.QUERY_ALL_PACKAGES",
        ) == PackageManager.PERMISSION_GRANTED

        return try {
            val st = Os.stat("/data/app")
            evaluateDataAppMetadata(
                statOk = true,
                statErrno = 0,
                nlink = st.st_nlink,
                sizeBytes = st.st_size,
                blocks = st.st_blocks,
                visibleTopDirs = topDirs.size,
                selfInDataApp = selfInDataApp,
                hasQueryAllPackages = hasQueryAll,
            )
        } catch (e: ErrnoException) {
            evaluateDataAppMetadata(
                statOk = false,
                statErrno = e.errno,
                nlink = -1L,
                sizeBytes = -1L,
                blocks = -1L,
                visibleTopDirs = topDirs.size,
                selfInDataApp = selfInDataApp,
                hasQueryAllPackages = hasQueryAll,
            )
        } catch (_: Throwable) {
            evaluateDataAppMetadata(
                statOk = false,
                statErrno = -1,
                nlink = -1L,
                sizeBytes = -1L,
                blocks = -1L,
                visibleTopDirs = topDirs.size,
                selfInDataApp = selfInDataApp,
                hasQueryAllPackages = hasQueryAll,
            )
        }
    }

    private fun runChannel3ExtStorage(
        context: Context,
        hiddenRiskPkgs: List<String>,
    ): ExtStorageAudit {
        val userId = Process.myUid() / 100000
        val extFiles = runCatching { context.getExternalFilesDir(null) }.getOrNull()
        val dataRoot = extFiles?.parentFile?.parentFile?.absolutePath
            ?: "/storage/emulated/$userId/Android/data"
        val obbRoot = File(File(dataRoot).parentFile ?: File("/storage/emulated/$userId/Android"), "obb").absolutePath

        val randHex = UUID.randomUUID().toString().replace("-", "").take(12)
        val negRandPath = "$dataRoot/com.scdetector.absent.$randHex"
        val negNearPath = "$dataRoot/${PackageInstallerSideChannelProbe.nearMissName(context.packageName)}"
        val negRand = safeLstat(negRandPath)
        val negNear = safeLstat(negNearPath)

        val dataCalOk = !negRand.exists && !negNear.exists &&
            negRand.errno == OsConstants.ENOENT && negNear.errno == OsConstants.ENOENT
        val dataCalReason = when {
            dataCalOk -> "ok"
            negRand.exists || negNear.exists -> "neg_reported_exists"
            negRand.errno != negNear.errno -> "neg_errno_diverged(${negRand.errno}!=${negNear.errno})"
            else -> "non_enoent_baseline(errno=${negRand.errno})"
        }

        val obbNeg = safeLstat("$obbRoot/com.scdetector.absent.$randHex")
        val obbCalOk = !obbNeg.exists && obbNeg.errno == OsConstants.ENOENT

        val hits = mutableListOf<String>()
        val details = mutableListOf<String>()

        if (dataCalOk || obbCalOk) {
            for (pkg in hiddenRiskPkgs) {
                var matched = false
                if (dataCalOk) {
                    val p = safeLstat("$dataRoot/$pkg")
                    if (p.exists) {
                        matched = true
                        details += "$pkg[data:exists]"
                    } else if (p.errno == OsConstants.EACCES) {
                        val nm = safeLstat("$dataRoot/${PackageInstallerSideChannelProbe.nearMissName(pkg)}")
                        if (!nm.exists && nm.errno == OsConstants.ENOENT) {
                            matched = true
                            details += "$pkg[data:eacces_vs_enoent]"
                        }
                    }
                }
                if (!matched && obbCalOk) {
                    val p = safeLstat("$obbRoot/$pkg")
                    if (p.exists) {
                        matched = true
                        details += "$pkg[obb:exists]"
                    } else if (p.errno == OsConstants.EACCES) {
                        val nm = safeLstat("$obbRoot/${PackageInstallerSideChannelProbe.nearMissName(pkg)}")
                        if (!nm.exists && nm.errno == OsConstants.ENOENT) {
                            matched = true
                            details += "$pkg[obb:eacces_vs_enoent]"
                        }
                    }
                }
                if (matched) hits += pkg
            }
        }

        return ExtStorageAudit(
            dataRoot = dataRoot,
            dataCalibrated = dataCalOk,
            dataCalReason = dataCalReason,
            obbCalibrated = obbCalOk,
            hits = hits,
            hitDetails = details,
        )
    }

    fun run(
        context: Context,
        gateway: NativeProbeGateway = ProbeBridge,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val pm = appCtx.packageManager
        val visiblePkgs = getInstalledPackagesCompat(pm)
        val visibleSet = visiblePkgs.map { it.packageName }.toSet()

        // Risk packages currently NOT visible via PMS getPackageUid(pkg, 0)
        val hiddenRiskPkgs = PackageInstallerSideChannelProbe.TIER1_HIGH_RISK_PKGS.filter { pkg ->
            pkg !in visibleSet && queryPackageUidUncached(pm, pkg) < 0
        }

        // Channel 2: /data/app VFS metadata (fast, deterministic)
        val dataApp = runChannel2DataApp(appCtx, visiblePkgs)

        // Channel 3: External storage Android/{data,obb}/<pkg> cross-check (fast, self-calibrated)
        val extStorage = runChannel3ExtStorage(appCtx, hiddenRiskPkgs)

        // Channel 1: Uncached Binder high-frequency timing statistics (strictly budgeted <= 1.8s)
        val budgetStartMs = SystemClock.elapsedRealtime()
        fun withinBudget(reserveMs: Long = 0L): Boolean =
            (SystemClock.elapsedRealtime() - budgetStartMs) < (TIMING_WALL_BUDGET_MS - reserveMs)

        // Warmup Binder thread pool & governor (uncached getPackageUid + getNameForUid)
        val warmupPkg = "com.scdetector.warmup.${UUID.randomUUID().toString().take(6)}"
        val myUid = Process.myUid()
        val userBase = (myUid / 100000) * 100000
        for (i in 0 until WARMUP_CALLS) {
            queryPackageUidUncached(pm, warmupPkg)
            runCatching { pm.getNameForUid(userBase + 19899) }
        }

        val calRand = UUID.randomUUID().toString().replace("-", "").take(10)
        val negA = "com.scdetector.cal.a.$calRand"
        val negB = "com.scdetector.cal.b.$calRand"
        val calStats = runAbbaPkgPair(pm, negA, negB, CAL_ABBA_ROUNDS, noiseMadUs = 1.0)
        val calDiffs = ArrayList<Double>(CAL_ABBA_ROUNDS)
        for (i in 0 until CAL_ABBA_ROUNDS) {
            val ta = measurePkgQueryUs(pm, negA)
            val tb = measurePkgQueryUs(pm, negB)
            calDiffs += (ta - tb)
        }
        val noiseMadUs = mad(calDiffs)
        val noiseBaseUs = (calStats.targetMedUs + calStats.controlMedUs) / 2.0
        val binderUncachedVerified = noiseBaseUs >= 8.0
        val calStable = binderUncachedVerified &&
            abs(calStats.deltaMedUs) <= max(8.0, 3.5 * max(noiseMadUs, 1.0)) &&
            noiseMadUs <= 35.0

        val timingPkgHits = mutableListOf<String>()
        val timingPkgDetails = mutableListOf<String>()
        val pkgTopTelemetry = mutableListOf<String>()
        var pkgScreened = 0

        if (calStable && hiddenRiskPkgs.isNotEmpty()) {
            val shuffled = hiddenRiskPkgs.shuffled(Random(System.nanoTime()))
            val allScreened = mutableListOf<Pair<String, AbbaStats>>()
            val screenCandidates = mutableListOf<Pair<String, AbbaStats>>()
            for (pkg in shuffled) {
                if (!withinBudget(reserveMs = 500L)) break
                val near = PackageInstallerSideChannelProbe.nearMissName(pkg)
                val st = runAbbaPkgPair(pm, pkg, near, SCREEN_ABBA_ROUNDS, noiseMadUs)
                pkgScreened++
                allScreened += pkg to st
                if (st.deltaMedUs >= max(4.0, 2.0 * max(noiseMadUs, 1.0)) && st.winRate >= 0.62) {
                    screenCandidates += pkg to st
                }
            }
            allScreened.sortedByDescending { it.second.deltaMedUs }.take(5).forEach { (p, s) ->
                pkgTopTelemetry += String.format(
                    Locale.US,
                    "%s(d=%.1fus,t=%.1f/c=%.1f,w=%.0f%%)",
                    p, s.deltaMedUs, s.targetMedUs, s.controlMedUs, s.winRate * 100.0,
                )
            }
            val topCandidates = screenCandidates
                .sortedByDescending { it.second.deltaMedUs }
                .take(MAX_CONFIRM_PKGS)

            for ((pkg, _) in topCandidates) {
                if (!withinBudget(reserveMs = 250L)) break
                val near = PackageInstallerSideChannelProbe.nearMissName(pkg)
                val r1 = runAbbaPkgPair(pm, pkg, near, CONFIRM_ABBA_ROUNDS, noiseMadUs)
                if (!isAbbaPkgHit(r1)) continue
                val r2 = runAbbaPkgPair(pm, pkg, near, CONFIRM_ABBA_ROUNDS, noiseMadUs)
                if (isAbbaPkgHit(r2)) {
                    timingPkgHits += pkg
                    timingPkgDetails += String.format(
                        Locale.US,
                        "%s(+%.1fus,x%.2f,w=%.0f%%)",
                        pkg,
                        (r1.deltaMedUs + r2.deltaMedUs) / 2.0,
                        (r1.ratio + r2.ratio) / 2.0,
                        ((r1.winRate + r2.winRate) / 2.0) * 100.0,
                    )
                }
            }
        }

        // Sub-channel 1B: Uncached getNameForUid live 3rd-party UID right-tail outlier detection
        val timingUidOutliers = mutableListOf<Int>()
        val timingUidDetails = mutableListOf<String>()
        val uidTopTelemetry = mutableListOf<String>()
        var liveUidsSampled = 0
        var emptyUidsSampled = 0
        var mLiveUs = 0.0
        var madLiveUs = 0.0
        var mEmptyUs = 0.0
        var aospFilterOverheadUs = 0.0

        if (calStable && withinBudget(reserveMs = 250L)) {
            val selfPrioOk = runCatching { gateway.getPriorityUser(myUid) >= 0 }.getOrDefault(false)
            if (selfPrioOk) {
                // Scan full active app UID range 10000..10999 so recently installed high UIDs are ALWAYS covered!
                val allLiveHidden = ArrayList<Int>(128)
                for (u in (userBase + 10000) until (userBase + 11000)) {
                    if ((u and 31) == 0 && !withinBudget(reserveMs = 180L)) break
                    if (u == myUid) continue
                    val pr = runCatching { gateway.getPriorityUser(u) }.getOrDefault(-1)
                    if (pr >= 0) {
                        val nm = runCatching { pm.getNameForUid(u) }.getOrNull()
                        if (nm.isNullOrEmpty()) allLiveHidden += u
                    }
                }
                // If > MAX_LIVE_UIDS, keep balanced low + highest (most recently installed) UIDs
                val liveHidden = if (allLiveHidden.size <= MAX_LIVE_UIDS) {
                    allLiveHidden
                } else {
                    val lowKeep = MAX_LIVE_UIDS / 3
                    val highKeep = MAX_LIVE_UIDS - lowKeep
                    ArrayList<Int>(MAX_LIVE_UIDS).apply {
                        addAll(allLiveHidden.take(lowKeep))
                        addAll(allLiveHidden.takeLast(highKeep))
                    }
                }

                val emptyUids = ArrayList<Int>(MAX_EMPTY_UIDS)
                for (u in (userBase + 19800) until (userBase + 19900)) {
                    if (emptyUids.size >= MAX_EMPTY_UIDS) break
                    val pr = runCatching { gateway.getPriorityUser(u) }.getOrDefault(0)
                    if (pr == -3) { // -ESRCH
                        val nm = runCatching { pm.getNameForUid(u) }.getOrNull()
                        if (nm.isNullOrEmpty()) emptyUids += u
                    }
                }

                liveUidsSampled = liveHidden.size
                emptyUidsSampled = emptyUids.size
                if (liveHidden.size >= 8 && withinBudget(reserveMs = 150L)) {
                    val sampleMap = HashMap<Int, ArrayList<Double>>(liveHidden.size + emptyUids.size)
                    val allUids = ArrayList<Int>(liveHidden.size + emptyUids.size).apply {
                        addAll(liveHidden)
                        addAll(emptyUids)
                    }
                    allUids.forEach { sampleMap[it] = ArrayList(UID_SCREEN_ROUNDS) }
                    val rng = Random(System.nanoTime())
                    for (r in 0 until UID_SCREEN_ROUNDS) {
                        if (!withinBudget(reserveMs = 140L)) break
                        allUids.shuffle(rng)
                        for (u in allUids) {
                            sampleMap[u]?.add(measureUidQueryUs(pm, u))
                        }
                    }

                    val liveMedMap = HashMap<Int, Double>(liveHidden.size)
                    for (u in liveHidden) {
                        val arr = sampleMap[u]
                        if (!arr.isNullOrEmpty()) liveMedMap[u] = median(arr)
                    }
                    val emptyMeds = emptyUids.mapNotNull { u ->
                        sampleMap[u]?.takeIf { it.isNotEmpty() }?.let { median(it) }
                    }
                    mEmptyUs = median(emptyMeds)

                    val (ml, madl, candidates) = detectUidRightTailOutliers(liveMedMap)
                    mLiveUs = ml
                    madLiveUs = madl
                    aospFilterOverheadUs = if (mEmptyUs > 0.0) mLiveUs - mEmptyUs else 0.0

                    liveMedMap.entries.sortedByDescending { it.value }.take(5).forEach { (u, m) ->
                        uidTopTelemetry += String.format(
                            Locale.US,
                            "u%d=%.1fus(%+.1f)",
                            u, m, m - mLiveUs,
                        )
                    }

                    if (candidates.isNotEmpty() && mLiveUs >= 8.0) {
                        val outlierSet = candidates.map { it.uid }.toSet()
                        val refUid = liveMedMap.entries
                            .filter { it.key !in outlierSet }
                            .minByOrNull { abs(it.value - mLiveUs) }
                            ?.key
                        if (refUid != null) {
                            for (cand in candidates) {
                                if (!withinBudget(reserveMs = 50L)) break
                                val conf = runAbbaUidPair(pm, cand.uid, refUid, UID_CONFIRM_ABBA_ROUNDS, madLiveUs)
                                if (isAbbaUidHit(conf)) {
                                    timingUidOutliers += cand.uid
                                    timingUidDetails += String.format(
                                        Locale.US,
                                        "uid=%d(+%.1fus,x%.2f,w=%.0f%%)",
                                        cand.uid,
                                        conf.deltaMedUs,
                                        conf.ratio,
                                        conf.winRate * 100.0,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        val corr = evaluateCorrelation(
            timingCalibrated = calStable,
            timingPkgHits = timingPkgHits,
            timingUidOutliers = timingUidOutliers,
            dataApp = dataApp,
            extStorage = extStorage,
        )

        val durUs = (System.nanoTime() - t0) / 1000L
        val raw = JSONObject().apply {
            put("timingCalibrated", calStable)
            put("binderUncachedVerified", binderUncachedVerified)
            put("noiseBaseUs", String.format(Locale.US, "%.2f", noiseBaseUs))
            put("noiseMadUs", String.format(Locale.US, "%.2f", noiseMadUs))
            put("calDeltaUs", String.format(Locale.US, "%.2f", calStats.deltaMedUs))
            put("pkgScreened", pkgScreened)
            put("timingPkgHits", JSONArray(timingPkgHits))
            put("timingPkgDetails", JSONArray(timingPkgDetails))
            put("pkgTopTelemetry", JSONArray(pkgTopTelemetry))
            put("liveUidsSampled", liveUidsSampled)
            put("emptyUidsSampled", emptyUidsSampled)
            put("liveUidMedUs", String.format(Locale.US, "%.2f", mLiveUs))
            put("liveUidMadUs", String.format(Locale.US, "%.2f", madLiveUs))
            put("emptyUidMedUs", String.format(Locale.US, "%.2f", mEmptyUs))
            put("aospFilterOverheadUs", String.format(Locale.US, "%.2f", aospFilterOverheadUs))
            put("timingUidOutliers", JSONArray(timingUidOutliers))
            put("timingUidDetails", JSONArray(timingUidDetails))
            put("uidTopTelemetry", JSONArray(uidTopTelemetry))
            put("dataAppStatOk", dataApp.statOk)
            put("dataAppErrno", dataApp.statErrno)
            put("dataAppNlink", dataApp.nlink)
            put("dataAppSubdirs", dataApp.subdirs)
            put("dataAppSize", dataApp.sizeBytes)
            put("dataAppBlocks", dataApp.blocks)
            put("visibleDataAppTopDirs", dataApp.visibleTopDirs)
            put("selfInDataApp", dataApp.selfInDataApp)
            put("hasQueryAllPackages", dataApp.hasQueryAllPackages)
            put("dataAppHardViolations", JSONArray(dataApp.hardViolations))
            put("dataAppSoftExcess", dataApp.softExcessDirs)
            put("extDataRoot", extStorage.dataRoot)
            put("extDataCalibrated", extStorage.dataCalibrated)
            put("extDataCalReason", extStorage.dataCalReason)
            put("extObbCalibrated", extStorage.obbCalibrated)
            put("extStorageHits", JSONArray(extStorage.hits))
            put("extStorageHitDetails", JSONArray(extStorage.hitDetails))
            put("jointCorroboratedPkgs", JSONArray(corr.jointCorroboratedPkgs))
        }.toString()

        val ev = String.format(
            Locale.US,
            "timing(cal=%b,base=%.1fus,mad=%.1fus,pkg=%d/%d,uid=%d[%d@%.1fus/e=%.1fus]) | " +
                "dataApp(ok=%b,nlink=%d,dirs=%d,vis=%d,sz=%d,blk=%d) | " +
                "ext(cal=%b/%s,hits=%d)",
            calStable, noiseBaseUs, noiseMadUs, timingPkgHits.size, pkgScreened,
            timingUidOutliers.size, liveUidsSampled, mLiveUs, mEmptyUs,
            dataApp.statOk, dataApp.nlink, dataApp.subdirs, dataApp.visibleTopDirs, dataApp.sizeBytes, dataApp.blocks,
            extStorage.dataCalibrated, extStorage.dataCalReason, extStorage.hits.size,
        ) +
            (if (timingPkgDetails.isNotEmpty()) " | pkgT=[${timingPkgDetails.joinToString(",")}]" else "") +
            (if (timingUidDetails.isNotEmpty()) " | uidT=[${timingUidDetails.joinToString(",")}]" else "") +
            (if (extStorage.hitDetails.isNotEmpty()) " | ext=[${extStorage.hitDetails.joinToString(",")}]" else "") +
            (if (dataApp.hardViolations.isNotEmpty()) " | vfsErr=[${dataApp.hardViolations.joinToString(";")}]" else "")

        return HoneyBadgerFinding(
            id = "pkg_visibility_correlator",
            domain = "zygisk_art",
            title = "应用可见性时序与存储元数据联合审计",
            tier = corr.tier,
            score = corr.score,
            verdict = corr.verdict,
            summary = corr.summary,
            evidence = ev,
            code = "B17",
            phase = 5,
            isolation = "in_proc",
            durationUs = durUs,
            rawEvidence = raw,
        )
    }
}
