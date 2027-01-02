package com.scdetector.app

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipFile

/**
 * [B16] Package Installer Session & Sideload Ledger Audit (Zero-Permission, Zero-<queries>).
 *
 * Channel 1 (Universal AOSP): Uses PackageInstaller.SessionParams(MODE_INHERIT_EXISTING) with a
 * 10-byte invalid payload ("not an apk") staged as "base.apk". Inside system_server's async
 * PackageInstallerSession handler (running as SYSTEM_UID 1000, bypassing <queries> and AppsFilter
 * visibility hooks), absent packages short-circuit with INSTALL_FAILED_INVALID_APK ("Missing
 * existing base package"), whereas installed packages proceed to APK parsing and fail with
 * INSTALL_PARSE_FAILED_NOT_APK — never entering user confirmation UI or launching EXTRA_INTENT.
 *
 * Production hardening over raw PoC:
 *  - Pre-scan cleanup of any stale own-UID sessions via installer.mySessions.
 *  - Three-point positive + dual-negative self-calibration (posSelf vs negRandom & negNearSelf);
 *    gracefully degrades to UNAVAILABLE with 0% FP if patched or restricted by the OS/OEM.
 *  - Single shared RECEIVER_NOT_EXPORTED BroadcastReceiver multiplexed by sessionId + 3-way
 *    bounded pipelining + 4.0s wall-clock cap.
 *  - Per-hit nearMissName(target) confirmation probe (0 overhead on clean devices, 0% FP).
 *  - System-anchor calibration ("com.android.settings") + "com.tencent.soter.soterserver" check
 *    feeding A11 joint anti-hiding corroboration.
 *
 * Channel 2 (Oplus / ColorOS, Issue #2 contribution by @QiuVQ67):
 *  - Zero-permission Settings.Secure "debug_package" sideload ledger matched strictly against the
 *    curated high-risk / companion package sets (never flagging benign sideloaded apps).
 */
object PackageInstallerSideChannelProbe {

    data class AuditResult(
        val finding: HoneyBadgerFinding,
        val piSoterInstalled: Boolean,
        val piCalibrated: Boolean = false,
        val piConfirmedAbsent: Set<String> = emptySet(),
        val piLiveT1Hits: Set<String> = emptySet(),
        val piLiveT2Hits: Set<String> = emptySet(),
    )

    private const val EXTRA_REQ_SID = "hb_pi_req_sid"
    private const val SINGLE_CALLBACK_TIMEOUT_MS = 1800L
    private const val BATCH_WALL_BUDGET_MS = 4000L
    private const val MAX_CONCURRENCY = 3
    private val INVALID_PAYLOAD = "not an apk".toByteArray(Charsets.US_ASCII)

    /** Tier-1 strict root / hook / app-hiding / patcher managers (0% benign use on stock devices). */
    internal val TIER1_HIGH_RISK_PKGS: List<String> = listOf(
        // Root managers
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "com.sukisu.nova",
        "org.rouyashiki.yukisu",
        "me.bmax.apatch",
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk",
        "io.github.vvb2060.magisk.lite",
        // Hook framework managers
        "org.lsposed.manager",
        "io.github.lsposed.manager",
        "org.meowcat.edxposed.manager",
        "de.robv.android.xposed.installer",
        // App-list hiding & patching tools
        "org.frknkrc44.hma_oss",
        "com.tsng.hidemyapplist",
        "com.tsng.hidemyapplist.debug",
        "com.chelpus.lackypatch",
    )

    /** Tier-2 companion hook / root-ecosystem packages (never includes general tools like Termux/MT/DevCheck/Shizuku). */
    internal val TIER2_COMPANION_PKGS: List<String> = listOf(
        "org.lsposed.lspatch",
        "me.weishu.exp",
        "io.va.exposed",
        "com.op.lspdoze",
        "cn.myflv.noactive",
        "io.github.a13e300.fusefixer",
    )

    private val TIER1_SET: Set<String> = TIER1_HIGH_RISK_PKGS.toSet()
    private val TIER2_SET: Set<String> = TIER2_COMPANION_PKGS.toSet()

    private class PendingSlot {
        val latch = CountDownLatch(1)
        @Volatile
        var intent: Intent? = null
    }

    private data class SingleProbeOutcome(
        val pkg: String,
        val callbackReceived: Boolean,
        val status: Int,
        val legacy: Int,
        val missingBase: Boolean,
        val parseFail: Boolean,
        val message: String,
        val error: String = "",
    ) {
        val signature: String get() = "$status:$legacy:$missingBase:$parseFail"
    }

    internal data class MergedChannelHits(
        val tier1Hits: List<String>,
        val tier2Hits: List<String>,
        val staleDebugT1Hits: List<String>,
        val staleDebugT2Hits: List<String> = emptyList(),
    )

    internal data class DeepLinkInspection(
        val pkg: String,
        val hasActionScheme: Boolean,
        val hasWebUiScheme: Boolean,
        val hasMagicaPreload: Boolean,
        val hasMagicaService: Boolean,
        val hasMagicaBootReceiver: Boolean,
        val autoLateLoadEnabled: Boolean,
        val hasLibKsud: Boolean,
        val hasLibAdbRoot: Boolean,
        val hasLibKernelsu: Boolean,
        val repackTimestampSplit: Boolean,
    ) {
        val nativeLibCount: Int
            get() = (if (hasLibKsud) 1 else 0) +
                (if (hasLibAdbRoot) 1 else 0) +
                (if (hasLibKernelsu) 1 else 0)

        val isTier1Confirmed: Boolean
            get() {
                val dualScheme = hasActionScheme && hasWebUiScheme
                val hasPreloadOrMagica = hasMagicaPreload || hasMagicaService || hasMagicaBootReceiver
                return nativeLibCount >= 2 ||
                    (hasPreloadOrMagica && (dualScheme || nativeLibCount >= 1)) ||
                    (dualScheme && repackTimestampSplit)
            }
    }

    internal fun isRepack1980Epoch(entryTimeMs: Long, referenceTimeMs: Long): Boolean {
        // Python ZipInfo default 1980-01-01 00:00 vs modern Gradle 1981-01-01 01:01 (both with +/-24h TZ tolerance)
        val is1980 = entryTimeMs in 315446400000L..315662400000L
        val refModern = referenceTimeMs >= 347068800000L
        return is1980 && refModern
    }

    @Suppress("DEPRECATION")
    private fun queryActivitiesCompat(pm: PackageManager, intent: Intent): List<ResolveInfo> {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(
                    intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
                )
            } else {
                pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
            }
        }.getOrDefault(emptyList())
    }

    @Suppress("DEPRECATION")
    private fun getPackageInfoCompat(pm: PackageManager, pkg: String): PackageInfo? {
        val flags = PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.MATCH_DISABLED_COMPONENTS
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                pm.getPackageInfo(pkg, flags)
            }
        }.getOrNull()
    }

    /**
     * Channel 3 (Zero-Permission, Compliant <queries>):
     * Discovers renamed, repacked, or forked privileged manager packages via registered deep-link
     * intent filters (ksu://action, ksu://webui) and requires >= 2 independent structural signals
     * (AppZygotePreload/Magica components, bundled native binary triad, or repack 1980 ZIP epoch).
     */
    private fun scanPrivilegedDeepLinkApps(context: Context): List<DeepLinkInspection> {
        val pm = context.packageManager
        val myPkg = context.packageName
        val actionPkgs = queryActivitiesCompat(
            pm,
            Intent(Intent.ACTION_VIEW, Uri.parse("ksu://action")),
        ).mapNotNull { it.activityInfo?.packageName }.filter { it != myPkg }.toSet()

        val webuiPkgs = queryActivitiesCompat(
            pm,
            Intent(Intent.ACTION_VIEW, Uri.parse("ksu://webui")),
        ).mapNotNull { it.activityInfo?.packageName }.filter { it != myPkg }.toSet()

        val candidates = (actionPkgs + webuiPkgs).take(8)
        if (candidates.isEmpty()) return emptyList()

        val results = mutableListOf<DeepLinkInspection>()
        for (pkg in candidates) {
            val pi = getPackageInfoCompat(pm, pkg)
            val appInfo = pi?.applicationInfo
            val preloadName = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && appInfo != null) {
                runCatching {
                    appInfo.javaClass.getField("zygotePreloadName").get(appInfo) as? String
                }.getOrNull().orEmpty()
            } else {
                ""
            }
            val hasMagicaPreload = preloadName.contains("AppZygotePreload", ignoreCase = true) ||
                preloadName.contains("magica", ignoreCase = true)

            var hasMagicaService = false
            pi?.services?.forEach { svc ->
                val isIso = (svc.flags and ServiceInfo.FLAG_ISOLATED_PROCESS) != 0
                val isAz = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                    (svc.flags and ServiceInfo.FLAG_USE_APP_ZYGOTE) != 0
                if ((isIso && isAz) || svc.name.contains("MagicaService", ignoreCase = true)) {
                    hasMagicaService = true
                }
            }

            var hasMagicaBootReceiver = false
            var autoLateLoadEnabled = false
            pi?.receivers?.forEach { rcv ->
                if (rcv.name.contains(".magica.", ignoreCase = true) &&
                    rcv.name.contains("BootCompletedReceiver", ignoreCase = true)
                ) {
                    hasMagicaBootReceiver = true
                    val state = runCatching {
                        pm.getComponentEnabledSetting(ComponentName(pkg, rcv.name))
                    }.getOrDefault(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT)
                    autoLateLoadEnabled = when (state) {
                        PackageManager.COMPONENT_ENABLED_STATE_ENABLED -> true
                        PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                        PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER -> false
                        else -> rcv.enabled
                    }
                }
            }

            var hasLibKsud = false
            var hasLibAdbRoot = false
            var hasLibKernelsu = false
            var ksudZipTime = -1L
            var manifestZipTime = -1L
            val srcDir = appInfo?.sourceDir
            if (!srcDir.isNullOrEmpty()) {
                runCatching {
                    val apkFile = File(srcDir)
                    if (apkFile.isFile && apkFile.canRead()) {
                        ZipFile(apkFile).use { zf ->
                            val entries = zf.entries()
                            var scannedEntries = 0
                            while (entries.hasMoreElements() && scannedEntries < 4096) {
                                val e = entries.nextElement()
                                scannedEntries++
                                val nm = e.name
                                when {
                                    nm == "AndroidManifest.xml" -> manifestZipTime = e.time
                                    nm.startsWith("lib/") && nm.endsWith("/libksud.so") -> {
                                        hasLibKsud = true
                                        ksudZipTime = e.time
                                    }
                                    nm.startsWith("lib/") && nm.endsWith("/libadbroot.so") -> hasLibAdbRoot = true
                                    nm.startsWith("lib/") && nm.endsWith("/libkernelsu.so") -> hasLibKernelsu = true
                                }
                            }
                        }
                    }
                }
            }
            val repackSplit = hasLibKsud && ksudZipTime > 0L && manifestZipTime > 0L &&
                isRepack1980Epoch(ksudZipTime, manifestZipTime)

            results += DeepLinkInspection(
                pkg = pkg,
                hasActionScheme = pkg in actionPkgs,
                hasWebUiScheme = pkg in webuiPkgs,
                hasMagicaPreload = hasMagicaPreload,
                hasMagicaService = hasMagicaService,
                hasMagicaBootReceiver = hasMagicaBootReceiver,
                autoLateLoadEnabled = autoLateLoadEnabled,
                hasLibKsud = hasLibKsud,
                hasLibAdbRoot = hasLibAdbRoot,
                hasLibKernelsu = hasLibKernelsu,
                repackTimestampSplit = repackSplit,
            )
        }
        return results
    }

    internal fun prioritizeTargets(
        debugT1Hits: List<String>,
        debugT2Hits: List<String>,
        tier1: List<String> = TIER1_HIGH_RISK_PKGS,
        tier2: List<String> = TIER2_COMPANION_PKGS,
    ): List<String> {
        val defaultAll = tier1 + tier2
        val validSet = defaultAll.toSet()
        val prioritized = (debugT1Hits + debugT2Hits).filter { it in validSet }
        return (prioritized + defaultAll).distinct()
    }

    internal fun nearMissName(target: String): String {
        if (target.isEmpty()) return "com.scdetector.absent.x"
        val last = target.last()
        val repl = when (last) {
            'v' -> 'u'
            in 'a'..'z' -> if (last == 'z') 'y' else (last.code + 1).toChar()
            in '0'..'9' -> if (last == '9') '8' else (last.code + 1).toChar()
            else -> 'v'
        }
        return target.substring(0, target.length - 1) + repl
    }

    /**
     * Merges Channel 1 (PackageInstaller) and Channel 2 (Oplus/ColorOS Settings.Secure.debug_package).
     *
     * ColorOS retains historical sideload entries in `debug_package` even after uninstall. When
     * Channel 1 (`piCalibrated == true`) actively confirms a Tier-1 package is NOT currently
     * installed (`pkg in piConfirmedAbsent`), downgrade that Channel-2-only hit from Tier-1
     * DETECTED (+65) to Tier-2 SUSPICIOUS (+25) as stale sideload ledger residue, and also track
     * confirmed-absent Tier-2 debug hits so they are labeled `[dbg-stale]`. If Channel 1 confirms
     * installed OR Channel 1 is uncalibrated/unavailable, preserve Tier-1 behavior.
     */
    internal fun mergeChannelHits(
        piCalibrated: Boolean,
        piT1Hits: List<String>,
        piT2Hits: List<String>,
        piConfirmedAbsent: Set<String>,
        debugT1Hits: List<String>,
        debugT2Hits: List<String>,
        deepLinkT1Hits: List<String> = emptyList(),
    ): MergedChannelHits {
        val piT1Set = piT1Hits.toSet()
        val piT2Set = piT2Hits.toSet()
        val activeDebugT1 = mutableListOf<String>()
        val staleDebugT1 = mutableListOf<String>()
        for (pkg in debugT1Hits) {
            if (pkg in piT1Set) {
                activeDebugT1 += pkg
            } else if (piCalibrated && pkg in piConfirmedAbsent) {
                staleDebugT1 += pkg
            } else {
                activeDebugT1 += pkg
            }
        }
        val staleDebugT2 = mutableListOf<String>()
        for (pkg in debugT2Hits) {
            if (pkg !in piT2Set && piCalibrated && pkg in piConfirmedAbsent) {
                staleDebugT2 += pkg
            }
        }
        val mergedT1 = (piT1Hits + activeDebugT1 + deepLinkT1Hits).distinct()
        val mergedT2 = (piT2Hits + debugT2Hits + staleDebugT1).distinct()
        return MergedChannelHits(
            tier1Hits = mergedT1,
            tier2Hits = mergedT2,
            staleDebugT1Hits = staleDebugT1.distinct(),
            staleDebugT2Hits = staleDebugT2.distinct(),
        )
    }

    /**
     * Channel 2: Zero-permission Oplus / ColorOS Settings.Secure "debug_package" sideload ledger
     * (contributed via GitHub Issue #2 by @QiuVQ67). Returns null on non-Oplus / absent devices.
     */
    private fun readDebugPackageLedger(context: Context): List<String>? {
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, "debug_package")
        }.getOrNull() ?: return null
        if (raw.isBlank()) return emptyList()
        return raw.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    suspend fun run(context: Context): AuditResult = coroutineScope {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val installer = appCtx.packageManager.packageInstaller
        val myPkg = appCtx.packageName

        // Channel 2: Oplus / ColorOS Settings.Secure.debug_package (fast, zero sessions)
        val debugPkgs = readDebugPackageLedger(appCtx)
        val debugPkgAvailable = debugPkgs != null
        val debugT1Hits = debugPkgs?.filter { it in TIER1_SET }.orEmpty()
        val debugT2Hits = debugPkgs?.filter { it in TIER2_SET }.orEmpty()

        // Channel 3: Compliant <queries> deep-link + APK structural audit (catches renamed/repacked/forked managers)
        val deepLinkInspections = scanPrivilegedDeepLinkApps(appCtx)
        val deepLinkT1Hits = deepLinkInspections.filter { it.isTier1Confirmed }.map { it.pkg }

        // Channel 1: PackageInstaller MODE_INHERIT_EXISTING side-channel
        // 1. Clean up any stale active sessions left over from an earlier killed run of our own UID
        var staleCleaned = 0
        runCatching {
            for (info in installer.mySessions) {
                runCatching {
                    installer.abandonSession(info.sessionId)
                    staleCleaned++
                }
            }
        }

        val batchAction = "$myPkg.HB_PI_AUDIT_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val pendingMap = ConcurrentHashMap<Int, PendingSlot>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent == null || intent.action != batchAction) return
                var sid = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                if (sid < 0) sid = intent.getIntExtra(EXTRA_REQ_SID, -1)
                val slot = if (sid >= 0) pendingMap[sid] else null
                if (slot != null) {
                    slot.intent = intent
                    slot.latch.countDown()
                }
            }
        }

        var receiverRegistered = false
        val sessionCount = AtomicInteger(0)

        fun probeOne(targetPkg: String): SingleProbeOutcome {
            var sessionId = -1
            var session: PackageInstaller.Session? = null
            var pending: PendingIntent? = null
            val slot = PendingSlot()
            return try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_INHERIT_EXISTING)
                params.setAppPackageName(targetPkg)
                sessionId = installer.createSession(params)
                sessionCount.incrementAndGet()
                pendingMap[sessionId] = slot

                val pFlags = PendingIntent.FLAG_ONE_SHOT or
                    (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
                val cbIntent = Intent(batchAction)
                    .setPackage(myPkg)
                    .putExtra(EXTRA_REQ_SID, sessionId)
                pending = PendingIntent.getBroadcast(appCtx, sessionId, cbIntent, pFlags)

                session = installer.openSession(sessionId)
                session.openWrite("base.apk", 0L, INVALID_PAYLOAD.size.toLong()).use { out ->
                    out.write(INVALID_PAYLOAD)
                    session.fsync(out)
                }
                session.commit(pending.intentSender)

                val received = slot.latch.await(SINGLE_CALLBACK_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                val extras = if (received) slot.intent?.extras else null
                if (!received || extras == null) {
                    SingleProbeOutcome(
                        pkg = targetPkg,
                        callbackReceived = false,
                        status = Int.MIN_VALUE,
                        legacy = Int.MIN_VALUE,
                        missingBase = false,
                        parseFail = false,
                        message = "",
                        error = if (!received) "timeout" else "no_extras",
                    )
                } else {
                    val status = extras.getInt(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
                    val legacy = if (extras.containsKey("android.content.pm.extra.LEGACY_STATUS")) {
                        extras.getInt("android.content.pm.extra.LEGACY_STATUS", Int.MIN_VALUE)
                    } else {
                        Int.MIN_VALUE
                    }
                    val msg = extras.getString(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
                    val missingBase = msg.contains("Missing existing base package", ignoreCase = true)
                    val parseFail = msg.contains("Failed to parse", ignoreCase = true) ||
                        msg.contains("INSTALL_PARSE_FAILED", ignoreCase = true) ||
                        msg.contains("not a valid", ignoreCase = true)
                    // NEVER launch EXTRA_INTENT even if ever attached by an OEM!
                    SingleProbeOutcome(
                        pkg = targetPkg,
                        callbackReceived = true,
                        status = status,
                        legacy = legacy,
                        missingBase = missingBase,
                        parseFail = parseFail,
                        message = msg.take(160),
                    )
                }
            } catch (t: Throwable) {
                SingleProbeOutcome(
                    pkg = targetPkg,
                    callbackReceived = false,
                    status = Int.MIN_VALUE,
                    legacy = Int.MIN_VALUE,
                    missingBase = false,
                    parseFail = false,
                    message = "",
                    error = "${t.javaClass.simpleName}:${t.message}",
                )
            } finally {
                if (sessionId >= 0) {
                    pendingMap.remove(sessionId)
                    runCatching { installer.abandonSession(sessionId) }
                }
                runCatching { session?.close() }
                runCatching { pending?.cancel() }
            }
        }

        var piCalibrated = false
        var calReason = ""
        var posSig = ""
        var negSig = ""
        var negMissingBase = false
        var sysPosSig = ""
        var piSoterInstalled = false
        var piSoterStatus = "SKIPPED"
        var piScanned = 0
        val piBudgetCapped = AtomicBoolean(false)
        var piAbortErr = ""
        val piT1Hits = mutableListOf<String>()
        val piT2Hits = mutableListOf<String>()
        val piConfirmedAbsent = mutableSetOf<String>()
        val unconfirmedHits = mutableListOf<String>()

        try {
            ContextCompat.registerReceiver(
                appCtx,
                receiver,
                IntentFilter(batchAction),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            receiverRegistered = true

            // 2. Three-point self-calibration: posSelf vs negRandom & negNearSelf
            val randHex = UUID.randomUUID().toString().replace("-", "").take(12)
            val posSelf = probeOne(myPkg)
            val negRand = probeOne("com.scdetector.absent.$randHex")
            val negNear = probeOne(nearMissName(myPkg))

            posSig = posSelf.signature
            negSig = negRand.signature
            negMissingBase = negRand.missingBase

            when {
                !posSelf.callbackReceived || !negRand.callbackReceived || !negNear.callbackReceived -> {
                    calReason = "callback_missing(pos=${posSelf.error.ifEmpty { "ok" }},n1=${negRand.error.ifEmpty { "ok" }},n2=${negNear.error.ifEmpty { "ok" }})"
                }
                negRand.signature != negNear.signature -> {
                    calReason = "neg_controls_diverged(${negRand.signature}!=${negNear.signature})"
                }
                posSelf.signature == negRand.signature -> {
                    calReason = "channel_closed_or_patched(pos==neg==${posSelf.signature})"
                }
                else -> {
                    piCalibrated = true
                    calReason = "ok"
                }
            }

            if (piCalibrated) {
                val batchStartMs = SystemClock.elapsedRealtime()
                val sem = Semaphore(MAX_CONCURRENCY)

                fun looksInstalled(o: SingleProbeOutcome, refPosSig: String): Boolean {
                    if (!o.callbackReceived) return false
                    if (o.signature == negSig) return false
                    return o.signature == refPosSig ||
                        o.signature == posSig ||
                        (negMissingBase && !o.missingBase)
                }

                // 3. System-package calibration + com.tencent.soter.soterserver check (for A11 joint anti-hiding)
                val sysAnchor = probeOne("com.android.settings")
                sysPosSig = sysAnchor.signature
                if (sysAnchor.callbackReceived && sysAnchor.signature != negSig) {
                    val soterRes = probeOne(SoterProtocolProbes.PKG)
                    if (looksInstalled(soterRes, sysPosSig)) {
                        val soterNear = probeOne(nearMissName(SoterProtocolProbes.PKG))
                        if (soterNear.callbackReceived && soterNear.signature == negSig) {
                            piSoterInstalled = true
                            piSoterStatus = "INSTALLED(${soterRes.signature})"
                        } else {
                            piSoterStatus = "UNCONFIRMED"
                        }
                    } else if (soterRes.callbackReceived) {
                        piSoterStatus = "ABSENT(${soterRes.signature})"
                    } else {
                        piSoterStatus = "ERR(${soterRes.error})"
                    }
                } else {
                    piSoterStatus = "SYS_ANCHOR_INCONCLUSIVE(${sysAnchor.signature})"
                }

                // 4. Pipelined scan of curated risk packages with hard wall-clock budget
                //    Prioritize any ColorOS debug_package hits FIRST so stale residue is always verified before the 4.0s cap!
                val allTargets = prioritizeTargets(debugT1Hits, debugT2Hits)
                val outcomes = allTargets.map { pkg ->
                    async(Dispatchers.IO) {
                        sem.withPermit {
                            if (SystemClock.elapsedRealtime() - batchStartMs >= BATCH_WALL_BUDGET_MS) {
                                piBudgetCapped.set(true)
                                return@withPermit null
                            }
                            probeOne(pkg)
                        }
                    }
                }.awaitAll().filterNotNull()

                piScanned = outcomes.size
                for (o in outcomes) {
                    if (!o.callbackReceived) {
                        if (piAbortErr.isEmpty() && o.error.isNotEmpty()) piAbortErr = "${o.pkg}:${o.error}"
                        continue
                    }
                    if (!looksInstalled(o, posSig)) {
                        piConfirmedAbsent += o.pkg
                        continue
                    }
                    // Mandatory nearMiss confirmation to guarantee 0% FP
                    val confirmNeg = probeOne(nearMissName(o.pkg))
                    if (confirmNeg.callbackReceived && confirmNeg.signature == negSig) {
                        if (o.pkg in TIER1_SET) piT1Hits += o.pkg
                        else if (o.pkg in TIER2_SET) piT2Hits += o.pkg
                    } else {
                        unconfirmedHits += "${o.pkg}(${o.signature}/near=${confirmNeg.signature})"
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (piAbortErr.isEmpty()) piAbortErr = "${t.javaClass.simpleName}:${t.message}"
        } finally {
            if (receiverRegistered) {
                runCatching { appCtx.unregisterReceiver(receiver) }
            }
        }

        // Merge Channel 1 (PackageInstaller), Channel 2 (Oplus debug_package), and Channel 3 (deep-link structural)
        val merged = mergeChannelHits(
            piCalibrated = piCalibrated,
            piT1Hits = piT1Hits,
            piT2Hits = piT2Hits,
            piConfirmedAbsent = piConfirmedAbsent,
            debugT1Hits = debugT1Hits,
            debugT2Hits = debugT2Hits,
            deepLinkT1Hits = deepLinkT1Hits,
        )
        val mergedT1 = merged.tier1Hits
        val mergedT2 = merged.tier2Hits
        val staleDebugT1Hits = merged.staleDebugT1Hits
        val staleDebugT2Hits = merged.staleDebugT2Hits
        val staleDebugAllSet = (staleDebugT1Hits + staleDebugT2Hits).toSet()
        val deepLinkT1Set = deepLinkT1Hits.toSet()

        // Cross-tag source for every hit
        fun tagSource(pkg: String): String {
            val tags = mutableListOf<String>()
            if (pkg in piT1Hits || pkg in piT2Hits) tags += "pi"
            if (pkg in deepLinkT1Set) tags += "dl"
            if (pkg in debugT1Hits || pkg in debugT2Hits) {
                tags += if (pkg in staleDebugAllSet) "dbg-stale" else "dbg"
            }
            return if (tags.isEmpty()) pkg else "$pkg[${tags.joinToString("+")}]"
        }

        val durUs = (System.nanoTime() - t0) / 1000L
        val dlArr = JSONArray()
        for (ins in deepLinkInspections) {
            dlArr.put(
                JSONObject().apply {
                    put("pkg", ins.pkg)
                    put("tier1", ins.isTier1Confirmed)
                    put("actionScheme", ins.hasActionScheme)
                    put("webUiScheme", ins.hasWebUiScheme)
                    put("preload", ins.hasMagicaPreload)
                    put("isoService", ins.hasMagicaService)
                    put("bootReceiver", ins.hasMagicaBootReceiver)
                    put("autoLateLoadEnabled", ins.autoLateLoadEnabled)
                    put("nativeLibCount", ins.nativeLibCount)
                    put("repackZipSplit", ins.repackTimestampSplit)
                },
            )
        }
        val raw = JSONObject().apply {
            put("piCalibrated", piCalibrated)
            put("calReason", calReason)
            put("posSig", posSig)
            put("negSig", negSig)
            put("sysPosSig", sysPosSig)
            put("staleCleaned", staleCleaned)
            put("sessionsUsed", sessionCount.get())
            put("piScanned", piScanned)
            put("piBudgetCapped", piBudgetCapped.get())
            put("piSoterInstalled", piSoterInstalled)
            put("piSoterStatus", piSoterStatus)
            put("piT1Hits", JSONArray(piT1Hits))
            put("piT2Hits", JSONArray(piT2Hits))
            put("unconfirmedHits", JSONArray(unconfirmedHits))
            if (piAbortErr.isNotEmpty()) put("piAbortErr", piAbortErr)
            put("debugPkgAvailable", debugPkgAvailable)
            put("debugPkgTotal", debugPkgs?.size ?: 0)
            put("debugT1Hits", JSONArray(debugT1Hits))
            put("debugT2Hits", JSONArray(debugT2Hits))
            put("staleDebugT1Hits", JSONArray(staleDebugT1Hits))
            put("staleDebugT2Hits", JSONArray(staleDebugT2Hits))
            put("deepLinkInspections", dlArr)
            put("deepLinkT1Hits", JSONArray(deepLinkT1Hits))
        }.toString()

        val ev = "pi(cal=$piCalibrated,$calReason,pos=$posSig,neg=$negSig,scanned=$piScanned/${TIER1_HIGH_RISK_PKGS.size + TIER2_COMPANION_PKGS.size},sess=${sessionCount.get()},soter=$piSoterStatus) | " +
            "dbg(avail=$debugPkgAvailable,total=${debugPkgs?.size ?: 0},t1=${debugT1Hits.size},t2=${debugT2Hits.size},staleT1=${staleDebugT1Hits.size},staleT2=${staleDebugT2Hits.size}) | " +
            "dl(cand=${deepLinkInspections.size},t1=${deepLinkT1Hits.size})" +
            (if (mergedT1.isNotEmpty()) " | T1=[${mergedT1.joinToString(",") { tagSource(it) }}]" else "") +
            (if (mergedT2.isNotEmpty()) " | T2=[${mergedT2.joinToString(",") { tagSource(it) }}]" else "")

        val finding = when {
            mergedT1.isNotEmpty() -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = "安装会话/深链结构/侧载通道证实存在高风险特权或注入管理包 (${mergedT1.size} 项): ${mergedT1.joinToString(", ") { tagSource(it) }}",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            mergedT2.isNotEmpty() -> {
                val totalStaleCount = staleDebugT1Hits.size + staleDebugT2Hits.size
                val onlyStaleResidue = totalStaleCount > 0 &&
                    piT2Hits.isEmpty() &&
                    debugT2Hits.all { it in staleDebugAllSet }
                val t2Summary = if (onlyStaleResidue) {
                    "侧载历史记录存在高风险/伴生包残留，但安装会话证实当前未安装（已降级为二级提示，${mergedT2.size} 项）: ${mergedT2.joinToString(", ") { tagSource(it) }}"
                } else if (totalStaleCount > 0) {
                    "安装会话/侧载通道检出伴生包或历史侧载残留（${mergedT2.size} 项，其中 $totalStaleCount 项当前未安装）: ${mergedT2.joinToString(", ") { tagSource(it) }}"
                } else {
                    "安装会话/侧载通道检出伴生注入生态包 (${mergedT2.size} 项): ${mergedT2.joinToString(", ") { tagSource(it) }}"
                }
                HoneyBadgerFinding(
                    id = "pkg_installer_oracle",
                    domain = "zygisk_art",
                    title = "安装会话包存在性与侧载记录闭环审计",
                    tier = 2,
                    score = 25,
                    verdict = "SUSPICIOUS",
                    summary = t2Summary,
                    evidence = ev,
                    code = "B16",
                    phase = 5,
                    isolation = "in_proc",
                    durationUs = durUs,
                    rawEvidence = raw,
                )
            }

            !piCalibrated && !debugPkgAvailable -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "安装会话校验通道自校准未开启 ($calReason) 且无侧载记录键，安全降级跳过",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "安装会话三点自校准与侧载记录校验通过，未发现高风险特权或注入管理包 ($piScanned 项已核验)",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )
        }

        val debugHasSoter = debugPkgs?.contains(SoterProtocolProbes.PKG) == true
        AuditResult(
            finding = finding,
            piSoterInstalled = piSoterInstalled || (debugHasSoter && !piSoterStatus.startsWith("ABSENT(")),
            piCalibrated = piCalibrated,
            piConfirmedAbsent = piConfirmedAbsent.toSet(),
            piLiveT1Hits = piT1Hits.toSet(),
            piLiveT2Hits = piT2Hits.toSet(),
        )
    }
}
