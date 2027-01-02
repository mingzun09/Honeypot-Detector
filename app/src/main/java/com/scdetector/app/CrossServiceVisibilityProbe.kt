package com.scdetector.app

import android.annotation.SuppressLint
import android.content.Context
import android.content.IntentSender
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import org.json.JSONArray
import org.json.JSONObject
import java.lang.reflect.InvocationTargetException
import java.util.Locale
import java.util.Objects
import java.util.UUID

/**
 * Pure, JVM-testable evaluation, risk-package tokenizer, and cross-channel stale-residue
 * reconciliation engine for [B18] Cross-Service Package Visibility & System Ledger Audit.
 */
internal object CrossServiceVisibilityLogic {

    private val NON_PKG_CHARS = Regex("[^A-Za-z0-9_.]+")

    /**
     * Strictly tokenizes raw Settings / property / provider strings on non-package-name boundaries
     * and returns ONLY exact matches against the curated high-risk / companion package sets.
     * Never performs substring matching (zero prefix-collision false positives).
     */
    fun extractMatchingRiskPackages(
        rawValue: String?,
        tier1Set: Set<String>,
        tier2Set: Set<String>,
    ): Pair<List<String>, List<String>> {
        if (rawValue.isNullOrBlank()) return emptyList<String>() to emptyList()
        val t1 = LinkedHashSet<String>()
        val t2 = LinkedHashSet<String>()
        for (rawTok in rawValue.split(NON_PKG_CHARS)) {
            val tok = rawTok.trim('.')
            if (tok.length < 5 || '.' !in tok) continue
            if (tok in tier1Set) t1 += tok
            else if (tok in tier2Set) t2 += tok
        }
        return t1.toList() to t2.toList()
    }

    /**
     * Evaluates whether DeviceIdleController `appId` orphan counts may be escalated.
     *
     * AOSP DeviceIdleController.java (L3107 vs L3181) applies `mPackageManagerInternal.filterAppAccess`
     * to `getUserPowerWhitelist()` but NOT to `getAppIdUserWhitelist()`. Without QUERY_ALL_PACKAGES,
     * ANY normal user-unrestricted third-party app triggers an orphan appId on stock Android 11-17!
     * Therefore escalation is strictly gated on `hasQueryAllPackages && !hasSecondaryProfiles`.
     */
    fun shouldEscalateOrphanUserAppIds(
        orphanUserAppIds: List<Int>,
        hasQueryAllPackages: Boolean,
        hasSecondaryProfiles: Boolean,
    ): Boolean = orphanUserAppIds.isNotEmpty() && hasQueryAllPackages && !hasSecondaryProfiles

    /**
     * Reconciles a single ledger hit (Settings / property / OEM permission DB / OEM list) against
     * live presence channels and B16's `piConfirmedAbsent` set.
     */
    data class ReconciledHits(
        val liveT1: List<String>,
        val liveT2: List<String>,
        val ledgerActiveT1: List<String>,
        val ledgerStaleT1: List<String>,
        val ledgerActiveT2: List<String>,
        val ledgerStaleT2: List<String>,
    )

    fun reconcile(
        liveT1Hits: Collection<String>,
        liveT2Hits: Collection<String>,
        ledgerT1Hits: Collection<String>,
        ledgerT2Hits: Collection<String>,
        b16PiCalibrated: Boolean,
        b16PiConfirmedAbsent: Set<String>,
        b16PiLiveT1Hits: Set<String> = emptySet(),
        b17TimingPkgHits: Set<String> = emptySet(),
    ): ReconciledHits {
        val liveT1Set = liveT1Hits.toSet()
        val liveT2Set = liveT2Hits.toSet()
        val ledgerActiveT1 = LinkedHashSet<String>()
        val ledgerStaleT1 = LinkedHashSet<String>()
        val promotedT1 = LinkedHashSet<String>(liveT1Hits)

        for (pkg in ledgerT1Hits) {
            when {
                pkg in liveT1Set || pkg in b16PiLiveT1Hits || pkg in b17TimingPkgHits -> {
                    promotedT1 += pkg
                    ledgerActiveT1 += pkg
                }
                b16PiCalibrated && pkg in b16PiConfirmedAbsent -> ledgerStaleT1 += pkg
                else -> ledgerActiveT1 += pkg
            }
        }

        val ledgerActiveT2 = LinkedHashSet<String>()
        val ledgerStaleT2 = LinkedHashSet<String>()
        for (pkg in ledgerT2Hits) {
            when {
                pkg in liveT2Set -> ledgerActiveT2 += pkg
                b16PiCalibrated && pkg in b16PiConfirmedAbsent -> ledgerStaleT2 += pkg
                else -> ledgerActiveT2 += pkg
            }
        }

        return ReconciledHits(
            liveT1 = promotedT1.toList(),
            liveT2 = liveT2Set.toList(),
            ledgerActiveT1 = ledgerActiveT1.toList(),
            ledgerStaleT1 = ledgerStaleT1.toList(),
            ledgerActiveT2 = ledgerActiveT2.toList(),
            ledgerStaleT2 = ledgerStaleT2.toList(),
        )
    }

    data class VerdictDecision(
        val verdict: String,
        val tier: Int,
        val score: Int,
        val summary: String,
    )

    fun evaluateVerdict(
        reconciled: ReconciledHits,
        deviceIdlePmsSplits: List<String>,
        launcherNullAnomalies: List<String>,
        escalatedOrphanUserAppIds: List<Int>,
        anyChannelActive: Boolean,
        tagFormatter: (String) -> String = { it },
    ): VerdictDecision {
        // Tier-1: Real-time calibrated presence of a Tier-1 root/hook/hiding manager
        if (reconciled.liveT1.isNotEmpty()) {
            return VerdictDecision(
                verdict = "DETECTED",
                tier = 1,
                score = 65,
                summary = "跨服务自校准通道证实存在高风险特权或注入管理包 (${reconciled.liveT1.size} 项): " +
                    reconciled.liveT1.joinToString(", ") { tagFormatter(it) },
            )
        }
        // Tier-1: DeviceIdle S_aux ⊆ S_PMS split-brain (service allowed pkg yet pm.getPackageInfo threw)
        if (deviceIdlePmsSplits.isNotEmpty()) {
            return VerdictDecision(
                verdict = "DETECTED",
                tier = 1,
                score = 65,
                summary = "省电白名单服务与 PMS 包可见性裂脑 (${deviceIdlePmsSplits.size} 项): " +
                    deviceIdlePmsSplits.take(4).joinToString(", "),
            )
        }

        // Tier-2: Companion live hits, blunt LauncherApps return-null hook, ledger-only hits, or gated orphan appIds
        val reasons = mutableListOf<String>()
        var score = 0
        if (reconciled.liveT2.isNotEmpty()) {
            reasons += "跨服务检出伴生生态包(${reconciled.liveT2.size}项: ${reconciled.liveT2.joinToString(",") { tagFormatter(it) }})"
            score += 25
        }
        if (launcherNullAnomalies.isNotEmpty()) {
            reasons += "LauncherApps 商店门票异常返 null 疑似 Hook 篡改(${launcherNullAnomalies.size}项: ${launcherNullAnomalies.joinToString(",")})"
            score += 30
        }
        val ledgerOnlyActive = (reconciled.ledgerActiveT1 + reconciled.ledgerActiveT2)
            .filter { it !in reconciled.liveT1 && it !in reconciled.liveT2 }
            .distinct()
        val ledgerStaleAll = (reconciled.ledgerStaleT1 + reconciled.ledgerStaleT2).distinct()
        if (ledgerOnlyActive.isNotEmpty()) {
            reasons += "系统配置/权限账本检出敏感包记录(${ledgerOnlyActive.size}项: ${ledgerOnlyActive.joinToString(",") { tagFormatter(it) }})"
            score += 25
        }
        if (ledgerStaleAll.isNotEmpty()) {
            reasons += "系统配置/权限账本检出敏感包（安装会话不可见，疑似深度隐藏或历史残留，${ledgerStaleAll.size}项: ${ledgerStaleAll.joinToString(",") { tagFormatter(it) }}）"
            score += 25
        }
        if (escalatedOrphanUserAppIds.isNotEmpty()) {
            reasons += "用户省电白名单孤立 appId(${escalatedOrphanUserAppIds.size}项: ${escalatedOrphanUserAppIds.take(4).joinToString(",")})"
            score += 25
        }

        if (reasons.isNotEmpty()) {
            return VerdictDecision(
                verdict = "SUSPICIOUS",
                tier = 2,
                score = score.coerceAtMost(45),
                summary = "跨服务可见性或系统账本检出二级异常: ${reasons.joinToString("；")}",
            )
        }

        if (!anyChannelActive) {
            return VerdictDecision(
                verdict = "UNAVAILABLE",
                tier = 2,
                score = 0,
                summary = "跨服务可见性各子通道在当前系统版本/沙盒受限或未通过自校准，安全降级跳过",
            )
        }

        return VerdictDecision(
            verdict = "CLEAN",
            tier = 2,
            score = 0,
            summary = "跨服务包可见性通道与多品牌系统配置账本自校准通过，未发现高风险隐藏包或篡改异常",
        )
    }
}

/**
 * [B18] Cross-Service Package Visibility & System Ledger Audit (GitHub Issue #5 by @QiuVQ67,
 * inspired by AppVis; hardened with AOSP source verification & zero Hidden-API bypass).
 *
 * Strictly zero-permission (`untrusted_app` without `QUERY_ALL_PACKAGES`), zero Hidden-API bypass
 * (uses public SDK APIs, `@UnsupportedAppUsage` greylist, and clean standard reflection that
 * gracefully degrades if ART hiddenapi blocks a non-SDK field/method):
 *
 *  - Channel 1 (AOSP Public SDK, API 35+): `LauncherApps#getAppMarketActivityIntent`
 *      * 3-point baseline self-calibration (`null == fake1 == fake2`, non-null); covers store-
 *        installed / store-spoofed packages and catches blunt `return null` hooks (`nearMiss` verified).
 *  - Channel 2 (AOSP Cross-Service, API 34+): `DevicePolicyManagerService#isPackageAllowedToAccessCalendarForUser`
 *      * Fixed AOSP positive control (`"android"` throws `SecurityException`, whereas `self` returns
 *        `false` per DPMS L20229 `caller.getUid() != packageUid`); 4-point calibration + `nearMiss`.
 *  - Channel 3 (AOSP Power Whitelist): `DeviceIdleController`
 *      * Zero-FP `S_aux ⊆ S_PMS` split-brain check on returned package names; `appId` orphan diff
 *        strictly gated on `QUERY_ALL_PACKAGES && !hasSecondaryProfiles` to prevent stock AppsFilter FP.
 *  - Channel 4 (OEM Brand-Gated Read-Only Channels):
 *      * ColorOS/Oplus (`OplusPackageManager` dynamic freeze baseline, `OplusActivityManager#isPkgProcessRunning`,
 *        `ISecurityPermissionService` with stale-residue downgrading);
 *      * Xiaomi/HyperOS, Samsung/OneUI, Vivo/OriginOS (including public `ContentResolver` permission DB),
 *        Huawei/Honor — strictly brand-gated, risk-list matched, calibrated + `nearMiss` verified.
 *  - Channel 5 (Multi-Brand Public Settings & Native Bionic Property Ledger):
 *      * Curated AOSP + Xiaomi + Samsung + Honor + Vivo + ColorOS keys/props tokenized on strict
 *        package boundaries and matched exclusively against curated risk sets (Tier-2 unless live-corroborated).
 */
object CrossServiceVisibilityProbe {

    private const val TOTAL_BUDGET_MS = 2500L
    private const val MAX_PROVIDER_ROWS = 2048

    data class ChannelSnapshot(
        val collectDurUs: Long,
        val launcherCal: Boolean,
        val launcherReason: String,
        val launcherT1: List<String>,
        val launcherT2: List<String>,
        val launcherNullAnom: List<String>,
        val dpmCal: Boolean,
        val dpmReason: String,
        val dpmSelfReturnedFalse: Boolean?,
        val dpmT1: List<String>,
        val dpmT2: List<String>,
        val dpmSoterInstalled: Boolean,
        val idleCal: Boolean,
        val idleReason: String,
        val idlePmsSplits: List<String>,
        val idleT1: List<String>,
        val idleT2: List<String>,
        val idleOrphanUserAppIds: List<Int>,
        val idleHasQueryAll: Boolean,
        val idleMultiProfile: Boolean,
        val oemBrand: String,
        val oemActiveChannels: List<String>,
        val oemSkippedChannels: List<String>,
        val oemLiveT1: List<String>,
        val oemLiveT2: List<String>,
        val oemLedgerT1: List<String>,
        val oemLedgerT2: List<String>,
        val oemSoterInstalled: Boolean,
        val ledgerKeysChecked: Int,
        val ledgerKeysNonEmpty: Int,
        val ledgerT1: List<String>,
        val ledgerT2: List<String>,
        val sourceTags: Map<String, Set<String>>,
        val hiddenFromPmsSet: Set<String>,
    )

    data class AuditResult(
        val finding: HoneyBadgerFinding,
        val crossSvcSoterInstalled: Boolean,
    )

    private fun tier1Set(): Set<String> = PackageInstallerSideChannelProbe.TIER1_HIGH_RISK_PKGS.toSet()
    private fun tier2Set(): Set<String> = PackageInstallerSideChannelProbe.TIER2_COMPANION_PKGS.toSet()
    private fun allRiskTargets(): List<String> =
        PackageInstallerSideChannelProbe.TIER1_HIGH_RISK_PKGS + PackageInstallerSideChannelProbe.TIER2_COMPANION_PKGS

    private fun addTag(map: MutableMap<String, MutableSet<String>>, pkg: String, tag: String) {
        map.getOrPut(pkg) { LinkedHashSet() }.add(tag)
    }

    private fun getSystemServiceBinder(name: String): IBinder? = runCatching {
        val sm = Class.forName("android.os.ServiceManager")
        val m = sm.getMethod("getService", String::class.java)
        m.invoke(null, name) as? IBinder
    }.getOrNull()

    private fun unwrapTargetException(t: Throwable): Throwable =
        if (t is InvocationTargetException && t.targetException != null) t.targetException else t

    @Suppress("DEPRECATION")
    private fun isVisibleInPms(pm: PackageManager, pkg: String): Boolean = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageUid(pkg, PackageManager.PackageInfoFlags.of(0L)) >= 0
        } else {
            pm.getPackageUid(pkg, 0) >= 0
        }
    }.getOrDefault(false)

    // =========================================================================
    // Channel 1: AOSP Public SDK LauncherApps#getAppMarketActivityIntent (API 35+)
    // =========================================================================
    @SuppressLint("MissingPermission")
    private fun queryMarketIntentSenderApi35(
        la: LauncherApps,
        pkg: String?,
        user: android.os.UserHandle,
    ): IntentSender? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) return null
        return la.getAppMarketActivityIntent(pkg, user)
    }

    private data class LauncherResult(
        val cal: Boolean,
        val reason: String,
        val t1: List<String>,
        val t2: List<String>,
        val nullAnom: List<String>,
    )

    private fun runChannel1LauncherApps(
        context: Context,
        randHex: String,
        deadlineMs: Long,
        sourceTags: MutableMap<String, MutableSet<String>>,
    ): LauncherResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return LauncherResult(false, "api<35", emptyList(), emptyList(), emptyList())
        }
        val la = runCatching { context.getSystemService(LauncherApps::class.java) }.getOrNull()
            ?: return LauncherResult(false, "no_service", emptyList(), emptyList(), emptyList())
        val user = Process.myUserHandle()

        val nullSender = runCatching { queryMarketIntentSenderApi35(la, null, user) }.getOrElse {
            return LauncherResult(false, "err:${it.javaClass.simpleName}", emptyList(), emptyList(), emptyList())
        }
        val fake1 = runCatching { queryMarketIntentSenderApi35(la, "com.scdetector.absent.a$randHex", user) }.getOrNull()
        val fake2 = runCatching { queryMarketIntentSenderApi35(la, "com.scdetector.absent.b$randHex", user) }.getOrNull()

        if (nullSender == null) {
            return LauncherResult(false, "no_market_baseline_null", emptyList(), emptyList(), emptyList())
        }
        if (fake1 == null || fake2 == null || !Objects.equals(nullSender, fake1) || !Objects.equals(fake1, fake2)) {
            return LauncherResult(false, "baseline_non_singleton", emptyList(), emptyList(), emptyList())
        }

        val t1Set = tier1Set()
        val t2Set = tier2Set()
        val t1Hits = mutableListOf<String>()
        val t2Hits = mutableListOf<String>()
        val nullAnom = mutableListOf<String>()

        for (pkg in allRiskTargets()) {
            if (SystemClock.elapsedRealtime() >= deadlineMs) break
            val target = runCatching { queryMarketIntentSenderApi35(la, pkg, user) }.getOrElse { continue }
            if (target == null) {
                val near = runCatching {
                    queryMarketIntentSenderApi35(la, PackageInstallerSideChannelProbe.nearMissName(pkg), user)
                }.getOrNull()
                if (near != null && Objects.equals(near, nullSender)) {
                    nullAnom += pkg
                    addTag(sourceTags, pkg, "la-null")
                }
            } else if (!Objects.equals(target, nullSender)) {
                val near = runCatching {
                    queryMarketIntentSenderApi35(la, PackageInstallerSideChannelProbe.nearMissName(pkg), user)
                }.getOrNull()
                if (near != null && Objects.equals(near, nullSender)) {
                    if (pkg in t1Set) t1Hits += pkg else if (pkg in t2Set) t2Hits += pkg
                    addTag(sourceTags, pkg, "la")
                }
            }
        }
        return LauncherResult(true, "ok", t1Hits, t2Hits, nullAnom)
    }

    // =========================================================================
    // Channel 2: DPMS#isPackageAllowedToAccessCalendarForUser (AOSP API 34+, zero bypass)
    // =========================================================================
    private enum class SecExOutcome { FALSE, TRUE, SECURITY_EX, ERROR }

    private data class DpmResult(
        val cal: Boolean,
        val reason: String,
        val selfReturnedFalse: Boolean?,
        val t1: List<String>,
        val t2: List<String>,
        val soterInstalled: Boolean,
    )

    private fun runChannel2DpmCalendar(
        context: Context,
        userId: Int,
        randHex: String,
        deadlineMs: Long,
        sourceTags: MutableMap<String, MutableSet<String>>,
    ): DpmResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return DpmResult(false, "api<34", null, emptyList(), emptyList(), false)
        }
        val binder = getSystemServiceBinder("device_policy")
            ?: return DpmResult(false, "no_binder", null, emptyList(), emptyList(), false)

        // Clean standard reflection ONLY (never bypasses ART hiddenapi restrictions; avoids BlockedPrivateApi
        // on IDevicePolicyManager$Stub.TRANSACTION_* when targeting API 36!). On strict stock Android with
        // targetSdk=36 this naturally catches NoSuchMethodException and degrades to hidden_api_restricted.
        val proxyMethod = runCatching {
            val stubCls = Class.forName("android.app.admin.IDevicePolicyManager\$Stub")
            val asIf = stubCls.getMethod("asInterface", IBinder::class.java)
            val proxy = asIf.invoke(null, binder) ?: return@runCatching null
            val m = proxy.javaClass.getMethod(
                "isPackageAllowedToAccessCalendarForUser",
                String::class.java,
                Int::class.javaPrimitiveType,
            )
            proxy to m
        }.getOrNull()

        val dpmMethod = if (proxyMethod == null) {
            runCatching {
                val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) ?: return@runCatching null
                val m = dpm.javaClass.getMethod("isPackageAllowedToAccessCalendar", String::class.java)
                dpm to m
            }.getOrNull()
        } else {
            null
        }

        if (proxyMethod == null && dpmMethod == null) {
            return DpmResult(false, "hidden_api_restricted", null, emptyList(), emptyList(), false)
        }

        fun probe(pkg: String): SecExOutcome {
            if (proxyMethod != null) {
                return try {
                    val v = proxyMethod.second.invoke(proxyMethod.first, pkg, userId) as? Boolean
                    if (v == true) SecExOutcome.TRUE else SecExOutcome.FALSE
                } catch (t: Throwable) {
                    if (unwrapTargetException(t) is SecurityException) SecExOutcome.SECURITY_EX else SecExOutcome.ERROR
                }
            }
            val (dpm, m) = dpmMethod!!
            return try {
                val v = m.invoke(dpm, pkg) as? Boolean
                if (v == true) SecExOutcome.TRUE else SecExOutcome.FALSE
            } catch (t: Throwable) {
                if (unwrapTargetException(t) is SecurityException) SecExOutcome.SECURITY_EX else SecExOutcome.ERROR
            }
        }

        // 4-point calibration (fixing Issue #5's self-control bug per AOSP DPMS L20229!):
        //   negRand -> FALSE, negNear("android") -> FALSE, pos("android") -> SECURITY_EX,
        //   self -> FALSE (recorded for telemetry, since caller.getUid() == packageUid skips auth check!)
        val neg1 = probe("com.scdetector.absent.$randHex")
        val neg2 = probe(PackageInstallerSideChannelProbe.nearMissName("android"))
        val posAndroid = probe("android")
        val selfOut = probe(context.packageName)
        val selfReturnedFalse = (selfOut == SecExOutcome.FALSE)

        if (neg1 != SecExOutcome.FALSE || neg2 != SecExOutcome.FALSE) {
            return DpmResult(false, "neg_not_false($neg1/$neg2)", selfReturnedFalse, emptyList(), emptyList(), false)
        }
        val posOk = (posAndroid == SecExOutcome.SECURITY_EX) ||
            (probe("com.android.settings") == SecExOutcome.SECURITY_EX)
        if (!posOk) {
            return DpmResult(false, "pos_no_secex($posAndroid)", selfReturnedFalse, emptyList(), emptyList(), false)
        }

        val t1Set = tier1Set()
        val t2Set = tier2Set()
        val t1Hits = mutableListOf<String>()
        val t2Hits = mutableListOf<String>()
        for (pkg in allRiskTargets()) {
            if (SystemClock.elapsedRealtime() >= deadlineMs) break
            if (probe(pkg) == SecExOutcome.SECURITY_EX) {
                val near = probe(PackageInstallerSideChannelProbe.nearMissName(pkg))
                if (near == SecExOutcome.FALSE) {
                    if (pkg in t1Set) t1Hits += pkg else if (pkg in t2Set) t2Hits += pkg
                    addTag(sourceTags, pkg, "dpm")
                }
            }
        }

        val soterHit = if (SystemClock.elapsedRealtime() < deadlineMs &&
            probe(SoterProtocolProbes.PKG) == SecExOutcome.SECURITY_EX
        ) {
            probe(PackageInstallerSideChannelProbe.nearMissName(SoterProtocolProbes.PKG)) == SecExOutcome.FALSE
        } else {
            false
        }

        return DpmResult(true, "ok", selfReturnedFalse, t1Hits, t2Hits, soterHit)
    }

    // =========================================================================
    // Channel 3: DeviceIdleController (S_aux ⊆ S_PMS + Gated appId Orphan Check)
    // =========================================================================
    private data class IdleResult(
        val cal: Boolean,
        val reason: String,
        val pmsSplits: List<String>,
        val t1: List<String>,
        val t2: List<String>,
        val orphanUserAppIds: List<Int>,
        val hasQueryAll: Boolean,
        val multiProfile: Boolean,
    )

    private fun detectSecondaryProfiles(context: Context): Boolean {
        val um = runCatching { context.getSystemService(UserManager::class.java) }.getOrNull()
        val profiles = runCatching { um?.userProfiles }.getOrNull().orEmpty()
        if (profiles.size > 1) return true
        val myUserId = Process.myUid() / 100000
        if (myUserId != 0) return true
        val cr = context.contentResolver
        for (key in listOf("second_user_id", "kid_user_id")) {
            val sec = runCatching { Settings.Secure.getInt(cr, key, -10000) }.getOrDefault(-10000)
            val glb = runCatching { Settings.Global.getInt(cr, key, -10000) }.getOrDefault(-10000)
            if (sec > 0 || glb > 0) return true
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun runChannel3DeviceIdle(
        context: Context,
        visiblePkgs: Set<String>,
        visibleAppIds: Set<Int>,
        sourceTags: MutableMap<String, MutableSet<String>>,
    ): IdleResult {
        val hasQueryAll = ContextCompat.checkSelfPermission(
            context,
            "android.permission.QUERY_ALL_PACKAGES",
        ) == PackageManager.PERMISSION_GRANTED
        val multiProfile = detectSecondaryProfiles(context)

        val binder = getSystemServiceBinder("deviceidle")
            ?: return IdleResult(false, "no_binder", emptyList(), emptyList(), emptyList(), emptyList(), hasQueryAll, multiProfile)

        val stubCls = runCatching { Class.forName("android.os.IDeviceIdleController\$Stub") }.getOrNull()
            ?: return IdleResult(false, "no_stub", emptyList(), emptyList(), emptyList(), emptyList(), hasQueryAll, multiProfile)
        val proxy = runCatching { stubCls.getMethod("asInterface", IBinder::class.java).invoke(null, binder) }.getOrNull()

        fun invokeStringArray(methodName: String): Array<String>? {
            if (proxy != null) {
                val res = runCatching {
                    proxy.javaClass.getMethod(methodName).invoke(proxy) as? Array<*>
                }.getOrNull()
                if (res != null) return res.mapNotNull { it as? String }.toTypedArray()
            }
            val tx = runCatching {
                val f = stubCls.getDeclaredField("TRANSACTION_$methodName")
                f.isAccessible = true
                f.getInt(null)
            }.getOrNull() ?: return null
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            return try {
                data.writeInterfaceToken("android.os.IDeviceIdleController")
                if (!binder.transact(tx, data, reply, 0)) return null
                reply.readException()
                reply.createStringArray()
            } catch (_: Throwable) {
                null
            } finally {
                data.recycle()
                reply.recycle()
            }
        }

        fun invokeIntArray(methodName: String): IntArray? {
            if (proxy != null) {
                val res = runCatching {
                    proxy.javaClass.getMethod(methodName).invoke(proxy) as? IntArray
                }.getOrNull()
                if (res != null) return res
            }
            val tx = runCatching {
                val f = stubCls.getDeclaredField("TRANSACTION_$methodName")
                f.isAccessible = true
                f.getInt(null)
            }.getOrNull() ?: return null
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            return try {
                data.writeInterfaceToken("android.os.IDeviceIdleController")
                if (!binder.transact(tx, data, reply, 0)) return null
                reply.readException()
                reply.createIntArray()
            } catch (_: Throwable) {
                null
            } finally {
                data.recycle()
                reply.recycle()
            }
        }

        val userPkgs = invokeStringArray("getUserPowerWhitelist")
        val fullPkgs = invokeStringArray("getFullPowerWhitelist")
        val userAppIds = invokeIntArray("getAppIdUserWhitelist")
        if (userPkgs == null && fullPkgs == null && userAppIds == null) {
            return IdleResult(false, "hidden_api_restricted", emptyList(), emptyList(), emptyList(), emptyList(), hasQueryAll, multiProfile)
        }

        val pm = context.packageManager
        val t1Set = tier1Set()
        val t2Set = tier2Set()
        val t1Hits = LinkedHashSet<String>()
        val t2Hits = LinkedHashSet<String>()
        val pmsSplits = LinkedHashSet<String>()
        val resolvedAppIds = HashSet<Int>(visibleAppIds)

        val allReturnedPkgs = (userPkgs.orEmpty().asList() + fullPkgs.orEmpty().asList()).distinct()
        for (pkg in allReturnedPkgs) {
            if (pkg in t1Set) {
                t1Hits += pkg
                addTag(sourceTags, pkg, "idle")
            } else if (pkg in t2Set) {
                t2Hits += pkg
                addTag(sourceTags, pkg, "idle")
            }
            // S_aux ⊆ S_PMS consistency: require pkg to also be in visiblePkgs so uninstalled sysconfig
            // or cross-user stubs (when filterUninstalled=false) can NEVER cause a Tier-1 false positive!
            val uid = runCatching { pm.getPackageInfo(pkg, 0).applicationInfo?.uid }.getOrNull()
            if (uid != null && uid >= 0) {
                resolvedAppIds += (uid % 100000)
            } else if (pkg in visiblePkgs) {
                // Re-verify once after 50ms to eliminate concurrent uninstall race
                runCatching { Thread.sleep(50) }
                val retryUid = runCatching { pm.getPackageInfo(pkg, 0).applicationInfo?.uid }.getOrNull()
                if (retryUid != null && retryUid >= 0) {
                    resolvedAppIds += (retryUid % 100000)
                } else {
                    pmsSplits += pkg
                }
            }
        }

        // Layer 3B: Orphan user-whitelist appIds (strictly gated on QUERY_ALL_PACKAGES in verdict!)
        val userBase = (Process.myUid() / 100000) * 100000
        val orphanUser = mutableListOf<Int>()
        for (appId in userAppIds ?: IntArray(0)) {
            if (appId < 10000 || appId >= 100000) continue
            if (appId in resolvedAppIds) continue
            val uid = userBase + appId
            val byPkgs = runCatching { pm.getPackagesForUid(uid) }.getOrNull()
            val byName = runCatching { pm.getNameForUid(uid) }.getOrNull()
            if (byPkgs.isNullOrEmpty() && byName.isNullOrEmpty()) {
                orphanUser += appId
            }
        }

        val reason = if (!hasQueryAll) "ok(appId_gated_no_query_all)" else if (multiProfile) "ok(appId_gated_multi_profile)" else "ok"
        return IdleResult(true, reason, pmsSplits.toList(), t1Hits.toList(), t2Hits.toList(), orphanUser, hasQueryAll, multiProfile)
    }

    // =========================================================================
    // Channel 4: OEM Brand-Gated Read-Only Cross-Service Adapters (Zero Bypass)
    // =========================================================================
    private data class OemResult(
        val brand: String,
        val activeChannels: List<String>,
        val skippedChannels: List<String>,
        val liveT1: List<String>,
        val liveT2: List<String>,
        val ledgerT1: List<String>,
        val ledgerT2: List<String>,
        val soterInstalled: Boolean,
    )

    private fun detectOemFamily(): String {
        val m = "${Build.MANUFACTURER} ${Build.BRAND} ${Build.DISPLAY}".lowercase(Locale.US)
        return when {
            "oppo" in m || "oneplus" in m || "realme" in m || "oplus" in m -> "oplus"
            "xiaomi" in m || "redmi" in m || "poco" in m -> "xiaomi"
            "samsung" in m -> "samsung"
            "vivo" in m || "iqoo" in m -> "vivo"
            "honor" in m || "huawei" in m -> "honor_huawei"
            else -> "generic"
        }
    }

    private fun invokeStringListService(
        serviceName: String,
        stubClassName: String,
        methodName: String,
        userIdArg: Int? = null,
    ): List<String>? {
        val binder = getSystemServiceBinder(serviceName) ?: return null
        val stubCls = runCatching { Class.forName(stubClassName) }.getOrNull() ?: return null
        val proxy = runCatching { stubCls.getMethod("asInterface", IBinder::class.java).invoke(null, binder) }.getOrNull()
            ?: return null
        val raw = runCatching {
            if (userIdArg != null) {
                proxy.javaClass.getMethod(methodName, Int::class.javaPrimitiveType).invoke(proxy, userIdArg)
            } else {
                proxy.javaClass.getMethod(methodName).invoke(proxy)
            }
        }.getOrNull() ?: return null
        return when (raw) {
            is Collection<*> -> raw.mapNotNull { it as? String }
            is Array<*> -> raw.mapNotNull { it as? String }
            else -> null
        }
    }

    private fun runChannel4Oem(
        context: Context,
        userId: Int,
        visibleUserPkgs: List<String>,
        randHex: String,
        deadlineMs: Long,
        sourceTags: MutableMap<String, MutableSet<String>>,
    ): OemResult {
        val brand = detectOemFamily()
        val active = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val liveT1 = LinkedHashSet<String>()
        val liveT2 = LinkedHashSet<String>()
        val ledgerT1 = LinkedHashSet<String>()
        val ledgerT2 = LinkedHashSet<String>()
        var soterInstalled = false
        val t1Set = tier1Set()
        val t2Set = tier2Set()
        val targets = allRiskTargets()

        when (brand) {
            "oplus" -> {
                // 4A-1: OplusPackageManager freeze-state reverse baseline diff (Issue #5 #4)
                // Verified on real ColorOS 17 oplus-framework.jar:
                //   getPackageFreezeState(String, UserHandle) -> int
                //   getPackageFreezeUserSetting(String, UserHandle) -> int
                //   getOplusFreezePackageState(String, int) -> int
                val opm = runCatching {
                    val cls = Class.forName("android.content.pm.OplusPackageManager")
                    runCatching { cls.getConstructor(Context::class.java).newInstance(context) }.getOrNull()
                        ?: runCatching { cls.getConstructor().newInstance() }.getOrNull()
                        ?: runCatching { cls.getMethod("getOplusPackageManager", Context::class.java).invoke(null, context) }.getOrNull()
                }.getOrNull()
                val myUserHandle = Process.myUserHandle()
                if (opm != null) {
                    var freezeAnyActive = false
                    for (mName in listOf("getPackageFreezeState", "getPackageFreezeUserSetting", "getOplusFreezePackageState")) {
                        if (SystemClock.elapsedRealtime() >= deadlineMs) break
                        val invoker: ((String) -> Int?)? = runCatching<((String) -> Int?)?> {
                            val mUser = runCatching {
                                opm.javaClass.getMethod(mName, String::class.java, android.os.UserHandle::class.java)
                            }.getOrNull()
                            if (mUser != null) {
                                val fn: (String) -> Int? = { p -> runCatching { (mUser.invoke(opm, p, myUserHandle) as? Number)?.toInt() }.getOrNull() }
                                fn
                            } else {
                                val mInt = runCatching {
                                    opm.javaClass.getMethod(mName, String::class.java, Int::class.javaPrimitiveType)
                                }.getOrNull()
                                if (mInt != null) {
                                    val fn: (String) -> Int? = { p -> runCatching { (mInt.invoke(opm, p, userId) as? Number)?.toInt() }.getOrNull() }
                                    fn
                                } else {
                                    val m1 = opm.javaClass.getMethod(mName, String::class.java)
                                    val fn: (String) -> Int? = { p -> runCatching { (m1.invoke(opm, p) as? Number)?.toInt() }.getOrNull() }
                                    fn
                                }
                            }
                        }.getOrNull()
                        if (invoker == null) {
                            skipped += "oplus_$mName:no_method"
                            continue
                        }
                        val f1 = invoker("com.scdetector.absent.a$randHex")
                        val f2 = invoker("com.scdetector.absent.b$randHex")
                        val selfVal = invoker(context.packageName)
                        if (f1 != null && f1 == f2 && selfVal != null && selfVal != f1) {
                            freezeAnyActive = true
                            active += "oplus_$mName(base=$f1,self=$selfVal)"
                            for (pkg in targets) {
                                if (SystemClock.elapsedRealtime() >= deadlineMs) break
                                val v = invoker(pkg)
                                if (v != null && v != f1) {
                                    val near = invoker(PackageInstallerSideChannelProbe.nearMissName(pkg))
                                    if (near == f1) {
                                        if (pkg in t1Set) liveT1 += pkg else if (pkg in t2Set) liveT2 += pkg
                                        addTag(sourceTags, pkg, "oplus-frz")
                                    }
                                }
                            }
                            if (!soterInstalled) {
                                val sv = invoker(SoterProtocolProbes.PKG)
                                if (sv != null && sv != f1 && invoker(PackageInstallerSideChannelProbe.nearMissName(SoterProtocolProbes.PKG)) == f1) {
                                    soterInstalled = true
                                }
                            }
                        } else {
                            skipped += "oplus_$mName:cal_fail($f1/$f2/$selfVal)"
                        }
                    }
                    if (!freezeAnyActive && skipped.none { it.startsWith("oplus_get") }) {
                        skipped += "oplus_freeze:inactive"
                    }
                } else {
                    skipped += "oplus_freeze:no_class"
                }

                // 4A-2: OplusActivityManager#isProcessRunning / IOplusActivityManager#isPkgProcessRunning (Issue #5 #5)
                // Verified on real ColorOS 17 oplus-framework.jar:
                //   - OplusActivityManager.isProcessRunning(String, String, int) [public]
                //   - OplusActivityManager.getService() [private static] -> IOplusActivityManager.isPkgProcessRunning(String, String, int)
                val procInvoker: ((String) -> SecExOutcome)? = run {
                    val oamCls = runCatching { Class.forName("android.app.OplusActivityManager") }.getOrNull()
                    // Path 1: public OplusActivityManager.isProcessRunning(String, String, int)
                    val fromPublicOam = runCatching<((String) -> SecExOutcome)?> {
                        val inst = oamCls?.getConstructor()?.newInstance() ?: return@runCatching null
                        val m = inst.javaClass.getMethod(
                            "isProcessRunning",
                            String::class.java,
                            String::class.java,
                            Int::class.javaPrimitiveType,
                        )
                        val fn: (String) -> SecExOutcome = { p ->
                            try {
                                val b = m.invoke(inst, p, p, userId) as? Boolean
                                if (b == true) SecExOutcome.TRUE else SecExOutcome.FALSE
                            } catch (t: Throwable) {
                                if (unwrapTargetException(t) is SecurityException) SecExOutcome.SECURITY_EX else SecExOutcome.ERROR
                            }
                        }
                        fn
                    }.getOrNull()
                    if (fromPublicOam != null) return@run fromPublicOam

                    // Path 2: private static OplusActivityManager.getService() -> IOplusActivityManager.isPkgProcessRunning
                    val ioam = runCatching {
                        val gm = oamCls?.getDeclaredMethod("getService")?.apply { isAccessible = true }
                        gm?.invoke(null)
                    }.getOrNull() ?: runCatching {
                        val actBinder = getSystemServiceBinder("activity") ?: return@runCatching null
                        val actExt = actBinder.javaClass.getMethod("getExtension").invoke(actBinder) as? IBinder
                            ?: return@runCatching null
                        val stub = Class.forName("android.app.IOplusActivityManager\$Stub")
                        stub.getMethod("asInterface", IBinder::class.java).invoke(null, actExt)
                    }.getOrNull()
                    if (ioam == null) return@run null
                    runCatching<((String) -> SecExOutcome)?> {
                        val m3 = ioam.javaClass.getMethod(
                            "isPkgProcessRunning",
                            String::class.java,
                            String::class.java,
                            Int::class.javaPrimitiveType,
                        )
                        val fn: (String) -> SecExOutcome = { p ->
                            try {
                                val b = m3.invoke(ioam, p, p, userId) as? Boolean
                                if (b == true) SecExOutcome.TRUE else SecExOutcome.FALSE
                            } catch (t: Throwable) {
                                if (unwrapTargetException(t) is SecurityException) SecExOutcome.SECURITY_EX else SecExOutcome.ERROR
                            }
                        }
                        fn
                    }.getOrNull()
                }
                if (SystemClock.elapsedRealtime() < deadlineMs) {
                    if (procInvoker != null) {
                        val neg1 = procInvoker("com.scdetector.absent.a$randHex")
                        val neg2 = procInvoker("com.scdetector.absent.b$randHex")
                        val posOk = procInvoker("android") == SecExOutcome.SECURITY_EX ||
                            procInvoker("com.android.settings") == SecExOutcome.SECURITY_EX ||
                            procInvoker(context.packageName) == SecExOutcome.SECURITY_EX
                        if (neg1 == SecExOutcome.FALSE && neg2 == SecExOutcome.FALSE && posOk) {
                            active += "oplus_isPkgProcessRunning"
                            for (pkg in targets) {
                                if (SystemClock.elapsedRealtime() >= deadlineMs) break
                                if (procInvoker(pkg) == SecExOutcome.SECURITY_EX &&
                                    procInvoker(PackageInstallerSideChannelProbe.nearMissName(pkg)) == SecExOutcome.FALSE
                                ) {
                                    if (pkg in t1Set) liveT1 += pkg else if (pkg in t2Set) liveT2 += pkg
                                    addTag(sourceTags, pkg, "oplus-proc")
                                }
                            }
                            if (!soterInstalled &&
                                procInvoker(SoterProtocolProbes.PKG) == SecExOutcome.SECURITY_EX &&
                                procInvoker(PackageInstallerSideChannelProbe.nearMissName(SoterProtocolProbes.PKG)) == SecExOutcome.FALSE
                            ) {
                                soterInstalled = true
                            }
                        } else {
                            skipped += "oplus_proc:cal_fail($neg1/$neg2/pos=$posOk)"
                        }
                    } else {
                        skipped += "oplus_proc:no_method"
                    }
                } else {
                    skipped += "oplus_proc:budget"
                }

                // 4A-3: ColorOS SecurityPermissionService (Issue #5 #6, treated as ledger to prevent uninstall-residue FP!)
                val spBinder = getSystemServiceBinder("security_permission")
                if (spBinder != null && SystemClock.elapsedRealtime() < deadlineMs) {
                    val spStub = runCatching { Class.forName("android.os.ISecurityPermissionService\$Stub") }.getOrNull()
                    val spProxy = runCatching { spStub?.getMethod("asInterface", IBinder::class.java)?.invoke(null, spBinder) }.getOrNull()
                    val pkgPermInvoker: ((String) -> Boolean?)? = runCatching {
                        val m = spProxy?.javaClass?.getMethod("queryPackagePermissionsAsUser", String::class.java, Int::class.javaPrimitiveType)
                        if (m != null) {
                            { p: String -> runCatching { m.invoke(spProxy, p, userId) != null }.getOrNull() }
                        } else {
                            val tx = spStub?.getDeclaredField("TRANSACTION_queryPackagePermissionsAsUser")?.apply { isAccessible = true }?.getInt(null)
                            if (tx != null) {
                                { p: String ->
                                    val data = Parcel.obtain()
                                    val reply = Parcel.obtain()
                                    try {
                                        data.writeInterfaceToken("android.os.ISecurityPermissionService")
                                        data.writeString(p)
                                        data.writeInt(userId)
                                        if (!spBinder.transact(tx, data, reply, 0)) null
                                        else {
                                            reply.readException()
                                            reply.readInt() != 0
                                        }
                                    } catch (_: Throwable) {
                                        null
                                    } finally {
                                        data.recycle()
                                        reply.recycle()
                                    }
                                }
                            } else {
                                null
                            }
                        }
                    }.getOrNull()

                    if (pkgPermInvoker != null) {
                        val n1 = pkgPermInvoker("com.scdetector.absent.a$randHex")
                        val n2 = pkgPermInvoker("com.scdetector.absent.b$randHex")
                        val posCandidates = (listOf(context.packageName) + visibleUserPkgs.take(8) + listOf("com.android.settings")).distinct()
                        val pos = posCandidates.any { pkgPermInvoker(it) == true }
                        if (n1 == false && n2 == false && pos) {
                            active += "oplus_secperm"
                            for (pkg in targets) {
                                if (SystemClock.elapsedRealtime() >= deadlineMs) break
                                if (pkgPermInvoker(pkg) == true &&
                                    pkgPermInvoker(PackageInstallerSideChannelProbe.nearMissName(pkg)) == false
                                ) {
                                    if (pkg in t1Set) ledgerT1 += pkg else if (pkg in t2Set) ledgerT2 += pkg
                                    addTag(sourceTags, pkg, "oplus-perm")
                                }
                            }
                        } else {
                            skipped += "oplus_secperm:cal_fail($n1/$n2/pos=$pos)"
                        }
                    } else {
                        skipped += "oplus_secperm:restricted"
                    }
                } else {
                    skipped += "oplus_secperm:no_service"
                }
            }

            "xiaomi" -> {
                val listSpecs = listOf(
                    Triple("ProcessManager", "miui.IProcessManager\$Stub", "getLockedApplication" to true),
                    Triple("greezer", "miui.greeze.IGreezeManager\$Stub", "getAppNoControlList" to false),
                    Triple("turbosched", "miui.turbosched.ITurboSchedManager\$Stub", "getCoreAppList" to false),
                    Triple("security", "miui.security.ISecurityManager\$Stub", "getIncompatibleAppList" to false),
                    Triple("HyperPackageManager", "android.content.pm.IHyperPackageManager\$Stub", "getParentControlAppList" to false),
                )
                for ((svc, stub, methodSpec) in listSpecs) {
                    if (SystemClock.elapsedRealtime() >= deadlineMs) break
                    val (mName, passUser) = methodSpec
                    val pkgs = invokeStringListService(svc, stub, mName, if (passUser) userId else null)
                    if (pkgs != null) {
                        active += "mi_$mName"
                        for (pkg in pkgs) {
                            if (pkg in t1Set) {
                                ledgerT1 += pkg
                                addTag(sourceTags, pkg, "mi-$mName")
                            } else if (pkg in t2Set) {
                                ledgerT2 += pkg
                                addTag(sourceTags, pkg, "mi-$mName")
                            }
                        }
                    } else {
                        skipped += "mi_$mName:unavail"
                    }
                }
            }

            "samsung" -> {
                val listSpecs = listOf(
                    Triple("dual_app", "com.samsung.android.app.ISemDualAppManager\$Stub", "getAllInstalledWhitelistedPackages"),
                    Triple("activity_task", "android.app.IActivityTaskManager\$Stub", "getAppLockedPackageList"),
                    Triple("activity_task", "android.app.IActivityTaskManager\$Stub", "getApplockLockedAppsPackage"),
                    Triple("activity_task", "android.app.IActivityTaskManager\$Stub", "getSsecureHiddenAppsPackages"),
                )
                for ((svc, stub, mName) in listSpecs) {
                    if (SystemClock.elapsedRealtime() >= deadlineMs) break
                    val pkgs = invokeStringListService(svc, stub, mName, null)
                    if (pkgs != null) {
                        active += "sem_$mName"
                        for (pkg in pkgs) {
                            if (pkg in t1Set) {
                                ledgerT1 += pkg
                                addTag(sourceTags, pkg, "sem")
                            } else if (pkg in t2Set) {
                                ledgerT2 += pkg
                                addTag(sourceTags, pkg, "sem")
                            }
                        }
                    } else {
                        skipped += "sem_$mName:unavail"
                    }
                }
            }

            "vivo" -> {
                // Public ContentResolver query on Vivo PermissionManager provider (zero hiddenapi!)
                val vivoTables = listOf(
                    "bg_start_up_apps",
                    "float_window_apps",
                    "read_installed_apps",
                    "start_bg_activity",
                    "isolation_box_apps",
                    "fuzzy_location_apps",
                    "control_locked_screen_action",
                )
                var queriedTables = 0
                for (tbl in vivoTables) {
                    if (SystemClock.elapsedRealtime() >= deadlineMs) break
                    runCatching {
                        val uri = "content://com.vivo.permissionmanager.provider.permission/$tbl".toUri()
                        context.contentResolver.query(uri, null, null, null, null)?.use { cur ->
                            queriedTables++
                            val colCount = cur.columnCount
                            var rows = 0
                            while (cur.moveToNext() && rows < MAX_PROVIDER_ROWS) {
                                rows++
                                for (c in 0 until colCount) {
                                    val v = runCatching { cur.getString(c) }.getOrNull() ?: continue
                                    val (m1, m2) = CrossServiceVisibilityLogic.extractMatchingRiskPackages(v, t1Set, t2Set)
                                    m1.forEach { ledgerT1 += it; addTag(sourceTags, it, "vivo-db") }
                                    m2.forEach { ledgerT2 += it; addTag(sourceTags, it, "vivo-db") }
                                }
                            }
                        }
                    }
                }
                if (queriedTables > 0) active += "vivo_perm_db($queriedTables)" else skipped += "vivo_perm_db:unavail"

                val iconPkgs = invokeStringListService(
                    "theme_icon_service",
                    "vivo.app.themeicon.IThemeIconManager\$Stub",
                    "getThirdPartyIconPackPackages",
                    null,
                )
                if (iconPkgs != null) {
                    active += "vivo_theme_icons"
                    for (pkg in iconPkgs) {
                        if (pkg in t1Set) {
                            ledgerT1 += pkg
                            addTag(sourceTags, pkg, "vivo-icon")
                        } else if (pkg in t2Set) {
                            ledgerT2 += pkg
                            addTag(sourceTags, pkg, "vivo-icon")
                        }
                    }
                } else {
                    skipped += "vivo_theme_icons:unavail"
                }
            }

            "honor_huawei" -> {
                // Calibrated single-package probe if accessible via standard reflection
                val binder = getSystemServiceBinder("package")
                val hwMgr = runCatching {
                    val pmStub = Class.forName("android.content.pm.IPackageManager\$Stub")
                    val pmProxy = pmStub.getMethod("asInterface", IBinder::class.java).invoke(null, binder)
                    pmProxy?.javaClass?.getMethod("getHwInnerService")?.invoke(pmProxy)
                }.getOrNull()
                if (hwMgr != null) {
                    val m = runCatching { hwMgr.javaClass.getMethod("getForceDarkSetting", String::class.java) }.getOrNull()
                    if (m != null) {
                        val f1 = runCatching { m.invoke(hwMgr, "com.scdetector.absent.a$randHex") }.getOrNull()
                        val f2 = runCatching { m.invoke(hwMgr, "com.scdetector.absent.b$randHex") }.getOrNull()
                        val selfVal = runCatching { m.invoke(hwMgr, context.packageName) }.getOrNull()
                        if (f1 != null && f1 == f2 && selfVal != null && selfVal != f1) {
                            active += "hw_forceDark"
                            for (pkg in targets) {
                                if (SystemClock.elapsedRealtime() >= deadlineMs) break
                                val v = runCatching { m.invoke(hwMgr, pkg) }.getOrNull()
                                if (v != null && v != f1 &&
                                    runCatching { m.invoke(hwMgr, PackageInstallerSideChannelProbe.nearMissName(pkg)) }.getOrNull() == f1
                                ) {
                                    if (pkg in t1Set) ledgerT1 += pkg else if (pkg in t2Set) ledgerT2 += pkg
                                    addTag(sourceTags, pkg, "hw-dark")
                                }
                            }
                        } else {
                            skipped += "hw_forceDark:cal_fail"
                        }
                    } else {
                        skipped += "hw_forceDark:no_method"
                    }
                } else {
                    skipped += "hw_inner:unavail"
                }
            }
        }

        return OemResult(
            brand = brand,
            activeChannels = active,
            skippedChannels = skipped,
            liveT1 = liveT1.toList(),
            liveT2 = liveT2.toList(),
            ledgerT1 = ledgerT1.toList(),
            ledgerT2 = ledgerT2.toList(),
            soterInstalled = soterInstalled,
        )
    }

    // =========================================================================
    // Channel 5: Public SettingsProvider + Native Bionic Property Ledger (Zero Hidden API)
    // =========================================================================
    private data class LedgerResult(
        val keysChecked: Int,
        val keysNonEmpty: Int,
        val t1: List<String>,
        val t2: List<String>,
    )

    private val SECURE_LEDGER_KEYS = listOf(
        // AOSP (excluding debug_package which B16 already audits)
        "enabled_notification_listeners",
        "sysui_qs_tiles",
        "enabled_widgets",
        "freeform_timestamps",
        "pregrant_packages",
        "notified_non_accessibility_category_services",
        "accessibility_turn_off_skip_package",
        // Xiaomi / HyperOS
        "miui_home_hide_app_list",
        "com.xiaomi.market_need_update_app_packages_list",
        "miui_recents_privacy_thumbnail_blur",
        "xiaomi_mi_play_last_playing_package_name",
        "xiaoai_recognize_appblacklist",
        // Samsung
        "edge_lighting_recommend_app_list",
        // Vivo
        "vivo_media_button_receiver",
        "vivo_sync_game_switch_status",
        // ColorOS / Oplus & other OEM
        "allow_notification_applist_v3",
        "safe_readapps_list",
        "no_frozen",
        "frozen_dlg",
        "mcs_not_intercept_pkg",
        "key_ongoing_app_list",
        "blocked_remind_pkg_name_record",
        "trust_space_supported_apps",
    )

    private val SYSTEM_LEDGER_KEYS = listOf(
        "MILLET_NO_RESTRICT_APP",
        "last_app_dark_mode_pkg",
        "super_power_save_desktop_app_list",
        "manual_modified_app_list",
    )

    private val GLOBAL_LEDGER_KEYS = listOf(
        "com.hihonor.android.pushagent.app_list",
        "vivo_gamecube_play_mate_switch",
        "flt_white_pkg_list",
        "picture_stability_opt_whitelist_apps",
        "video_camera_using_pkg",
    )

    private val PROP_LEDGER_KEYS = listOf(
        "persist.sys.iaware.lastpkgname",
        "persist.sys.iaware.topimcn",
        "media.resource.current.activity",
        "vendor.software.appPackageName",
        "persist.sys.precache.appstrs1",
        "persist.sys.precache.appstrs2",
        "persist.sys.precache.appstrs3",
        "persist.sys.precache.appstrs4",
        "persist.sys.precache.appstrs5",
    )

    private fun runChannel5SettingsLedger(
        context: Context,
        sourceTags: MutableMap<String, MutableSet<String>>,
    ): LedgerResult {
        val cr = context.contentResolver
        val t1Set = tier1Set()
        val t2Set = tier2Set()
        val t1Hits = LinkedHashSet<String>()
        val t2Hits = LinkedHashSet<String>()
        var checked = 0
        var nonEmpty = 0

        fun inspect(tag: String, value: String?) {
            checked++
            if (value.isNullOrBlank()) return
            nonEmpty++
            val (m1, m2) = CrossServiceVisibilityLogic.extractMatchingRiskPackages(value, t1Set, t2Set)
            for (pkg in m1) {
                t1Hits += pkg
                addTag(sourceTags, pkg, tag)
            }
            for (pkg in m2) {
                t2Hits += pkg
                addTag(sourceTags, pkg, tag)
            }
        }

        for (k in SECURE_LEDGER_KEYS) {
            inspect("cfg:$k", runCatching { Settings.Secure.getString(cr, k) }.getOrNull())
        }
        for (k in SYSTEM_LEDGER_KEYS) {
            inspect("cfg:$k", runCatching { Settings.System.getString(cr, k) }.getOrNull())
        }
        for (k in GLOBAL_LEDGER_KEYS) {
            inspect("cfg:$k", runCatching { Settings.Global.getString(cr, k) }.getOrNull())
        }
        for (k in PROP_LEDGER_KEYS) {
            inspect("prop:$k", runCatching { ProbeBridge.nativeGetSystemProperty(k).trim() }.getOrNull())
        }

        return LedgerResult(checked, nonEmpty, t1Hits.toList(), t2Hits.toList())
    }

    /**
     * Stage 1 (Fast sampling): collects all 5 channels concurrently with B16 (ZERO contention with B17!).
     */
    @Suppress("DEPRECATION")
    fun collect(context: Context): ChannelSnapshot {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val pm = appCtx.packageManager
        val userId = Process.myUid() / 100000
        val randHex = UUID.randomUUID().toString().replace("-", "").take(10)
        val deadlineMs = SystemClock.elapsedRealtime() + TOTAL_BUDGET_MS

        val visibleInfos = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                pm.getInstalledPackages(0)
            }
        }.getOrDefault(emptyList())
        val visiblePkgs = visibleInfos.map { it.packageName }.toSet()
        val visibleAppIds = visibleInfos.mapNotNull { it.applicationInfo?.uid?.let { u -> u % 100000 } }.toSet()

        val sourceTags = LinkedHashMap<String, MutableSet<String>>()

        // Channel 1: Public SDK LauncherApps#getAppMarketActivityIntent (API 35+)
        val ch1 = runChannel1LauncherApps(appCtx, randHex, deadlineMs, sourceTags)

        // Channel 2: DPMS#isPackageAllowedToAccessCalendarForUser (AOSP API 34+, zero bypass)
        val ch2 = runChannel2DpmCalendar(appCtx, userId, randHex, deadlineMs, sourceTags)

        // Channel 3: DeviceIdleController (S_aux ⊆ S_PMS + gated appId diff)
        val ch3 = runChannel3DeviceIdle(appCtx, visiblePkgs, visibleAppIds, sourceTags)

        val visibleUserPkgs = visibleInfos
            .filter { pi ->
                val flags = pi.applicationInfo?.flags ?: 0
                (flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0
            }
            .map { it.packageName }

        // Channel 4: OEM brand-gated read-only cross-service adapters
        val ch4 = runChannel4Oem(appCtx, userId, visibleUserPkgs, randHex, deadlineMs, sourceTags)

        // Channel 5: Public Settings + native property ledger
        val ch5 = runChannel5SettingsLedger(appCtx, sourceTags)

        val allHitPkgs = (ch1.t1 + ch1.t2 + ch1.nullAnom + ch2.t1 + ch2.t2 +
            ch3.t1 + ch3.t2 + ch4.liveT1 + ch4.liveT2 + ch4.ledgerT1 + ch4.ledgerT2 +
            ch5.t1 + ch5.t2).distinct()
        val hiddenFromPms = allHitPkgs.filter { it !in visiblePkgs && !isVisibleInPms(pm, it) }.toSet()

        return ChannelSnapshot(
            collectDurUs = (System.nanoTime() - t0) / 1000L,
            launcherCal = ch1.cal,
            launcherReason = ch1.reason,
            launcherT1 = ch1.t1,
            launcherT2 = ch1.t2,
            launcherNullAnom = ch1.nullAnom,
            dpmCal = ch2.cal,
            dpmReason = ch2.reason,
            dpmSelfReturnedFalse = ch2.selfReturnedFalse,
            dpmT1 = ch2.t1,
            dpmT2 = ch2.t2,
            dpmSoterInstalled = ch2.soterInstalled,
            idleCal = ch3.cal,
            idleReason = ch3.reason,
            idlePmsSplits = ch3.pmsSplits,
            idleT1 = ch3.t1,
            idleT2 = ch3.t2,
            idleOrphanUserAppIds = ch3.orphanUserAppIds,
            idleHasQueryAll = ch3.hasQueryAll,
            idleMultiProfile = ch3.multiProfile,
            oemBrand = ch4.brand,
            oemActiveChannels = ch4.activeChannels,
            oemSkippedChannels = ch4.skippedChannels,
            oemLiveT1 = ch4.liveT1,
            oemLiveT2 = ch4.liveT2,
            oemLedgerT1 = ch4.ledgerT1,
            oemLedgerT2 = ch4.ledgerT2,
            oemSoterInstalled = ch4.soterInstalled,
            ledgerKeysChecked = ch5.keysChecked,
            ledgerKeysNonEmpty = ch5.keysNonEmpty,
            ledgerT1 = ch5.t1,
            ledgerT2 = ch5.t2,
            sourceTags = sourceTags.mapValues { it.value.toSet() },
            hiddenFromPmsSet = hiddenFromPms,
        )
    }

    /**
     * Stage 2 (Pure reconciliation): reconciles collected snapshot with B16's live/absent results
     * to prevent uninstalled ledger-residue false positives and builds the final [B18] finding.
     */
    fun finalize(
        snap: ChannelSnapshot,
        b16PiCalibrated: Boolean = false,
        b16PiConfirmedAbsent: Set<String> = emptySet(),
        b16PiLiveT1Hits: Set<String> = emptySet(),
        b17TimingPkgHits: Set<String> = emptySet(),
    ): AuditResult {
        val tFin0 = System.nanoTime()
        val liveT1 = (snap.launcherT1 + snap.dpmT1 + snap.idleT1 + snap.oemLiveT1).distinct()
        val liveT2 = (snap.launcherT2 + snap.dpmT2 + snap.idleT2 + snap.oemLiveT2).distinct()
        val ledgerT1 = (snap.oemLedgerT1 + snap.ledgerT1).distinct()
        val ledgerT2 = (snap.oemLedgerT2 + snap.ledgerT2).distinct()

        val reconciled = CrossServiceVisibilityLogic.reconcile(
            liveT1Hits = liveT1,
            liveT2Hits = liveT2,
            ledgerT1Hits = ledgerT1,
            ledgerT2Hits = ledgerT2,
            b16PiCalibrated = b16PiCalibrated,
            b16PiConfirmedAbsent = b16PiConfirmedAbsent,
            b16PiLiveT1Hits = b16PiLiveT1Hits,
            b17TimingPkgHits = b17TimingPkgHits,
        )

        val staleSet = (reconciled.ledgerStaleT1 + reconciled.ledgerStaleT2).toSet()
        fun tagPkg(pkg: String): String {
            val tags = LinkedHashSet(snap.sourceTags[pkg].orEmpty())
            if (pkg in b17TimingPkgHits && pkg in ledgerT1) tags += "b17"
            if (pkg in b16PiLiveT1Hits && pkg in ledgerT1) tags += "b16"
            if (pkg in staleSet) tags += "pi-absent"
            if (pkg in snap.hiddenFromPmsSet) tags += "hidden"
            return if (tags.isEmpty()) pkg else "$pkg[${tags.joinToString("+")}]"
        }

        val escalatedOrphans = if (CrossServiceVisibilityLogic.shouldEscalateOrphanUserAppIds(
                orphanUserAppIds = snap.idleOrphanUserAppIds,
                hasQueryAllPackages = snap.idleHasQueryAll,
                hasSecondaryProfiles = snap.idleMultiProfile,
            )
        ) {
            snap.idleOrphanUserAppIds
        } else {
            emptyList()
        }

        val anyActive = snap.launcherCal ||
            snap.dpmCal ||
            snap.idleCal ||
            snap.oemActiveChannels.isNotEmpty() ||
            snap.ledgerKeysNonEmpty > 0

        val decision = CrossServiceVisibilityLogic.evaluateVerdict(
            reconciled = reconciled,
            deviceIdlePmsSplits = snap.idlePmsSplits,
            launcherNullAnomalies = snap.launcherNullAnom,
            escalatedOrphanUserAppIds = escalatedOrphans,
            anyChannelActive = anyActive,
            tagFormatter = ::tagPkg,
        )

        val durUs = snap.collectDurUs + (System.nanoTime() - tFin0) / 1000L
        val raw = JSONObject().apply {
            put("launcherCal", snap.launcherCal)
            put("launcherReason", snap.launcherReason)
            put("launcherT1", JSONArray(snap.launcherT1))
            put("launcherT2", JSONArray(snap.launcherT2))
            put("launcherNullAnom", JSONArray(snap.launcherNullAnom))
            put("dpmCal", snap.dpmCal)
            put("dpmReason", snap.dpmReason)
            if (snap.dpmSelfReturnedFalse != null) put("dpmSelfReturnedFalse", snap.dpmSelfReturnedFalse)
            put("dpmT1", JSONArray(snap.dpmT1))
            put("dpmT2", JSONArray(snap.dpmT2))
            put("dpmSoterInstalled", snap.dpmSoterInstalled)
            put("idleCal", snap.idleCal)
            put("idleReason", snap.idleReason)
            put("idlePmsSplits", JSONArray(snap.idlePmsSplits))
            put("idleOrphanUserAppIds", JSONArray(snap.idleOrphanUserAppIds))
            put("idleHasQueryAll", snap.idleHasQueryAll)
            put("idleMultiProfile", snap.idleMultiProfile)
            put("oemBrand", snap.oemBrand)
            put("oemActiveChannels", JSONArray(snap.oemActiveChannels))
            put("oemSkippedChannels", JSONArray(snap.oemSkippedChannels))
            put("oemLiveT1", JSONArray(snap.oemLiveT1))
            put("oemLedgerT1", JSONArray(snap.oemLedgerT1))
            put("oemSoterInstalled", snap.oemSoterInstalled)
            put("ledgerKeysChecked", snap.ledgerKeysChecked)
            put("ledgerKeysNonEmpty", snap.ledgerKeysNonEmpty)
            put("ledgerT1", JSONArray(snap.ledgerT1))
            put("ledgerT2", JSONArray(snap.ledgerT2))
            put("reconciledLiveT1", JSONArray(reconciled.liveT1))
            put("reconciledLedgerActiveT1", JSONArray(reconciled.ledgerActiveT1))
            put("reconciledLedgerStaleT1", JSONArray(reconciled.ledgerStaleT1))
            put("hiddenFromPms", JSONArray(snap.hiddenFromPmsSet.toList()))
            put("b16PiCalibrated", b16PiCalibrated)
            put("b17CorroboratedT1", JSONArray(ledgerT1.filter { it in b17TimingPkgHits }))
        }.toString()

        val ev = buildString {
            append("la(cal=").append(snap.launcherCal).append(",").append(snap.launcherReason)
            if (snap.launcherNullAnom.isNotEmpty()) append(",nullHook=").append(snap.launcherNullAnom.size)
            append(") | dpm(cal=").append(snap.dpmCal).append(",").append(snap.dpmReason)
            append(") | idle(cal=").append(snap.idleCal).append(",").append(snap.idleReason)
            append(",splits=").append(snap.idlePmsSplits.size).append(",orphanU=").append(snap.idleOrphanUserAppIds.size)
            append(") | oem(").append(snap.oemBrand).append(",act=").append(snap.oemActiveChannels.size)
            if (snap.oemActiveChannels.isNotEmpty()) append("[").append(snap.oemActiveChannels.joinToString(",")).append("]")
            append(") | ledger(nonEmpty=").append(snap.ledgerKeysNonEmpty).append("/").append(snap.ledgerKeysChecked).append(")")
            if (reconciled.liveT1.isNotEmpty()) append(" | T1=[").append(reconciled.liveT1.joinToString(",") { tagPkg(it) }).append("]")
            val t2All = (reconciled.liveT2 + reconciled.ledgerActiveT1 + reconciled.ledgerActiveT2 +
                reconciled.ledgerStaleT1 + reconciled.ledgerStaleT2).filter { it !in reconciled.liveT1 }.distinct()
            if (t2All.isNotEmpty()) append(" | T2=[").append(t2All.joinToString(",") { tagPkg(it) }).append("]")
        }

        val finding = HoneyBadgerFinding(
            id = "cross_service_pkg_oracle",
            domain = "zygisk_art",
            title = "跨服务包可见性与系统配置账本审计",
            tier = decision.tier,
            score = decision.score,
            verdict = decision.verdict,
            summary = decision.summary,
            evidence = ev,
            code = "B18",
            phase = 5,
            isolation = "in_proc",
            durationUs = durUs,
            rawEvidence = raw,
        )
        return AuditResult(
            finding = finding,
            crossSvcSoterInstalled = snap.dpmSoterInstalled || snap.oemSoterInstalled,
        )
    }

    /** Convenience standalone entry point (e.g. single-probe `B18` run). */
    fun run(context: Context): AuditResult = finalize(collect(context))
}
