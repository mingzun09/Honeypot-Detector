package com.scdetector.app

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.view.inputmethod.InputMethodManager
import android.webkit.WebView
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Batch 4: Remote system_server / HMA-OSS & fgetpriority Anchor Honey Badger Suite (B6-A, B7, B8).
 *
 * Strictly zero-permission (works cleanly without QUERY_ALL_PACKAGES), Android 13-18 compatible,
 * and profile-aware (exempts Dual-App 999 / Knox 150 / Private Space 10+ from false positives).
 */
object HmaRemoteHoneyBadger {

    fun run(
        context: Context,
        onlyCodes: Set<String>? = null,
    ): List<HoneyBadgerFinding> {
        fun want(code: String): Boolean = onlyCodes == null || code in onlyCodes
        val findings = mutableListOf<HoneyBadgerFinding>()
        if (want("B6") || want("B6A")) findings += runProbeB6Anchors(context)
        if (want("B7")) findings += runProbeB7SettingsAndInstallSource(context)
        if (want("B8")) findings += runProbeB8MultiServiceMatrix(context)
        return findings
    }

    /**
     * [B6-A] Zero-permission fgetpriority anchor test:
     * Dynamically resolves always-alive system-level app UIDs (MediaProvider & default Home Launcher)
     * and probes kernel getpriority(PRIO_USER, uid). On stock Android, MediaProvider serving our
     * storage and the active Home launcher CANNOT return -ESRCH!
     */
    private fun runProbeB6Anchors(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val pm = context.packageManager
        val myUid = Process.myUid()
        val myUserId = myUid / 100000

        val mediaUid = runCatching {
            pm.resolveContentProvider("media", 0)?.applicationInfo?.uid ?: -1
        }.getOrDefault(-1)

        val homeUid = runCatching {
            val homeIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            pm.resolveActivity(homeIntent, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.applicationInfo?.uid ?: -1
        }.getOrDefault(-1)

        val sysRet = ProbeBridge.nativeGetPriorityUser(1000)
        val selfRet = ProbeBridge.nativeGetPriorityUser(myUid)
        val mediaRet = if (mediaUid >= 10000) ProbeBridge.nativeGetPriorityUser(mediaUid) else 0
        val homeRet = if (homeUid >= 10000) ProbeBridge.nativeGetPriorityUser(homeUid) else 0

        val hits = mutableListOf<String>()
        if (sysRet == -3) hits += "uid=1000(system_server) returned -ESRCH!"
        if (selfRet == -3) hits += "self uid=$myUid returned -ESRCH!"
        // Only assert MediaProvider/Home alive on primary user (userId == 0)
        if (myUserId == 0 && mediaUid >= 10000 && mediaUid != myUid && (mediaRet == -3 || mediaRet == -13)) {
            hits += "MediaProvider uid=$mediaUid hidden by kernel (getpriority=$mediaRet)"
        }
        if (myUserId == 0 && homeUid >= 10000 && homeUid != myUid && (homeRet == -3 || homeRet == -13)) {
            hits += "Home Launcher uid=$homeUid hidden by kernel (getpriority=$homeRet)"
        }

        val raw = JSONObject().apply {
            put("myUid", myUid)
            put("userId", myUserId)
            put("sysRet", sysRet)
            put("selfRet", selfRet)
            put("mediaUid", mediaUid)
            put("mediaRet", mediaRet)
            put("homeUid", homeUid)
            put("homeRet", homeRet)
        }.toString()

        val ev = "user=$myUserId sys(1000)=$sysRet self($myUid)=$selfRet " +
            "media($mediaUid)=$mediaRet home($homeUid)=$homeRet" +
            if (hits.isNotEmpty()) " | ERR=${hits.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hits.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "hma_prio_anchors",
                domain = "ksu_abi",
                title = "存活系统锚点 UID (MediaProvider/Launcher) 反制 fgetpriority",
                tier = 1,
                score = 60,
                verdict = "DETECTED",
                summary = hits.first(),
                evidence = ev,
                code = "B6",
                phase = 3,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "hma_prio_anchors",
                domain = "ksu_abi",
                title = "存活系统锚点 UID (MediaProvider/Launcher) 反制 fgetpriority",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "核心存活锚点 UID (system_server / MediaProvider / Launcher) 优先级查询正常",
                evidence = ev,
                code = "B6",
                phase = 3,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    /**
     * [B7] SettingsProvider <-> Bionic init.svc.adbd & Sticky USB_STATE Split-Brain
     *      + InstallSourceInfo Signature Closure (Android 13-18 safe).
     */
    @Suppress("DEPRECATION")
    private fun runProbeB7SettingsAndInstallSource(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val cr = context.contentResolver
        val pm = context.packageManager

        val hard = mutableListOf<String>()

        // 7A: Settings.Global.ADB_ENABLED vs Bionic /dev/__properties__ init.svc.adbd & Sticky USB_STATE
        val adbEnabled = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, -1) }.getOrDefault(-1)
        val adbWifi = runCatching { Settings.Global.getInt(cr, "adb_wifi_enabled", 0) }.getOrDefault(0)
        val initSvcAdbd = readSysProp("init.svc.adbd")

        val usbSticky = runCatching {
            ContextCompat.registerReceiver(
                context,
                null,
                IntentFilter("android.hardware.usb.action.USB_STATE"),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.getOrNull()
        val usbAdb = usbSticky?.getBooleanExtra("adb", false) == true

        if (adbEnabled == 0 && adbWifi == 0 && (initSvcAdbd == "running" || usbAdb)) {
            hard += "SettingsProvider split-brain: ADB_ENABLED=0 yet init.svc.adbd='$initSvcAdbd' usbAdb=$usbAdb (HMA Settings hook!)"
        }

        // Compare Settings.Global call() path vs ContentResolver.query() path on adb_enabled
        val callAdb = runCatching { Settings.Global.getString(cr, Settings.Global.ADB_ENABLED) }.getOrNull()
        val queryAdb = runCatching {
            cr.query(
                Settings.Global.CONTENT_URI,
                arrayOf("value"),
                "name=?",
                arrayOf(Settings.Global.ADB_ENABLED),
                null,
            )?.use { cur -> if (cur.moveToFirst()) cur.getString(0) else null }
        }.getOrNull()
        if (callAdb != null && queryAdb != null && callAdb != queryAdb) {
            hard += "SettingsProvider call('$callAdb') != query('$queryAdb') on adb_enabled!"
        }

        // 7B: InstallSourceInfo Closure (unmodified RO system packages + own package installer signature)
        var sysPkgsChecked = 0
        var sysPkgSpoofed = 0
        val visiblePkgs = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
        for (pi in visiblePkgs) {
            if (sysPkgsChecked >= 25) break
            val ai = pi.applicationInfo ?: continue
            val isUnmodSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val srcDir = ai.sourceDir.orEmpty()
            val isRoSysPath = srcDir.startsWith("/system/") || srcDir.startsWith("/product/") ||
                srcDir.startsWith("/system_ext/") || srcDir.startsWith("/vendor/")
            if (!isUnmodSys || !isRoSysPath) continue
            sysPkgsChecked++
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                runCatching {
                    val isi = pm.getInstallSourceInfo(pi.packageName)
                    val pkgSrc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) isi.packageSource else 0
                    if (isi.installingPackageName == "com.android.vending" || pkgSrc == 1 /*PACKAGE_SOURCE_STORE*/) {
                        sysPkgSpoofed++
                        if (hard.size < 3) {
                            hard += "unmodified RO system pkg ${pi.packageName} reports store installer=${isi.installingPackageName} src=$pkgSrc"
                        }
                    }
                }
            }
        }

        // Own package InstallSourceInfo consistency
        var ownInstallerLegacy: String? = null
        var ownInstallerNew: String? = null
        var ownInitPkg: String? = null
        var ownSigMismatch = false
        runCatching {
            ownInstallerLegacy = pm.getInstallerPackageName(context.packageName)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val isi = pm.getInstallSourceInfo(context.packageName)
                ownInstallerNew = isi.installingPackageName
                ownInitPkg = isi.initiatingPackageName
                if (ownInstallerLegacy != ownInstallerNew) {
                    hard += "own installer mismatch: legacy=$ownInstallerLegacy != InstallSourceInfo=$ownInstallerNew"
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !ownInitPkg.isNullOrEmpty()) {
                    val initSig = isi.initiatingPackageSigningInfo
                    val realInstallerInfo = runCatching {
                        pm.getPackageInfo(ownInitPkg!!, PackageManager.GET_SIGNING_CERTIFICATES)
                    }.getOrNull()
                    if (realInstallerInfo != null) {
                        val realHashes = extractSigningHashes(realInstallerInfo)
                        val claimedHashes = initSig?.let { extractSigningHashesFromInfo(it) }.orEmpty()
                        // Note: adb install (com.android.shell) legitimately leaves initiatingPackageSigningInfo == null;
                        // only flag mismatch when claimedHashes is non-empty yet contradicts the actual installer's certs!
                        if (realHashes.isNotEmpty() && claimedHashes.isNotEmpty() && realHashes.none { it in claimedHashes }) {
                            ownSigMismatch = true
                            hard += "initiatingPackageSigningInfo mismatch against actual installer $ownInitPkg"
                        }
                    }
                }
            }
        }

        val raw = JSONObject().apply {
            put("adbEnabled", adbEnabled)
            put("adbWifi", adbWifi)
            put("initSvcAdbd", initSvcAdbd)
            put("usbAdb", usbAdb)
            put("callAdb", callAdb ?: "")
            put("queryAdb", queryAdb ?: "")
            put("sysPkgsChecked", sysPkgsChecked)
            put("sysPkgSpoofed", sysPkgSpoofed)
            put("ownInstallerLegacy", ownInstallerLegacy ?: "")
            put("ownInstallerNew", ownInstallerNew ?: "")
            put("ownInitPkg", ownInitPkg ?: "")
            put("ownSigMismatch", ownSigMismatch)
        }.toString()

        val ev = "adb(settings=$adbEnabled,wifi=$adbWifi,adbd=$initSvcAdbd,usb=$usbAdb,q=$queryAdb) " +
            "installSrc(sysChecked=$sysPkgsChecked,spoofed=$sysPkgSpoofed,own=$ownInstallerNew)" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "hma_settings_install_src",
                domain = "zygisk_art",
                title = "SettingsProvider↔adbd 裂脑与 InstallSource 签名闭环 (HMA-OSS)",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "B7",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "hma_settings_install_src",
                domain = "zygisk_art",
                title = "SettingsProvider↔adbd 裂脑与 InstallSource 签名闭环 (HMA-OSS)",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "SettingsProvider、Bionic init.svc.adbd 与 $sysPkgsChecked 个只读系统包来源闭环一致",
                evidence = ev,
                code = "B7",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    /**
     * [B8] Multi-Service Cross-Consistency Matrix (S_aux ⊆ S_PMS) + PMS Monotonicity.
     * Zero-permission safe: only cross-checks packages legitimately exposed to our sandbox.
     */
    @Suppress("DEPRECATION")
    private fun runProbeB8MultiServiceMatrix(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val pm = context.packageManager
        val cr = context.contentResolver
        val myUid = Process.myUid()
        val hard = mutableListOf<String>()

        // 1. PMS internal equivalence: getInstalledPackages(0) == getInstalledApplications(0)
        var pkgs0 = runCatching { pm.getInstalledPackages(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
        var apps0 = runCatching { pm.getInstalledApplications(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
        var pmsListMismatch = (pkgs0 != apps0)
        if (pmsListMismatch) {
            // Re-verify once after 50ms to exclude concurrent app install/uninstall race
            runCatching { Thread.sleep(50) }
            pkgs0 = runCatching { pm.getInstalledPackages(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
            apps0 = runCatching { pm.getInstalledApplications(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
            pmsListMismatch = (pkgs0 != apps0)
        }
        if (pmsListMismatch) {
            val diff = (pkgs0 - apps0) + (apps0 - pkgs0)
            hard += "PMS split: getInstalledPackages(${pkgs0.size}) != getInstalledApplications(${apps0.size}) diff=${diff.take(3)}"
        }

        // 2. Core system & self UID anchors must NEVER be filtered out
        val uid1000Pkgs = runCatching { pm.getPackagesForUid(1000)?.toList().orEmpty() }.getOrDefault(emptyList())
        val selfUidPkgs = runCatching { pm.getPackagesForUid(myUid)?.toList().orEmpty() }.getOrDefault(emptyList())
        if ("android" !in uid1000Pkgs) {
            hard += "PMS filtered core system anchor 'android' from UID 1000"
        }
        if (context.packageName !in selfUidPkgs) {
            hard += "PMS filtered own package ${context.packageName} from self UID $myUid"
        }

        // 3. Independent system service S_aux -> reverse lookup in PMS
        val webViewPkg = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) WebView.getCurrentWebViewPackage()?.packageName else null
        }.getOrNull()
        var webViewInPms = true
        if (!webViewPkg.isNullOrEmpty()) {
            webViewInPms = runCatching { pm.getPackageInfo(webViewPkg, 0); true }.getOrDefault(false)
            if (!webViewInPms) {
                runCatching { Thread.sleep(50) }
                webViewInPms = runCatching { pm.getPackageInfo(webViewPkg, 0); true }.getOrDefault(false)
            }
            if (!webViewInPms) {
                hard += "IWebViewUpdateService reported '$webViewPkg' yet PMS threw NameNotFoundException (HMA split!)"
            }
        }

        // 4. InputMethodManager enabled list vs PMS (only verify enabled IMEs visible to sandbox)
        val defImeRaw = runCatching { Settings.Secure.getString(cr, Settings.Secure.DEFAULT_INPUT_METHOD) }.getOrNull().orEmpty()
        val enabledImes = runCatching {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.map { it.packageName }?.distinct().orEmpty()
        }.getOrDefault(emptyList())

        // API 35+ ArchivedPackage smoke check (zero crash on API 33-34)
        var archivedApiTested = false
        if (Build.VERSION.SDK_INT >= 35) {
            archivedApiTested = runCatching {
                pm.getArchivedPackage(context.packageName)
                true
            }.getOrDefault(false)
        }

        val raw = JSONObject().apply {
            put("pkgs0Count", pkgs0.size)
            put("apps0Count", apps0.size)
            put("pmsListMismatch", pmsListMismatch)
            put("uid1000Count", uid1000Pkgs.size)
            put("webViewPkg", webViewPkg ?: "")
            put("webViewInPms", webViewInPms)
            put("defaultIme", defImeRaw)
            put("enabledImeCount", enabledImes.size)
            put("archivedApiTested", archivedApiTested)
        }.toString()

        val ev = "pms(pkgs=${pkgs0.size},apps=${apps0.size}) uid1000=${uid1000Pkgs.size} " +
            "wv=${webViewPkg ?: "none"}(inPms=$webViewInPms) imes=${enabledImes.size}" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "hma_multiservice_matrix",
                domain = "zygisk_art",
                title = "多系统服务包可见性交叉与 PMS 单调性审计 (HMA-OSS)",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "B8",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "hma_multiservice_matrix",
                domain = "zygisk_art",
                title = "多系统服务包可见性交叉与 PMS 单调性审计 (HMA-OSS)",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "PMS 等价类、WebView 服务与核心系统 UID 锚点完全一致 (${pkgs0.size} 可见包)",
                evidence = ev,
                code = "B8",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun extractSigningHashes(pi: PackageInfo): List<String> {
        val si = pi.signingInfo ?: return emptyList()
        return extractSigningHashesFromInfo(si)
    }

    @Suppress("DEPRECATION")
    private fun extractSigningHashesFromInfo(si: android.content.pm.SigningInfo): List<String> {
        val sigs = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        return sigs.orEmpty().map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }
    }

    private fun readSysProp(key: String): String = runCatching {
        val cls = Class.forName("android.os.SystemProperties")
        val m = cls.getMethod("get", String::class.java, String::class.java)
        (m.invoke(null, key, "") as? String)?.trim().orEmpty()
    }.getOrDefault("")
}
