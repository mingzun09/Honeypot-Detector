package com.scdetector.app

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.MediaStore
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import android.webkit.WebView
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale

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
        val needPkgList = want("B7") || want("B8")
        @Suppress("DEPRECATION")
        val cachedInstalledPkgs = if (needPkgList) {
            runCatching { context.packageManager.getInstalledPackages(0) }.getOrDefault(emptyList())
        } else {
            emptyList()
        }
        if (want("B6") || want("B6A")) findings += runProbeB6Anchors(context)
        if (want("B7")) findings += runProbeB7SettingsAndInstallSource(context, cachedInstalledPkgs)
        if (want("B8")) findings += runProbeB8MultiServiceMatrix(context, cachedInstalledPkgs)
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
        var mediaRet = if (mediaUid >= 10000) ProbeBridge.nativeGetPriorityUser(mediaUid) else 0
        // If MediaProvider was lazily evicted by lmkd on a clean device, lightly touch its public MIME type
        // endpoint (zero storage permission needed) and re-probe before concluding kernel hiding!
        if (myUserId == 0 && mediaUid >= 10000 && mediaUid != myUid && mediaRet == -3) {
            runCatching { context.contentResolver.getType(MediaStore.Images.Media.EXTERNAL_CONTENT_URI) }
            mediaRet = ProbeBridge.nativeGetPriorityUser(mediaUid)
        }
        val homeRet = if (homeUid >= 10000) ProbeBridge.nativeGetPriorityUser(homeUid) else 0

        val hits = mutableListOf<String>()
        if (sysRet == -3) hits += "uid=1000(system_server) returned -ESRCH!"
        if (selfRet == -3) hits += "self uid=$myUid returned -ESRCH!"
        // Only assert MediaProvider/Home alive on primary user (userId == 0); check strict -ESRCH (-3) only
        if (myUserId == 0 && mediaUid >= 10000 && mediaUid != myUid && mediaRet == -3) {
            hits += "MediaProvider uid=$mediaUid hidden by kernel (getpriority=$mediaRet)"
        }
        if (myUserId == 0 && homeUid >= 10000 && homeUid != myUid && homeRet == -3) {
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
                title = "核心存活系统锚点 UID 优先级查询",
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
                title = "核心存活系统锚点 UID 优先级查询",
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
    private fun runProbeB7SettingsAndInstallSource(
        context: Context,
        visiblePkgs: List<PackageInfo>,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val cr = context.contentResolver
        val pm = context.packageManager

        val hard = mutableListOf<String>()

        // 7A: Settings.Global.ADB_ENABLED vs native Bionic /dev/__properties__ init.svc.adbd & Sticky USB_STATE
        var adbEnabled = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, -1) }.getOrDefault(-1)
        var adbWifi = runCatching { Settings.Global.getInt(cr, "adb_wifi_enabled", 0) }.getOrDefault(0)
        var initSvcAdbd = readSysProp("init.svc.adbd")

        val usbSticky = runCatching {
            ContextCompat.registerReceiver(
                context,
                null,
                IntentFilter("android.hardware.usb.action.USB_STATE"),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.getOrNull()
        val usbAdb = usbSticky?.getBooleanExtra("adb", false) == true

        // On Android 17 (API 37 / A17 QPR3+), SettingsProvider intentionally redacts ADB_ENABLED /
        // adb_wifi_enabled to 0 for non-privileged apps even when USB debugging is legitimately active!
        // Skip the cross-channel ADB_ENABLED==0 check on API >= 37 (still keep call() vs query() & InstallSource).
        val adbRedactedApi37 = Build.VERSION.SDK_INT >= 37
        if (!adbRedactedApi37 && adbEnabled == 0 && adbWifi == 0 && (initSvcAdbd == "running" || usbAdb)) {
            // Re-verify once after 80ms to eliminate transient USB-toggle teardown race on clean devices
            runCatching { Thread.sleep(80) }
            adbEnabled = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, -1) }.getOrDefault(-1)
            adbWifi = runCatching { Settings.Global.getInt(cr, "adb_wifi_enabled", 0) }.getOrDefault(0)
            initSvcAdbd = readSysProp("init.svc.adbd")
            if (adbEnabled == 0 && adbWifi == 0 && (initSvcAdbd == "running" || usbAdb)) {
                hard += "SettingsProvider split-brain: ADB_ENABLED=0 yet init.svc.adbd='$initSvcAdbd' usbAdb=$usbAdb"
            }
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
                    val isStoreSrc = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        pkgSrc == PackageInstaller.PACKAGE_SOURCE_STORE
                    if (isi.installingPackageName == "com.android.vending" || isStoreSrc) {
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
            put("adbRedactedApi37", adbRedactedApi37)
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

        val ev = "adb(settings=$adbEnabled,wifi=$adbWifi,adbd=$initSvcAdbd,usb=$usbAdb,q=$queryAdb" +
            (if (adbRedactedApi37) ",api37Redact=true" else "") + ") " +
            "installSrc(sysChecked=$sysPkgsChecked,spoofed=$sysPkgSpoofed,own=$ownInstallerNew)" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "hma_settings_install_src",
                domain = "zygisk_art",
                title = "系统调试设置一致性与安装来源签名闭环",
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
                title = "系统调试设置一致性与安装来源签名闭环",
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
    private fun runProbeB8MultiServiceMatrix(
        context: Context,
        cachedInstalledPkgs: List<PackageInfo>,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val pm = context.packageManager
        val cr = context.contentResolver
        val myUid = Process.myUid()
        val hard = mutableListOf<String>()

        // 1. PMS internal equivalence: getInstalledPackages(0) (with non-null ApplicationInfo) == getInstalledApplications(0)
        var pkgs0 = cachedInstalledPkgs.mapNotNull { if (it.applicationInfo != null) it.packageName else null }.toSet()
        var apps0 = runCatching { pm.getInstalledApplications(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
        var pmsListMismatch = (pkgs0 != apps0)
        if (pmsListMismatch) {
            // Re-verify once after 50ms to exclude concurrent app install/uninstall race
            runCatching { Thread.sleep(50) }
            pkgs0 = runCatching {
                pm.getInstalledPackages(0).mapNotNull { if (it.applicationInfo != null) it.packageName else null }.toSet()
            }.getOrDefault(emptySet())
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

        // 3. B8+ Zero-permission cross-service visibility closure (S_aux -> pm.getPackageInfo)
        fun verifyInPms(pkg: String): Boolean {
            val first = runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)
            if (first) return true
            runCatching { Thread.sleep(50) }
            return runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)
        }

        val webViewPkg = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) WebView.getCurrentWebViewPackage()?.packageName else null
        }.getOrNull()
        var webViewInPms = true
        if (!webViewPkg.isNullOrEmpty()) {
            webViewInPms = verifyInPms(webViewPkg)
            if (!webViewInPms) {
                hard += "IWebViewUpdateService reported '$webViewPkg' yet PMS threw NameNotFoundException (visibility split)"
            }
        }

        val homePkg = runCatching {
            val homeIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            pm.resolveActivity(homeIntent, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
        }.getOrNull()
        var homeInPms = true
        if (!homePkg.isNullOrEmpty() && homePkg != "android") {
            homeInPms = verifyInPms(homePkg)
            if (!homeInPms) {
                hard += "CATEGORY_HOME resolved '$homePkg' yet PMS getPackageInfo threw NameNotFoundException!"
            }
        }

        val mediaPkg = runCatching { pm.resolveContentProvider("media", 0)?.packageName }.getOrNull()
        var mediaInPms = true
        if (!mediaPkg.isNullOrEmpty()) {
            mediaInPms = verifyInPms(mediaPkg)
            if (!mediaInPms) {
                hard += "ContentProvider 'media' resolved '$mediaPkg' yet PMS getPackageInfo threw NameNotFoundException!"
            }
        }

        // 4. InputMethodManager & AccessibilityManager cross-checks (strictly check pkgs already visible in pkgs0
        //    to guarantee 0% Android 11+ <queries> false positives while catching inconsistent HMA hooks!)
        val defImeRaw = runCatching { Settings.Secure.getString(cr, Settings.Secure.DEFAULT_INPUT_METHOD) }.getOrNull().orEmpty()
        val enabledImes = runCatching {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.map { it.packageName }?.distinct().orEmpty()
        }.getOrDefault(emptyList())
        val enabledA11y = runCatching {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            am?.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                ?.distinct()
                .orEmpty()
        }.getOrDefault(emptyList())

        var crossSvcMismatch = 0
        for (pkg in (enabledImes + enabledA11y).distinct()) {
            if (pkg in pkgs0 && !verifyInPms(pkg)) {
                crossSvcMismatch++
                if (hard.size < 4) {
                    hard += "Cross-service visibility split: '$pkg' listed in pkgs0 & IME/A11y yet getPackageInfo threw!"
                }
            }
        }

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
            put("homePkg", homePkg ?: "")
            put("homeInPms", homeInPms)
            put("mediaPkg", mediaPkg ?: "")
            put("mediaInPms", mediaInPms)
            put("defaultIme", defImeRaw)
            put("enabledImeCount", enabledImes.size)
            put("enabledA11yCount", enabledA11y.size)
            put("crossSvcMismatch", crossSvcMismatch)
            put("archivedApiTested", archivedApiTested)
        }.toString()

        val ev = "pms(pkgs=${pkgs0.size},apps=${apps0.size}) uid1000=${uid1000Pkgs.size} " +
            "wv=${webViewPkg ?: "none"}(inPms=$webViewInPms) home=${homePkg ?: "none"}($homeInPms) " +
            "media=${mediaPkg ?: "none"}($mediaInPms) imes=${enabledImes.size} a11y=${enabledA11y.size}" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "hma_multiservice_matrix",
                domain = "zygisk_art",
                title = "多系统服务包可见性与列表单调性",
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
                title = "多系统服务包可见性与列表单调性",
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
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") {
                String.format(Locale.US, "%02x", it)
            }
        }
    }

    // Native Bionic /dev/__properties__ read — bypasses Java-layer SystemProperties.get() Xposed hooks!
    private fun readSysProp(key: String): String = runCatching {
        ProbeBridge.nativeGetSystemProperty(key).trim()
    }.getOrDefault("")
}
