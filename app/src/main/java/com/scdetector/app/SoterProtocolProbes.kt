package com.scdetector.app

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import androidx.annotation.DoNotInline
import androidx.annotation.RequiresApi
import com.tencent.soter.core.SoterCore
import com.tencent.soter.core.model.ConstantsSoter
import com.tencent.soter.core.model.ISoterLogger
import com.tencent.soter.core.model.SLogger
import com.tencent.soter.core.model.SoterExParameters
import com.tencent.soter.core.model.SoterPubKeyModel
import com.tencent.soter.core.sotercore.CertSoterCore
import com.tencent.soter.core.sotercore.SoterCoreBeforeTreble
import com.tencent.soter.core.sotercore.SoterCoreTreble
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * [A11] Biometric Hardware Key Service Protocol & Boundary Audit (S1 / S2 / S3a / S3b / S4 + S5/S6).
 *
 * Strictly zero-FP on overseas / non-supporting devices: if the exported biometric hardware key
 * service is absent or unbindable, gracefully returns UNAVAILABLE.
 * All RSA-PSS verification runs in pure BigInteger (never trusting JCA providers).
 * Cleans up only our own temporary auth-key alias ("hb_soter_ak") via removeAuthKey (code 5).
 */
object SoterProtocolProbes {

    internal const val PKG = "com.tencent.soter.soterserver"
    internal const val DESC = "com.tencent.soter.soterserver.ISoterService"
    internal const val TX_SOTER_ISO_DEVID = IBinder.FIRST_CALL_TRANSACTION + 2

    private const val GEN_ASK = 1
    private const val GET_ASK = 2
    private const val HAS_ASK = 3
    private const val GEN_AUTH = 4
    private const val REMOVE_AUTH = 5
    private const val GET_AUTH = 6
    private const val INIT_SIGN = 9
    private const val FINISH_SIGN = 10
    internal const val GET_DEVICE_ID = 11
    private const val GET_VERSION = 12

    private const val TEST_AUTH_ALIAS = "hb_soter_ak"
    private const val ABSENT_AUTH_ALIAS = "hb_soter_absent_q7"

    /** Public SPKI of known embedded software reference root (pure offline verification, 0 FP). */
    private const val KNOWN_SOFT_ROOT_SPKI_B64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2cJFTNvNSzXRZyD9qKWoDRWj/Np/a6MXIfzFKWBMBWbavCnrsxqHcEC1phAqibQ5" +
            "HW+yNPWcbRGyHfrDsTw9WdYJ+NmAtTEEO4/OS2LvIfMkiPA4SpaMVDM5WXXdmRKcCPG/LKFx6Qb5SPlulDC0uuPFGDaqorYDUyeDZuRF" +
            "DxUDNPs1UR05GcCY/zu6Od+/Zry9DW5JMS/HjfLc2EZT53ydfG/mXJYBil3UEr0bv2y8mv8rENPXo7HWO3RK2TGkWBtrj1xzskficfBi" +
            "1ZRaSHR7r9ccbnJrSL53JiptsyqTsn9FrHWnJ542hdp9LjS7TDJqKNSS/kpC0BkIWEKDwQIDAQAB"

    /** Known fixed placeholder SPKI SHA-256 & public relay indicators (pure offline, 0 FP). */
    private const val FIXED_PLACEHOLDER_SPKI_SHA256 =
        "944f34afbf46422808152263b7df39a97a69c7bd13245a4267236f50e62ee5b3"
    private const val KNOWN_RELAY_CPU_ID = "090000005171734c42866bea148b21f5"
    private const val KNOWN_RELAY_SPKI_SHA256 =
        "26e10bfa8dc72caf67aaf83f4fc17560b4af0e0097dd766b6c448793c69d31cc"

    private val CANDIDATE_SYSTEM_APKS = listOf(
        "/system_ext/app/SoterService/SoterService.apk",
        "/system/app/SoterService/SoterService.apk",
        "/product/app/SoterService/SoterService.apk",
        "/vendor/app/SoterService/SoterService.apk",
    )

    private data class SoterSvcProp(
        val name: String,
        val value: String,
        val updCnt: Int,
    )

    private data class SoterSvcSnapshot(
        val uptimeSec: Long,
        val services: List<SoterSvcProp>,
    ) {
        val anyRunning: Boolean get() = services.any { it.value.equals("running", ignoreCase = true) }
        val allStopped: Boolean get() = services.isNotEmpty() && services.all { it.value.equals("stopped", ignoreCase = true) }
        val maxUpdCnt: Int get() = services.maxOfOrNull { it.updCnt } ?: 0
        fun toJsonArray(): JSONArray = JSONArray().apply {
            services.forEach { s ->
                put(JSONObject().put("name", s.name).put("val", s.value).put("updCnt", s.updCnt))
            }
        }
    }

    private fun readSoterSvcProps(): SoterSvcSnapshot {
        val raw = runCatching { ProbeBridge.nativeGetSoterServiceProps() }.getOrDefault("{}")
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return SoterSvcSnapshot(0L, emptyList())
        val uptime = obj.optLong("uptimeSec", 0L)
        val arr = obj.optJSONArray("services")
        val list = buildList {
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val it = arr.optJSONObject(i) ?: continue
                    val nm = it.optString("name", "")
                    if (nm.isNotEmpty()) {
                        add(SoterSvcProp(nm, it.optString("val", ""), it.optInt("updCnt", 0)))
                    }
                }
            }
        }
        return SoterSvcSnapshot(uptime, list)
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun decodeSpkiSha256(rawPub: String): String? {
        val cleaned = rawPub
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\/", "/")
            .replace("\\n", "")
            .replace("\r", "")
            .replace("\n", "")
            .replace(" ", "")
            .trim()
        if (cleaned.isEmpty()) return null
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        val der = runCatching { Base64.decode(padded, Base64.DEFAULT) }.getOrNull() ?: return null
        if (der.isEmpty()) return null
        return sha256Hex(der)
    }

    /**
     * Pure offline blob abuse analysis (placeholder SPKI, all-zero RSA sig, known public relay,
     * all-zero cpu_id, non-positive counter).
     */
    private fun analyzeBlobAbuse(
        role: String,
        obj: JSONObject?,
        sigBytes: ByteArray?,
        hard: MutableList<String>,
        soft: MutableList<String>,
        raw: JSONObject,
    ) {
        if (sigBytes != null && sigBytes.isNotEmpty() && sigBytes.all { it == 0.toByte() }) {
            raw.put("s1bZeroSig$role", true)
            hard += "$role 导出签名为全零字节 (${sigBytes.size}B)，物理上不可能由 RSA 签名产生 [S1b]"
        }
        if (obj == null) return
        val spkiHash = decodeSpkiSha256(obj.optString("pub_key", ""))
        if (spkiHash != null) {
            raw.put("spkiSha256$role", spkiHash.take(24))
            if (spkiHash == FIXED_PLACEHOLDER_SPKI_SHA256) {
                raw.put("s1bFixedSpki$role", true)
                hard += "$role 公钥命中已知固定软件占位公钥指纹 [S1b]"
            }
            if (spkiHash == KNOWN_RELAY_SPKI_SHA256) {
                raw.put("s1bRelaySpki$role", true)
                hard += "$role 公钥命中已知公共中继设备指纹 [S1b]"
            }
        }
        val cpuId = obj.optString("cpu_id", "").trim()
        if (cpuId.isNotEmpty()) {
            if (cpuId.equals(KNOWN_RELAY_CPU_ID, ignoreCase = true)) {
                raw.put("s1bRelayCpuId$role", true)
                hard += "$role cpu_id 命中已知公共中继设备标识 [S1b]"
            } else if (cpuId.all { it == '0' }) {
                raw.put("s1bZeroCpuId$role", true)
                soft += "$role cpu_id 为全零占位串 (len=${cpuId.length}) [S1b]"
            }
        }
        if (obj.has("counter")) {
            val cnt = obj.optLong("counter", -1L)
            if (cnt <= 0L) {
                raw.put("s1bBadCounter$role", cnt)
                soft += "$role counter 非正值 ($cnt) [S1b]"
            }
        }
    }

    private object NoOpSoterLogger : ISoterLogger {
        override fun v(tag: String?, msg: String?, vararg args: Any?) = Unit
        override fun d(tag: String?, msg: String?, vararg args: Any?) = Unit
        override fun i(tag: String?, msg: String?, vararg args: Any?) = Unit
        override fun w(tag: String?, msg: String?, vararg args: Any?) = Unit
        override fun e(tag: String?, msg: String?, vararg args: Any?) = Unit
        override fun printErrStackTrace(tag: String?, e: Throwable?, errMsg: String?) = Unit
    }

    @Volatile
    private var soterLoggerConfigured = false

    private fun ensureSoterLoggerConfigured() {
        if (soterLoggerConfigured) return
        if (!BuildConfig.DEBUG) {
            runCatching { SLogger.setLogImp(NoOpSoterLogger) }
        }
        soterLoggerConfigured = true
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private object Api29BiometricHelper {
        // Callers MUST verify hasBiometricPermission(appCtx) == true before calling.
        @DoNotInline
        @SuppressLint("MissingPermission")
        fun canAuthenticate(appCtx: Context): Boolean {
            val bm = appCtx.getSystemService(BiometricManager::class.java) ?: return false
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS
            } else {
                @Suppress("DEPRECATION")
                bm.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
            }
        }
    }

    private fun hasBiometricPermission(appCtx: Context): Boolean {
        val useBio = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            appCtx.checkSelfPermission(android.Manifest.permission.USE_BIOMETRIC) == PackageManager.PERMISSION_GRANTED
        } else {
            false
        }
        @Suppress("DEPRECATION")
        val useFp = appCtx.checkSelfPermission(android.Manifest.permission.USE_FINGERPRINT) == PackageManager.PERMISSION_GRANTED
        return useBio || useFp
    }

    private fun collectBiometricCaps(appCtx: Context, raw: JSONObject) {
        val pm = appCtx.packageManager
        // Strictly zero-permission hardware feature queries (never invokes permission-gated
        // FingerprintManagerProxy / BiometricManager without USE_BIOMETRIC / USE_FINGERPRINT!)
        val fpHw = runCatching { pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT) }.getOrDefault(false)
        val faceHw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { pm.hasSystemFeature(PackageManager.FEATURE_FACE) }.getOrDefault(false)
        } else {
            false
        }
        val hasPerm = runCatching { hasBiometricPermission(appCtx) }.getOrDefault(false)
        raw.put("bioFpHw", fpHw)
        raw.put("bioFaceHw", faceHw)
        raw.put("bioPermGranted", hasPerm)
        if (hasPerm) {
            val fpEnrolled = runCatching { SoterCore.isSystemHasBiometric(appCtx, ConstantsSoter.FINGERPRINT_AUTH) }.getOrDefault(false)
            val faceEnrolled = runCatching { SoterCore.isSystemHasBiometric(appCtx, ConstantsSoter.FACEID_AUTH) }.getOrDefault(false)
            // Guard BiometricManager (API 29+) out-of-line with @DoNotInline so minSdk 28 never hits NoClassDefFoundError!
            val bioAuthAvail = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching { Api29BiometricHelper.canAuthenticate(appCtx) }.getOrDefault(false)
            } else {
                false
            }
            raw.put("bioFpEnrolled", fpEnrolled)
            raw.put("bioFaceEnrolled", faceEnrolled)
            raw.put("bioAuthAvail", bioAuthAvail)
            raw.put("bioEnrollmentStatus", "QUERIED")
        } else {
            raw.put("bioFpEnrolled", "n/a(zero-perm)")
            raw.put("bioFaceEnrolled", "n/a(zero-perm)")
            raw.put("bioAuthAvail", "n/a(zero-perm)")
            raw.put("bioEnrollmentStatus", "UNAVAILABLE_ZERO_PERM")
        }
    }

    /**
     * [S11] Freeze / Downgrade / HMA Hiding Detector when Treble bindService() returns false.
     * Distinguishes legitimate non-Soter ROMs (Pixel, LineageOS, overseas SKUs -> UNAVAILABLE, 0% FP)
     * from deliberate SoterService freezing (DISABLED_USER via Hail/pm disable-user) or PMS hiding.
     */
    private fun inspectUnboundDowngrade(
        appCtx: Context,
        vintfSoterHal: String,
        svcSnap: SoterSvcSnapshot,
        reason: String,
        t0: Long,
    ): HoneyBadgerFinding {
        val pm = appCtx.packageManager
        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()
        val raw = JSONObject().apply {
            put("mode", "UNBOUND_AUDIT")
            put("bound", false)
            put("sdkImpl", "NONE")
            put("reason", reason)
            put("vintfSoterHal", vintfSoterHal)
            put("halUptimeSec", svcSnap.uptimeSec)
            put("halServices", svcSnap.toJsonArray())
            put("halAnyRunning", svcSnap.anyRunning)
            put("halMaxUpdCnt", svcSnap.maxUpdCnt)
        }
        collectBiometricCaps(appCtx, raw)

        // Check S10b restart storm even if service is currently unreachable
        val s10bStorm = svcSnap.maxUpdCnt >= 30 || (svcSnap.maxUpdCnt >= 10 && svcSnap.uptimeSec in 1L..900L)
        raw.put("s10bRestartStorm", s10bStorm)
        if (s10bStorm) {
            soft += "底层 SOTER HAL 服务异常高频重启 [S10b]: maxUpdCnt=${svcSnap.maxUpdCnt} (uptime=${svcSnap.uptimeSec}s)"
        }

        // 1. Query PackageManager including disabled & uninstalled-for-user-0 system packages
        val matchFlags = PackageManager.MATCH_DISABLED_COMPONENTS or PackageManager.MATCH_UNINSTALLED_PACKAGES
        val appInfo: ApplicationInfo? = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(PKG, PackageManager.ApplicationInfoFlags.of(matchFlags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(PKG, matchFlags)
            }
        }.getOrNull()

        val enabledSetting = runCatching { pm.getApplicationEnabledSetting(PKG) }.getOrDefault(-1)
        raw.put("s11PmFoundWithFlags", appInfo != null)
        raw.put("s11EnabledSetting", enabledSetting)
        if (appInfo != null) {
            val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isInstalled = (appInfo.flags and ApplicationInfo.FLAG_INSTALLED) != 0
            raw.put("s11IsSystem", isSys)
            raw.put("s11IsInstalled", isInstalled)
            raw.put("s11Enabled", appInfo.enabled)
            raw.put("s11SourceDir", appInfo.sourceDir.orEmpty())

            when {
                isSys && enabledSetting == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER -> {
                    hard += "系统生物认证密钥服务被用户/工具冻结 (DISABLED_USER) 构成降级规避 [S11a]: hal=${vintfSoterHal.ifEmpty { "none" }} halRunning=${svcSnap.anyRunning}"
                }
                isSys && (!appInfo.enabled || enabledSetting == PackageManager.COMPONENT_ENABLED_STATE_DISABLED) &&
                    svcSnap.anyRunning -> {
                    hard += "底层 SOTER HAL 正在运行但系统服务包被禁用 (state=$enabledSetting) [S11b]"
                }
                isSys && !isInstalled && svcSnap.anyRunning -> {
                    soft += "底层 SOTER HAL 正在运行但系统服务包已对当前用户卸载/隐藏 [S11c]"
                }
            }
        } else {
            // 2. PMS completely denied package: directly parse read-only system APK on disk (bypasses PMS!)
            var diskApkPath = ""
            for (cand in CANDIDATE_SYSTEM_APKS) {
                val f = File(cand)
                if (!f.exists() || !f.canRead()) continue
                val pkgInfo = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageArchiveInfo(cand, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageArchiveInfo(cand, 0)
                    }
                }.getOrNull()
                if (pkgInfo?.packageName == PKG) {
                    diskApkPath = cand
                    break
                }
            }
            raw.put("s11DiskApkPath", diskApkPath)
            if (diskApkPath.isNotEmpty()) {
                if (svcSnap.anyRunning) {
                    hard += "只读分区存在完整 SOTER 服务 APK 且底层 HAL 运行中，但包管理器完全隐藏该包 [S11d]: $diskApkPath"
                } else if (vintfSoterHal.isNotEmpty()) {
                    // Rely on VINTF HAL + read-only SoterService.apk directly (locale-independent so
                    // CN-ROM devices switched to English are not missed).
                    soft += "只读分区存在 SOTER 服务 APK 且 VINTF 已声明 ($vintfSoterHal)，但包管理器不可见 [S11d]: $diskApkPath"
                }
            }
        }

        val soterStatus = when {
            hard.isNotEmpty() || soft.any { it.contains("[S11") } -> "FROZEN_OR_HIDDEN"
            soft.isNotEmpty() -> "FORGED_OR_TAMPERED"
            else -> "UNSUPPORTED"
        }
        raw.put("soterStatus", soterStatus)
        val dur = (System.nanoTime() - t0) / 1000L
        val ev = "status=$soterStatus bound=false hal=${vintfSoterHal.ifEmpty { "none" }} halRun=${svcSnap.anyRunning}(upd=${svcSnap.maxUpdCnt}) | " +
            "S11(pmFound=${appInfo != null},enState=$enabledSetting,diskApk=${raw.optString("s11DiskApkPath","")})"

        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hard.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = soft.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
            else -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "当前设备未集成或未导出生物认证硬件密钥服务，跳过协议校验",
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
        }
    }

    /**
     * Joint cross-probe corroboration between KeyMint Attestation (A7/A8), SOTER (A11), VFS (C3),
     * and Tri-Process Scope Diff (D2).
     *
     * Pierces modern sus_path(/system_ext/app/SoterService/) + HMA-OSS hiding combos:
     * when A11 alone sees UNSUPPORTED yet C3/C5 proves a read-only system app directory
     * hiding/mount anomaly OR D2 proves tri-process view divergence on /system_ext/app or
     * SoterService.apk, A11 upgrades from UNAVAILABLE to Tier-1 DETECTED (FROZEN_OR_HIDDEN).
     */
    fun applyJointCorroboration(
        soterFinding: HoneyBadgerFinding,
        attTel: AttestationTelemetry,
        c3SoterDirAnom: Boolean,
        c5SoterMountAnom: Boolean,
        d2ExactSoterSplit: Boolean,
        piSoterInstalled: Boolean = false,
        d2GenericAppDirSplit: Boolean = false,
    ): HoneyBadgerFinding {
        val raw = runCatching { JSONObject(soterFinding.rawEvidence ?: "{}") }.getOrNull() ?: return soterFinding
        val origStatus = raw.optString("soterStatus", "UNKNOWN")
        val kmClaimsLockedGreen = attTel.deviceLocked == true &&
            attTel.verifiedBootState.equals("VERIFIED", ignoreCase = true)

        // Prevent false escalation on non-SOTER global devices (e.g., Pixel) that happen to trigger
        // generic C3/C5/D2 read-only app dir anomalies: require EITHER direct SOTER proof
        // (piSoterInstalled / d2ExactSoterSplit explicitly naming SoterService/soterserver) OR concrete
        // SOTER service evidence (VINTF/HAL/APK/prop) in rawEvidence before escalating UNSUPPORTED -> FROZEN_OR_HIDDEN.
        val vintfHal = raw.optString("vintfSoterHal", "").trim()
        val halServices = raw.optJSONArray("halServices")
        val hasHalPropEvidence = (halServices != null && halServices.length() > 0) ||
            raw.optBoolean("halAnyRunning", false) ||
            raw.optInt("halMaxUpdCnt", 0) > 0
        val hasPmOrDiskApkEvidence = raw.optBoolean("s11PmFoundWithFlags", false) ||
            raw.optString("s11DiskApkPath", "").isNotBlank() ||
            raw.optString("s11SourceDir", "").isNotBlank()
        val soterServiceEvidencePresent = vintfHal.isNotEmpty() || hasHalPropEvidence || hasPmOrDiskApkEvidence

        val directSoterBypass = piSoterInstalled || d2ExactSoterSplit
        val vfsWithSoterEvidence = (c3SoterDirAnom || c5SoterMountAnom || d2GenericAppDirSplit) &&
            soterServiceEvidencePresent
        val jointSusPathBypass = origStatus == "UNSUPPORTED" && (directSoterBypass || vfsWithSoterEvidence)
        val effectiveStatus = if (jointSusPathBypass) "FROZEN_OR_HIDDEN" else origStatus
        val jointSplit = kmClaimsLockedGreen && (effectiveStatus == "KEY_OR_TA_DAMAGED" || effectiveStatus == "FROZEN_OR_HIDDEN")

        raw.put("soterStatus", effectiveStatus)
        raw.put("jointKeyMintClass", attTel.bootStateClass)
        raw.put("jointKeyMintLocked", attTel.deviceLocked ?: false)
        raw.put("jointKeyMintVsSoterSplit", jointSplit)
        raw.put("jointC3SoterDirAnom", c3SoterDirAnom)
        raw.put("jointC5SoterMountAnom", c5SoterMountAnom)
        raw.put("jointD2SoterScopeSplit", d2ExactSoterSplit || d2GenericAppDirSplit)
        raw.put("jointD2ExactSoterSplit", d2ExactSoterSplit)
        raw.put("jointD2GenericAppDirSplit", d2GenericAppDirSplit)
        raw.put("jointPiSoterInstalled", piSoterInstalled)
        raw.put("jointSoterServiceEvidence", soterServiceEvidencePresent)
        raw.put("jointSusPathSoterBypass", jointSusPathBypass)

        if (jointSusPathBypass) {
            val reasons = buildList {
                if (c3SoterDirAnom && soterServiceEvidencePresent) add("C3 只读系统 app 目录存在物理隐藏空洞")
                if (c5SoterMountAnom && soterServiceEvidencePresent) add("C5 系统 app 或 SOTER 路径存在异常遮蔽挂载")
                if (d2ExactSoterSplit) add("D2 三进程对 SoterService 路径视野分裂")
                if (d2GenericAppDirSplit && soterServiceEvidencePresent) add("D2 三进程对只读系统 app 目录视野分裂且存在 SOTER 证据")
                if (piSoterInstalled) add("B16 安装会话证实 SoterService 已安装但常规包查询不可见")
            }.joinToString(" + ")
            val msg = "生物认证硬件密钥服务被隐藏伪装为未集成 [联合校验 C3/C5/D2/B16↔A11]: $reasons" +
                if (jointSplit) " | KeyMint 声明已锁 (${attTel.bootStateClass}) 与 SOTER 隐藏矛盾" else ""
            return soterFinding.copy(
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = msg,
                evidence = soterFinding.evidence + " | JOINT_BYPASS(c3=$c3SoterDirAnom,c5=$c5SoterMountAnom,d2Exact=$d2ExactSoterSplit,d2Gen=$d2GenericAppDirSplit,pi=$piSoterInstalled,ev=$soterServiceEvidencePresent)",
                rawEvidence = raw.toString(),
            )
        }

        val extraNote = when {
            jointSplit && effectiveStatus == "KEY_OR_TA_DAMAGED" ->
                " | [联合校验] KeyMint 声明启动态已锁 (${attTel.bootStateClass}) 但硬件 SOTER TA/ATTK 失效，存在跨 TEE 信任根分裂"
            jointSplit && effectiveStatus == "FROZEN_OR_HIDDEN" ->
                " | [联合校验] KeyMint 声明启动态已锁 (${attTel.bootStateClass}) 但系统 SOTER 服务被冻结/隐藏"
            else -> ""
        }
        return soterFinding.copy(
            summary = soterFinding.summary + extraNote,
            evidence = soterFinding.evidence + if (jointSplit) " | JOINT(kmLocked_vs_$effectiveStatus)" else "",
            rawEvidence = raw.toString(),
        )
    }

    private sealed class TxResult {
        data class Reply(val parcel: Parcel) : TxResult()
        data object ReturnedFalse : TxResult()
        data class Threw(val t: Throwable) : TxResult()
    }

    private data class ExportResult(
        val excCode: Int,
        val present: Int,
        val resultCode: Int,
        val data: ByteArray,
    )

    private fun rawTx(binder: IBinder, code: Int, fill: (Parcel) -> Unit = {}): TxResult {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(DESC)
            fill(data)
            val ok = binder.transact(code, data, reply, 0)
            if (ok) {
                reply.setDataPosition(0)
                TxResult.Reply(reply)
            } else {
                reply.recycle()
                TxResult.ReturnedFalse
            }
        } catch (t: Throwable) {
            reply.recycle()
            TxResult.Threw(t)
        } finally {
            data.recycle()
        }
    }

    private fun readExportAndRecycle(res: TxResult): ExportResult? {
        val p = (res as? TxResult.Reply)?.parcel ?: return null
        return try {
            val exc = p.readInt()
            if (exc != 0) return ExportResult(exc, 0, -999, ByteArray(0))
            val present = p.readInt()
            if (present == 0) return ExportResult(0, 0, -998, ByteArray(0))
            val rc = p.readInt()
            val bytes = p.createByteArray() ?: ByteArray(0)
            if (p.dataAvail() >= 4) p.readInt() // exportDataLength
            ExportResult(0, present, rc, bytes)
        } catch (_: Throwable) {
            null
        } finally {
            p.recycle()
        }
    }

    private fun readIntAndRecycle(res: TxResult): Pair<Int, Int>? {
        val p = (res as? TxResult.Reply)?.parcel ?: return null
        return try {
            val exc = p.readInt()
            val v = if (exc == 0 && p.dataAvail() >= 4) p.readInt() else -999
            exc to v
        } catch (_: Throwable) {
            null
        } finally {
            p.recycle()
        }
    }

    internal fun splitSoterBlob(blob: ByteArray): Pair<ByteArray, ByteArray>? {
        if (blob.size < 5) return null
        val n = (blob[0].toInt() and 0xff) or
            ((blob[1].toInt() and 0xff) shl 8) or
            ((blob[2].toInt() and 0xff) shl 16) or
            ((blob[3].toInt() and 0xff) shl 24)
        if (n <= 0 || n > blob.size - 5) return null
        return blob.copyOfRange(4, 4 + n) to blob.copyOfRange(4 + n, blob.size)
    }

    private fun parseRsaSpkiModExp(spkiDer: ByteArray): Pair<BigInteger, BigInteger>? {
        return runCatching {
            val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(spkiDer)) as RSAPublicKey
            pub.modulus to pub.publicExponent
        }.getOrNull()
    }

    private fun decodePubKeyToModExp(rawPub: String): Pair<BigInteger, BigInteger>? {
        val cleaned = rawPub
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\/", "/")
            .replace("\\n", "")
            .replace("\r", "")
            .replace("\n", "")
            .trim()
        if (cleaned.isEmpty()) return null
        val der = runCatching { Base64.decode(cleaned, Base64.DEFAULT) }.getOrNull() ?: return null
        return parseRsaSpkiModExp(der)
    }

    private fun mgf1Sha256(seed: ByteArray, len: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var c = 0
        while (out.size() < len) {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(seed)
            md.update(
                byteArrayOf(
                    (c ushr 24).toByte(),
                    (c ushr 16).toByte(),
                    (c ushr 8).toByte(),
                    c.toByte(),
                ),
            )
            out.write(md.digest())
            c++
        }
        return out.toByteArray().copyOf(len)
    }

    /**
     * Pure BigInteger RSASSA-PSS / SHA-256 / MGF1-SHA256 verification with salt-length recovery.
     * Immune to hooked JCA Signature providers. Returns recovered salt length (>= 0) or -1 on failure.
     */
    internal fun pssVerifySha256(n: BigInteger, e: BigInteger, msg: ByteArray, sig: ByteArray): Int {
        if (sig.isEmpty()) return -1
        val modBits = n.bitLength()
        if (modBits < 512) return -1
        val emBits = modBits - 1
        val emLen = (emBits + 7) / 8
        val s = BigInteger(1, sig)
        if (s >= n) return -1
        val m = s.modPow(e, n)
        if (m.bitLength() > emBits) return -1
        val rawEm = m.toByteArray()
        val em = if (rawEm.size > emLen) {
            rawEm.copyOfRange(rawEm.size - emLen, rawEm.size)
        } else {
            ByteArray(emLen - rawEm.size) + rawEm
        }
        if (emLen < 35 || em[emLen - 1] != 0xbc.toByte()) return -1
        val h = em.copyOfRange(emLen - 33, emLen - 1)
        val db = em.copyOfRange(0, emLen - 33)
        val mask = mgf1Sha256(h, db.size)
        for (i in db.indices) {
            db[i] = (db[i].toInt() xor mask[i].toInt()).toByte()
        }
        val topMask = 0xff ushr (8 * emLen - emBits)
        db[0] = (db[0].toInt() and topMask).toByte()
        val sep = db.indexOfFirst { it.toInt() != 0 }
        if (sep < 0 || db[sep].toInt() != 1) return -1
        val salt = db.copyOfRange(sep + 1, db.size)
        val md = MessageDigest.getInstance("SHA-256")
        val mHash = md.digest(msg)
        md.reset()
        md.update(ByteArray(8))
        md.update(mHash)
        md.update(salt)
        return if (md.digest().contentEquals(h)) salt.size else -1
    }

    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

    /**
     * Normalizes raw getDeviceId() bytes across OEM SOTER HAL conventions:
     * - Trustonic Kinibi (e.g. MediaTek RMX5060): 33B ASCII hex string + trailing NUL ('09000000...\0').
     * - Qualcomm QSEE: 16B raw binary bytes (converted to 32-char lowercase hex).
     */
    internal fun decodeDeviceIdNormalized(data: ByteArray): String {
        if (data.isEmpty()) return ""
        var end = data.size
        while (end > 0 && data[end - 1] == 0.toByte()) end--
        if (end >= 16) {
            var allHexAscii = true
            for (i in 0 until end) {
                val b = data[i].toInt() and 0xff
                val isHex = (b in '0'.code..'9'.code) ||
                    (b in 'a'.code..'f'.code) ||
                    (b in 'A'.code..'F'.code)
                if (!isHex) {
                    allHexAscii = false
                    break
                }
            }
            if (allHexAscii) {
                return String(data, 0, end, Charsets.US_ASCII).lowercase(Locale.US)
            }
        }
        return data.toHexLower()
    }

    private fun hexToBytesOrNull(hex: String): ByteArray? {
        if (hex.isEmpty() || (hex.length and 1) != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    /** Compares getDeviceId() bytes (raw hex or ASCII+NUL) against ASK/AuthKey cpu_id. */
    internal fun deviceIdMatchesCpuId(rawHex: String, normId: String, cpuId: String): Boolean {
        val c = cpuId.trim()
        if (c.isEmpty()) return true
        val cNo0x = c.removePrefix("0x").removePrefix("0X")
        val nNo0x = normId.trim().removePrefix("0x").removePrefix("0X")
        if (rawHex.equals(c, ignoreCase = true) || normId.equals(c, ignoreCase = true) ||
            nNo0x.equals(cNo0x, ignoreCase = true)
        ) {
            return true
        }
        val bytes = hexToBytesOrNull(rawHex) ?: return false
        var end = bytes.size
        while (end > 0 && bytes[end - 1] == 0.toByte()) end--
        if (end == 0) return false
        for (i in 0 until end) {
            val b = bytes[i].toInt() and 0xff
            if (b !in 0x21..0x7e) return false
        }
        val ascii = String(bytes, 0, end, Charsets.US_ASCII).trim()
        return ascii.equals(c, ignoreCase = true) ||
            ascii.removePrefix("0x").removePrefix("0X").equals(cNo0x, ignoreCase = true)
    }

    /** Helper invoked inside ProbeIsolatedService (u:r:isolated_app) for S4 cross-UID getDeviceId check. */
    fun queryDeviceIdFromCurrentProcess(soterBinder: IBinder): JSONObject {
        val j = JSONObject().put("uid", Process.myUid())
        val res = rawTx(soterBinder, GET_DEVICE_ID)
        when (res) {
            is TxResult.ReturnedFalse -> j.put("ok", false).put("err", "returned_false")
            is TxResult.Threw -> j.put("ok", false).put("err", "${res.t.javaClass.simpleName}:${res.t.message}")
            is TxResult.Reply -> {
                val exp = readExportAndRecycle(res)
                if (exp == null) {
                    j.put("ok", false).put("err", "parse_null")
                } else {
                    val isEmptyRedacted = (exp.excCode == 0 && exp.present != 0 && exp.resultCode == 0 && exp.data.isEmpty())
                    j.put("ok", exp.excCode == 0 && exp.present != 0 && exp.resultCode == 0 && exp.data.isNotEmpty())
                    if (isEmptyRedacted) j.put("redacted", true)
                    j.put("exc", exp.excCode)
                    j.put("rc", exp.resultCode)
                    j.put("len", exp.data.size)
                    j.put("hex", exp.data.toHexLower())
                    j.put("norm", decodeDeviceIdNormalized(exp.data))
                }
            }
        }
        return j
    }

    private fun queryIsolatedDeviceId(context: Context, soterBinder: IBinder): JSONObject {
        val appCtx = context.applicationContext
        val isoRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                isoRef.set(service)
                latch.countDown()
            }
            override fun onServiceDisconnected(name: ComponentName?) = latch.countDown()
            override fun onBindingDied(name: ComponentName?) = latch.countDown()
            override fun onNullBinding(name: ComponentName?) = latch.countDown()
        }
        val bound = runCatching {
            appCtx.bindService(
                Intent(appCtx, ProbeIsolatedService::class.java),
                conn,
                Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT,
            )
        }.getOrDefault(false)
        if (!bound) {
            runCatching { appCtx.unbindService(conn) }
            return JSONObject().put("ok", false).put("err", "iso_bind_false")
        }
        return try {
            if (!latch.await(3, TimeUnit.SECONDS)) {
                JSONObject().put("ok", false).put("err", "iso_bind_timeout")
            } else {
                val iso = isoRef.get() ?: return JSONObject().put("ok", false).put("err", "iso_null")
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    data.writeStrongBinder(soterBinder)
                    iso.transact(TX_SOTER_ISO_DEVID, data, reply, 0)
                    reply.readException()
                    val s = reply.readString() ?: "{}"
                    runCatching { JSONObject(s) }.getOrElse { JSONObject().put("ok", false).put("err", "bad_json") }
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("err", "${t.javaClass.simpleName}:${t.message}")
                } finally {
                    data.recycle()
                    reply.recycle()
                }
            }
        } finally {
            runCatching { appCtx.unbindService(conn) }
        }
    }

    private val xmlCommentRegex = Regex("<!--[\\s\\S]*?-->")

    @Volatile
    private var cachedVintfSoterHal: String? = null

    internal fun matchVintfSoterHalFamilies(xmlTexts: List<String>): String {
        val families = linkedSetOf<String>()
        for (rawTxt in xmlTexts) {
            val txt = xmlCommentRegex.replace(rawTxt, "")
            if (txt.contains("vendor.qti.hardware.soter")) families.add("qti")
            if (txt.contains("vendor.trustonic.soter") || txt.contains("vendor.trustonic.hardware.soter")) {
                families.add("trustonic")
            }
            if (txt.contains("vendor.samsung.hardware.security.soter")) families.add("samsung")
            if (txt.contains("vendor.microtrust.hardware.soter")) families.add("microtrust")
            if (txt.contains("vendor.mediatek.hardware.soter")) families.add("mediatek")
            if (txt.contains("vendor.trustkernel.hardware.soter")) families.add("trustkernel")
            if (txt.contains("vendor.xiaomi.hardware.soterservice")) families.add("xiaomi")
            if (txt.contains("ISoter") || txt.contains(".soter")) families.add("other")
        }
        val priority = listOf("qti", "trustonic", "samsung", "microtrust", "mediatek", "trustkernel", "xiaomi", "other")
        return priority.firstOrNull { it in families }.orEmpty()
    }

    /**
     * Reads declared SOTER HAL vendor family from non-root readable VINTF manifests
     * using deterministic family priority (independent of File.listFiles() ordering).
     */
    private fun scanVintfSoterHal(): String {
        cachedVintfSoterHal?.let { return it }
        val dirs = listOf(
            File("/vendor/etc/vintf/manifest"),
            File("/odm/etc/vintf/manifest"),
            File("/vendor/etc/vintf"),
            File("/odm/etc/vintf"),
        )
        val xmlTexts = mutableListOf<String>()
        for (d in dirs) {
            val files = runCatching { d.listFiles() }.getOrNull() ?: continue
            for (f in files) {
                if (!f.isFile || !f.name.endsWith(".xml")) continue
                val rawTxt = runCatching { f.readText() }.getOrNull() ?: continue
                xmlTexts += rawTxt
            }
        }
        val found = matchVintfSoterHalFamilies(xmlTexts)
        cachedVintfSoterHal = found
        return found
    }

    private fun checkUidMatchesCaller(json: JSONObject, myUid: Int): Boolean {
        if (!json.has("uid")) return true
        val raw = json.opt("uid") ?: return true
        val parsed = when (raw) {
            is Number -> raw.toInt()
            is String -> raw.trim().toIntOrNull()
            else -> null
        } ?: return true
        return parsed == myUid || parsed == (myUid % 100000)
    }

    /**
     * Audits Huawei/Honor (CertSoterCore) or Pre-Treble (SoterCoreBeforeTreble) devices via
     * the integrated official Tencent/soter :soter-core SDK.
     */
    private fun runProviderSoterAudit(
        t0: Long,
        myUid: Int,
        vintfSoterHal: String,
        implName: String,
        isCertMode: Boolean,
    ): HoneyBadgerFinding {
        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()
        val raw = JSONObject().apply {
            put("mode", if (isCertMode) "CERT_PROVIDER" else "BEFORE_TREBLE_PROVIDER")
            put("sdkImpl", implName)
            put("sdkCoreType", SoterCore.getSoterCoreType())
            put("myUid", myUid)
            put("vintfSoterHal", vintfSoterHal)
        }
        val nativeSupport = runCatching { SoterCore.isNativeSupportSoter() }.getOrDefault(false)
        raw.put("sdkNativeSupport", nativeSupport)
        if (!nativeSupport) {
            return HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "生物认证硬件密钥 Provider 未启用原生支持，跳过协议校验",
                evidence = "sdkImpl=$implName nativeSupport=false",
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = raw.toString(),
            )
        }

        var createdAk = false
        try {
            val hasAsk0 = runCatching { SoterCore.hasAppGlobalSecureKey() }.getOrDefault(false)
            raw.put("hasAskInitial", if (hasAsk0) 1 else 0)
            var genAskErr = 0
            if (!hasAsk0) {
                val res = runCatching { SoterCore.generateAppGlobalSecureKey() }.getOrNull()
                genAskErr = res?.errCode ?: -999
                raw.put("genAskRc", genAskErr)
            }
            val askValid = runCatching { SoterCore.isAppGlobalSecureKeyValid() }.getOrDefault(false)
            val askModel = runCatching { SoterCore.getAppGlobalSecureKeyModel() }.getOrNull()
            raw.put("sdkAskValid", askValid)
            raw.put("askPresent", askModel != null)

            var s1Hit = false
            var s1Salt = -1
            var s5AskMismatch = false
            var s6ChainBad = false
            var askModExp: Pair<BigInteger, BigInteger>? = null
            var certCount = 0

            if (askModel != null) {
                raw.put("askUid", askModel.uid)
                raw.put("askCounter", askModel.counter)
                raw.put("askCpuId", askModel.cpu_id.orEmpty().take(48))
                val askRawJson = askModel.rawJson.orEmpty()
                val askSigB64 = askModel.signature.orEmpty()
                if (askModel.uid >= 0 && askModel.uid != myUid && askModel.uid != (myUid % 100000)) {
                    s5AskMismatch = true
                    hard += "ASK 导出记录调用者 UID 失配 [S5]: sdkUid=${askModel.uid} != caller=$myUid"
                }
                if (isCertMode) {
                    val j = runCatching { JSONObject(askRawJson) }.getOrNull()
                    val certsArr: JSONArray? = j?.optJSONArray("certs")
                    certCount = certsArr?.length() ?: 0
                    raw.put("sdkAskCertCount", certCount)
                    if (certsArr != null && certsArr.length() > 0) {
                        val leafPem = certsArr.optString(0, "")
                        val leafCert = runCatching {
                            CertificateFactory.getInstance("X.509")
                                .generateCertificate(ByteArrayInputStream(leafPem.toByteArray(Charsets.UTF_8))) as X509Certificate
                        }.getOrNull()
                        val rsaPub = leafCert?.publicKey as? RSAPublicKey
                        if (rsaPub != null) {
                            askModExp = rsaPub.modulus to rsaPub.publicExponent
                        }
                    }
                } else {
                    askModExp = decodePubKeyToModExp(askModel.pub_key_in_x509.orEmpty())
                    if (askRawJson.isNotEmpty() && askSigB64.isNotEmpty()) {
                        val askSig = runCatching { Base64.decode(askSigB64, Base64.DEFAULT) }.getOrNull()
                        val softRoot = parseRsaSpkiModExp(Base64.decode(KNOWN_SOFT_ROOT_SPKI_B64, Base64.DEFAULT))
                        if (askSig != null && softRoot != null) {
                            s1Salt = pssVerifySha256(
                                softRoot.first,
                                softRoot.second,
                                askRawJson.toByteArray(Charsets.UTF_8),
                                askSig,
                            )
                            if (s1Salt >= 20) {
                                s1Hit = true
                                hard += "ASK 签名命中已知公开软件参考根公钥 [S1] (RSASSA-PSS salt=$s1Salt)"
                            }
                        }
                    }
                }

                // [S6] AuthKey <- ASK chain verification via official SoterCore
                val genAk = runCatching { SoterCore.generateAuthKey(TEST_AUTH_ALIAS) }.getOrNull()
                val genAkRc = genAk?.errCode ?: -999
                raw.put("genAuthRc", genAkRc)
                if (genAk != null && genAk.isSuccess) {
                    createdAk = true
                    val akModel = runCatching { SoterCore.getAuthKeyModel(TEST_AUTH_ALIAS) }.getOrNull()
                    if (akModel != null) {
                        raw.put("authUid", akModel.uid)
                        raw.put("authCounter", akModel.counter)
                        if (akModel.uid >= 0 && akModel.uid != myUid && akModel.uid != (myUid % 100000)) {
                            hard += "AuthKey 导出记录调用者 UID 失配 [S5]: sdkUid=${akModel.uid} != caller=$myUid"
                        }
                        if (askModExp != null && !akModel.rawJson.isNullOrEmpty() && !akModel.signature.isNullOrEmpty()) {
                            val akSig = runCatching { Base64.decode(akModel.signature, Base64.DEFAULT) }.getOrNull()
                            if (akSig != null) {
                                val akJsonBytes = akModel.rawJson.toByteArray(Charsets.UTF_8)
                                val akObj = runCatching { JSONObject(akModel.rawJson) }.getOrNull()
                                val expSalt = akObj?.optInt("rsa_pss_saltlen", -1) ?: -1
                                val akSalt = pssVerifySha256(askModExp.first, askModExp.second, akJsonBytes, akSig)
                                raw.put("s6Salt", akSalt)
                                val saltOk = if (expSalt > 0) akSalt == expSalt else akSalt >= 20
                                if (!saltOk) {
                                    s6ChainBad = true
                                    hard += "AuthKey 无法通过所属 ASK 公钥 RSASSA-PSS 验签 [S6] (salt=$akSalt)"
                                }
                            }
                        }
                    }
                }
            } else {
                raw.put("s8TaUnavailable", true)
                soft += "生物认证硬件密钥 Provider 已声明支持但底层 TEE/ATTK 无法生成有效 ASK [S8]: impl=$implName genAskRc=$genAskErr valid=$askValid"
            }
            raw.put("s1Hit", s1Hit)
            raw.put("s1Salt", s1Salt)
            raw.put("s5AskMismatch", s5AskMismatch)
            raw.put("s6ChainBad", s6ChainBad)
            if (!raw.has("s8TaUnavailable")) raw.put("s8TaUnavailable", false)
        } finally {
            if (createdAk) {
                runCatching { SoterCore.removeAuthKey(TEST_AUTH_ALIAS, false) }
            }
        }

        val soterStatus = when {
            hard.isNotEmpty() -> "FORGED_OR_TAMPERED"
            raw.optBoolean("s8TaUnavailable", false) -> "KEY_OR_TA_DAMAGED"
            soft.isNotEmpty() -> "FORGED_OR_TAMPERED"
            else -> "HEALTHY"
        }
        raw.put("soterStatus", soterStatus)
        val dur = (System.nanoTime() - t0) / 1000L
        val ev = "status=$soterStatus sdk=$implName hal=${vintfSoterHal.ifEmpty { "none" }} | " +
            "S1(hit=${raw.optBoolean("s1Hit")},salt=${raw.optInt("s1Salt",-1)}) | " +
            "S6(bad=${raw.optBoolean("s6ChainBad")}) | " +
            "S8(taBad=${raw.optBoolean("s8TaUnavailable")},valid=${raw.optBoolean("sdkAskValid")})"
        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hard.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = soft.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
            else -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "生物认证硬件密钥 Provider ($implName) 签名根与密钥链校验通过",
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
        }
    }

    fun run(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        // Install NoOpSoterLogger on Release BEFORE loading SoterCore (prevents ASK/AuthKey JSON logcat leak!)
        ensureSoterLoggerConfigured()
        val appCtx = context.applicationContext
        val myUid = Process.myUid()
        val vintfSoterHal = scanVintfSoterHal()

        // 1. Official Tencent/soter Provider discovery (Huawei/Honor CertSoterCore & BeforeTreble)
        runCatching { SoterCore.tryToInitSoterBeforeTreble() }
        val preImpl = runCatching { SoterCore.getImpl() }.getOrNull()
        if (preImpl != null && preImpl !is SoterCoreTreble) {
            val isCert = preImpl is CertSoterCore
            return runProviderSoterAudit(t0, myUid, vintfSoterHal, preImpl.javaClass.simpleName, isCert)
        }

        // 2. Modern Treble ISoterService binding (Qualcomm / MediaTek / Samsung / etc.)
        val binderRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                binderRef.set(service)
                latch.countDown()
            }
            override fun onServiceDisconnected(name: ComponentName?) = latch.countDown()
            override fun onBindingDied(name: ComponentName?) = latch.countDown()
            override fun onNullBinding(name: ComponentName?) = latch.countDown()
        }

        val bindAttempt = runCatching {
            appCtx.bindService(
                Intent(DESC).setPackage(PKG),
                conn,
                Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT,
            )
        }.getOrDefault(false)

        if (!bindAttempt) {
            runCatching { appCtx.unbindService(conn) }
            val svcSnap = readSoterSvcProps()
            return inspectUnboundDowngrade(appCtx, vintfSoterHal, svcSnap, "bind_false", t0)
        }

        val boundOk = runCatching { latch.await(3, TimeUnit.SECONDS) }.getOrDefault(false)
        val svc = binderRef.get()
        if (!boundOk || svc == null) {
            runCatching { appCtx.unbindService(conn) }
            val svcSnap = readSoterSvcProps()
            return inspectUnboundDowngrade(appCtx, vintfSoterHal, svcSnap, "timeout_or_null", t0)
        }

        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()
        val svcBefore = readSoterSvcProps()
        val raw = JSONObject().apply {
            put("mode", "TREBLE_SDK_AND_RAW")
            put("bound", true)
            put("myUid", myUid)
            put("binderClass", svc.javaClass.name)
            put("localIfaceNull", svc.queryLocalInterface(DESC) == null)
            put("vintfSoterHal", vintfSoterHal)
            put("halUptimeSec", svcBefore.uptimeSec)
            put("halBefore", svcBefore.toJsonArray())
            put("halMaxUpdCnt", svcBefore.maxUpdCnt)
        }
        collectBiometricCaps(appCtx, raw)

        var createdTestAk = false
        try {
            // Sanity: local Binder impersonating remote service
            if (svc.queryLocalInterface(DESC) != null) {
                hard += "生物认证密钥服务返回进程内本地 Binder 对象而非远端代理"
            }

            // -----------------------------------------------------------------
            // [S7] Live-bound service <-> PackageManager <-> VFS lstat() closure
            // Since bindService() already succeeded, the service package and its APK path
            // MUST exist; PMS NameNotFound or lstat()==ENOENT proves selective hiding.
            // (SELinux denials return EACCES, never ENOENT, preserving strict 0% FP.)
            // -----------------------------------------------------------------
            var s7Hit = false
            var s7PkgVisible = false
            var s7SourceDir = ""
            var s7ApkErrno = -1
            var s7DirErrno = -1
            try {
                val appInfo = appCtx.packageManager.getApplicationInfo(PKG, 0)
                s7PkgVisible = true
                s7SourceDir = appInfo.sourceDir.orEmpty()
                if (s7SourceDir.isNotEmpty()) {
                    s7ApkErrno = try {
                        Os.lstat(s7SourceDir)
                        0
                    } catch (e: ErrnoException) {
                        e.errno
                    }
                    val parentDir = File(s7SourceDir).parent.orEmpty()
                    if (parentDir.isNotEmpty()) {
                        s7DirErrno = try {
                            Os.lstat(parentDir)
                            0
                        } catch (e: ErrnoException) {
                            e.errno
                        }
                    }
                    if (s7ApkErrno == OsConstants.ENOENT || s7DirErrno == OsConstants.ENOENT) {
                        s7Hit = true
                        hard += "已绑定存活生物认证服务底层路径返回 ENOENT [S7]: apkErr=$s7ApkErrno dirErr=$s7DirErrno path=$s7SourceDir"
                    }
                }
            } catch (_: PackageManager.NameNotFoundException) {
                s7PkgVisible = false
                s7Hit = true
                hard += "已绑定存活生物认证服务但包管理器查询不可见 [S7]: getApplicationInfo($PKG) 抛出 NameNotFoundException"
            } catch (_: Throwable) {
                // Ignore unexpected IPC/binder errors without flagging
            }
            raw.put("s7Hit", s7Hit)
            raw.put("s7PkgVisible", s7PkgVisible)
            raw.put("s7SourceDir", s7SourceDir)
            raw.put("s7ApkErrno", s7ApkErrno)
            raw.put("s7DirErrno", s7DirErrno)

            // Version telemetry
            val verPair = readIntAndRecycle(rawTx(svc, GET_VERSION))
            raw.put("svcVersion", verPair?.second ?: -1)

            // -----------------------------------------------------------------
            // [S3a] Truncated-argument raw BAD_VALUE status oracle (zero side effects)
            // -----------------------------------------------------------------
            fun classifyTrunc(res: TxResult): Pair<Boolean, String> = when (res) {
                is TxResult.Threw -> {
                    val isRawBadVal = (res.t is IllegalArgumentException && res.t.message == null)
                    isRawBadVal to "threw:${res.t.javaClass.simpleName}(msg=${res.t.message})"
                }
                is TxResult.ReturnedFalse -> false to "returned_false"
                is TxResult.Reply -> {
                    val info = try {
                        val exc = res.parcel.readInt()
                        val v = if (exc == 0 && res.parcel.dataAvail() >= 4) res.parcel.readInt() else -999
                        "reply(exc=$exc,v=$v)"
                    } catch (e: Throwable) {
                        "reply_err(${e.javaClass.simpleName})"
                    } finally {
                        res.parcel.recycle()
                    }
                    false to info
                }
            }
            val (s3aHit1, s3aDesc1) = classifyTrunc(rawTx(svc, HAS_ASK))
            val (s3aHit2, s3aDesc2) = classifyTrunc(rawTx(svc, GET_AUTH) { it.writeInt(myUid) })
            val s3aHit = s3aHit1 || s3aHit2
            raw.put("s3aHasAsk", s3aDesc1)
            raw.put("s3aGetAuth", s3aDesc2)
            raw.put("s3aHit", s3aHit)
            if (s3aHit) {
                hard += "截断参数触发裸事务异常状态 [S3a]: hasAsk=$s3aDesc1 getAuth=$s3aDesc2"
            }

            // -----------------------------------------------------------------
            // [S1] Known software reference root signature + [S5] caller UID echo
            // -----------------------------------------------------------------
            val hasAsk0 = readIntAndRecycle(rawTx(svc, HAS_ASK) { it.writeInt(myUid) })
            raw.put("hasAskInitial", hasAsk0?.second ?: -1)
            var genAskRc = 0
            if (hasAsk0 == null || hasAsk0.first != 0 || hasAsk0.second == 0) {
                val genAsk = readIntAndRecycle(rawTx(svc, GEN_ASK) { it.writeInt(myUid) })
                genAskRc = genAsk?.second ?: -999
                raw.put("genAskRc", genAskRc)
            }

            val askExp = readExportAndRecycle(rawTx(svc, GET_ASK) { it.writeInt(myUid) })
            val askRc = askExp?.resultCode ?: -999
            val askLen = askExp?.data?.size ?: 0
            var rawAskCpuId = ""
            var askModExp: Pair<BigInteger, BigInteger>? = null
            var s1Hit = false
            var s1Salt = -1
            var s5AskMismatch = false
            raw.put("askRc", askRc)
            raw.put("askLen", askLen)
            if (askExp != null && askExp.excCode == 0 && askExp.resultCode == 0 && askExp.data.isNotEmpty()) {
                val split = splitSoterBlob(askExp.data)
                if (split != null) {
                    val (askJsonBytes, askSig) = split
                    val askJsonStr = String(askJsonBytes, Charsets.UTF_8)
                    val askObj = runCatching { JSONObject(askJsonStr) }.getOrNull()
                    raw.put("askSigLen", askSig.size)
                    if (askObj != null) {
                        rawAskCpuId = askObj.optString("cpu_id", "")
                        raw.put("askUid", askObj.opt("uid")?.toString().orEmpty())
                        raw.put("askCounter", askObj.optLong("counter", -1L))
                        raw.put("askCpuId", rawAskCpuId.take(48))
                        raw.put("askPubIsPem", askObj.optString("pub_key", "").contains("BEGIN PUBLIC KEY"))
                        askModExp = decodePubKeyToModExp(askObj.optString("pub_key", ""))
                        if (!checkUidMatchesCaller(askObj, myUid)) {
                            s5AskMismatch = true
                            hard += "ASK 导出记录调用者 UID 失配 [S5]: jsonUid=${askObj.opt("uid")} != caller=$myUid"
                        }
                    }
                    analyzeBlobAbuse("Ask", askObj, askSig, hard, soft, raw)
                    val softRootDer = Base64.decode(KNOWN_SOFT_ROOT_SPKI_B64, Base64.DEFAULT)
                    val softRoot = parseRsaSpkiModExp(softRootDer)
                    if (softRoot != null) {
                        s1Salt = pssVerifySha256(softRoot.first, softRoot.second, askJsonBytes, askSig)
                        if (s1Salt >= 20) {
                            s1Hit = true
                            hard += "ASK 签名命中已知公开软件参考根公钥 [S1] (RSASSA-PSS salt=$s1Salt)"
                        }
                    }
                }
            }
            raw.put("s1Hit", s1Hit)
            raw.put("s1Salt", s1Salt)
            raw.put("s5AskMismatch", s5AskMismatch)

            // -----------------------------------------------------------------
            // [S3b] Trailing-argument divergence + [S2] Sign without biometric + [S6] AuthKey<-ASK
            // -----------------------------------------------------------------
            val genAk = readIntAndRecycle(rawTx(svc, GEN_AUTH) {
                it.writeInt(myUid)
                it.writeString(TEST_AUTH_ALIAS)
            })
            val genAkRc = genAk?.second ?: -999
            raw.put("genAuthRc", genAkRc)

            var s3bHit = false
            var s2Hit = false
            var s2UnauthZeroFid = false
            var s2UnauthCachedFid = false
            var s2Class = "NOT_RUN"
            var s6ChainBad = false
            var s2InitRc = -999
            var s2Session = -1L
            var s2FinishRc = -999
            var s2FinishLen = 0
            var s2Fid = ""
            var s2TeeName = ""
            var s2TeeVer = ""
            var s2FpName = ""
            var s2ChallengeMatch: Boolean? = null
            var s2SigSalt = -2
            var rawAuthCpuId = ""
            var authModExp: Pair<BigInteger, BigInteger>? = null
            if (genAk != null && genAk.first == 0 && genAkRc == 0) {
                createdTestAk = true

                // [S6] Verify AuthKey blob under ASK pub_key
                val akExp = readExportAndRecycle(rawTx(svc, GET_AUTH) {
                    it.writeInt(myUid)
                    it.writeString(TEST_AUTH_ALIAS)
                })
                raw.put("authKeyRc", akExp?.resultCode ?: -999)
                raw.put("authKeyLen", akExp?.data?.size ?: 0)
                if (akExp != null && akExp.excCode == 0 && akExp.resultCode == 0 && akExp.data.isNotEmpty()) {
                    val splitAk = splitSoterBlob(akExp.data)
                    if (splitAk != null) {
                        val (akJsonBytes, akSig) = splitAk
                        val akObj = runCatching { JSONObject(String(akJsonBytes, Charsets.UTF_8)) }.getOrNull()
                        if (akObj != null) {
                            rawAuthCpuId = akObj.optString("cpu_id", "")
                            raw.put("authUid", akObj.opt("uid")?.toString().orEmpty())
                            raw.put("authCounter", akObj.optLong("counter", -1L))
                            raw.put("authCpuId", rawAuthCpuId.take(48))
                            authModExp = decodePubKeyToModExp(akObj.optString("pub_key", ""))
                            if (!checkUidMatchesCaller(akObj, myUid)) {
                                hard += "AuthKey 导出记录调用者 UID 失配 [S5]: jsonUid=${akObj.opt("uid")} != caller=$myUid"
                            }
                        }
                        analyzeBlobAbuse("Auth", akObj, akSig, hard, soft, raw)
                        if (askModExp != null) {
                            val expectedSalt = akObj?.optInt("rsa_pss_saltlen", -1) ?: -1
                            val akSalt = pssVerifySha256(askModExp.first, askModExp.second, akJsonBytes, akSig)
                            raw.put("s6Salt", akSalt)
                            val saltOk = if (expectedSalt > 0) akSalt == expectedSalt else akSalt >= 20
                            if (!saltOk) {
                                s6ChainBad = true
                                hard += "AuthKey 无法通过所属 ASK 公钥 RSASSA-PSS 验签 [S6] (salt=$akSalt)"
                            }
                        }
                    }
                }

                // [S3b] Trailing real alias after absent alias: native Java stub reads ONLY first alias (-6)
                val trailExp = readExportAndRecycle(rawTx(svc, GET_AUTH) {
                    it.writeInt(myUid)
                    it.writeString(ABSENT_AUTH_ALIAS)
                    it.writeString(TEST_AUTH_ALIAS)
                })
                raw.put("s3bTrailRc", trailExp?.resultCode ?: -999)
                raw.put("s3bTrailLen", trailExp?.data?.size ?: 0)
                if (trailExp != null && trailExp.excCode == 0 && trailExp.resultCode == 0 && trailExp.data.isNotEmpty()) {
                    s3bHit = true
                    hard += "服务边界尾随参数解析分叉 [S3b]: 缺席别名+尾随真别名返回 rc=0 (len=${trailExp.data.size})"
                }

                // [S2] initSigh -> immediate finishSign WITHOUT showing BiometricPrompt
                // Protocol-aware classification:
                // - Stock QTI QSEE rejects unauthenticated finishSign with rc=-26.
                // - Stock Trustonic Kinibi (e.g. MediaTek Kinibi-FFA-A-600a) legitimately signs a receipt
                //   with zero sentinel fid="0" (relying party server rejects fid==0), whereas software
                //   forgers emit empty fid="" with hardcoded tee_n="QSEE" or fabricate non-zero fid.
                val s2Challenge = "hb-" + System.nanoTime()
                val initRes = rawTx(svc, INIT_SIGN) {
                    it.writeInt(myUid)
                    it.writeString(TEST_AUTH_ALIAS)
                    it.writeString(s2Challenge)
                }
                var initRc = -999
                var session = -1L
                if (initRes is TxResult.Reply) {
                    try {
                        val exc = initRes.parcel.readInt()
                        if (exc == 0 && initRes.parcel.readInt() != 0) {
                            session = initRes.parcel.readLong()
                            initRc = initRes.parcel.readInt()
                        }
                    } catch (_: Throwable) {
                    } finally {
                        initRes.parcel.recycle()
                    }
                }
                s2InitRc = initRc
                s2Session = session
                raw.put("s2InitRc", initRc)
                raw.put("s2Session", session)
                if (initRc == 0) {
                    val finExp = readExportAndRecycle(rawTx(svc, FINISH_SIGN) { it.writeLong(session) })
                    s2FinishRc = finExp?.resultCode ?: -999
                    s2FinishLen = finExp?.data?.size ?: 0
                    if (finExp != null && finExp.excCode == 0 && s2FinishRc == 0 && s2FinishLen > 0) {
                        val sp = splitSoterBlob(finExp.data)
                        val sj = sp?.let { runCatching { JSONObject(String(it.first, Charsets.UTF_8)) }.getOrNull() }
                        if (sp == null || sj == null) {
                            s2Class = "MALFORMED_BLOB"
                            s2Hit = true
                            hard += "未认证硬件签名回执格式损坏 [S2] (rc=0, len=$s2FinishLen)"
                        } else {
                            val (finJsonBytes, finSig) = sp
                            s2Fid = sj.optString("fid", "")
                            s2TeeName = sj.optString("tee_n", "")
                            s2TeeVer = sj.optString("tee_v", "")
                            s2FpName = sj.optString("fp_n", "")
                            s2ChallengeMatch = (sj.optString("raw", "") == s2Challenge)
                            val s2UidOk = checkUidMatchesCaller(sj, myUid)
                            val s2ExpSalt = sj.optInt("rsa_pss_saltlen", -1)
                            s2SigSalt = if (authModExp != null) {
                                pssVerifySha256(authModExp.first, authModExp.second, finJsonBytes, finSig)
                            } else {
                                -2
                            }
                            val s2SigOk = if (authModExp == null) {
                                true
                            } else if (s2ExpSalt > 0) {
                                s2SigSalt == s2ExpSalt
                            } else {
                                s2SigSalt >= 20
                            }

                            val fidTrim = s2Fid.trim()
                            val isZeroSentinel = fidTrim == "0" ||
                                fidTrim.equals("0x0", ignoreCase = true) ||
                                fidTrim == "-1"
                            val isEmptyFid = fidTrim.isEmpty()
                            val isNonZeroFid = !isEmptyFid && !isZeroSentinel
                            val isNumericFid = fidTrim.toLongOrNull() != null ||
                                fidTrim.toULongOrNull() != null ||
                                (fidTrim.startsWith("0x", ignoreCase = true) &&
                                    fidTrim.substring(2).toULongOrNull(16) != null)
                            val teeTrim = s2TeeName.trim()
                            val isQseeLabel = teeTrim.equals("QSEE", ignoreCase = true) ||
                                teeTrim.equals("QTEE", ignoreCase = true) ||
                                teeTrim.contains("qualcomm", ignoreCase = true)
                            val isStubTeeLabel = teeTrim.lowercase(Locale.US) in
                                setOf("fake", "test", "mock", "software", "stub", "fingerprint")
                            val isStubFpLabel = s2FpName.trim().equals("fingerprint", ignoreCase = true)
                            val socMfr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MANUFACTURER else ""
                            val isQtiPlatform = vintfSoterHal == "qti" ||
                                (vintfSoterHal.isEmpty() &&
                                    (socMfr.equals("QTI", ignoreCase = true) || socMfr.contains("Qualcomm", ignoreCase = true)))
                            val isNonQtiPlatform = vintfSoterHal.isNotEmpty() && vintfSoterHal != "qti"

                            when {
                                s2ChallengeMatch == false || !s2UidOk || !s2SigOk -> {
                                    s2Class = "SIG_OR_CHALLENGE_INVALID"
                                    s2Hit = true
                                    hard += "未认证硬件签名回执校验失败 [S2] (rawMatch=$s2ChallengeMatch, uidOk=$s2UidOk, sigSalt=$s2SigSalt)"
                                }
                                (isQseeLabel && isNonQtiPlatform) ||
                                    (isQtiPlatform && teeTrim.isNotEmpty() && !isQseeLabel) -> {
                                    s2Class = "TEE_HAL_MISMATCH"
                                    s2Hit = true
                                    hard += "未认证签名声明 tee_n='$s2TeeName' 与设备 VINTF HAL ('$vintfSoterHal') 矛盾 [S2] (fid='$s2Fid')"
                                }
                                isEmptyFid && (isQseeLabel || teeTrim.isEmpty() || isQtiPlatform) -> {
                                    s2Class = "UNAUTH_EMPTY_FID_QSEE"
                                    s2Hit = true
                                    hard += "未触发任何生物认证即以空指纹标识完成硬件密钥签名 [S2] (rc=0, len=$s2FinishLen, fid='', tee='$s2TeeName')"
                                }
                                isNonZeroFid && (isQseeLabel || isQtiPlatform) -> {
                                    s2Class = "UNAUTH_NONZERO_FID_QTI"
                                    s2Hit = true
                                    hard += "高通 TEE 未触发任何生物认证却签发非零指纹标识 [S2] (rc=0, len=$s2FinishLen, fid='$s2Fid', tee='$s2TeeName')"
                                }
                                isEmptyFid -> {
                                    s2Class = "UNAUTH_EMPTY_FID_NON_QTI"
                                    soft += "非高通 TEE 未认证完成签名且 fid 为空 [S2] (rc=0, len=$s2FinishLen, tee='$s2TeeName', hal='$vintfSoterHal')"
                                }
                                isZeroSentinel -> {
                                    // Valid AuthKey-signed receipt with explicit zero sentinel fid ("0")
                                    // and consistent challenge/UID/HAL (e.g. stock Trustonic Kinibi TA).
                                    s2Class = "STOCK_UNAUTH_ZERO_FID"
                                    s2UnauthZeroFid = true
                                }
                                isNonZeroFid && teeTrim.isNotEmpty() && !isStubTeeLabel && !isStubFpLabel && isNumericFid -> {
                                    // Valid AuthKey-signed receipt from a non-QTI vendor TEE returning its
                                    // cached hardware fid (e.g. stock Microtrust ut_TEE + Goodix on MediaTek).
                                    s2Class = "STOCK_UNAUTH_CACHED_FID"
                                    s2UnauthCachedFid = true
                                }
                                else -> {
                                    s2Class = "UNAUTH_NONZERO_FID"
                                    s2Hit = true
                                    hard += "未触发任何生物认证却签发异常非零指纹标识 [S2] (rc=0, len=$s2FinishLen, fid='$s2Fid', tee='$s2TeeName', fp='$s2FpName')"
                                }
                            }
                        }
                    } else {
                        s2Class = "REJECTED_RC_$s2FinishRc"
                    }
                }
            }
            raw.put("s3bHit", s3bHit)
            raw.put("s2Hit", s2Hit)
            raw.put("s2Class", s2Class)
            raw.put("s2UnauthZeroFid", s2UnauthZeroFid)
            raw.put("s2UnauthCachedFid", s2UnauthCachedFid)
            raw.put("s2FinishRc", s2FinishRc)
            raw.put("s2FinishLen", s2FinishLen)
            raw.put("s2Fid", s2Fid)
            raw.put("s2TeeName", s2TeeName)
            raw.put("s2TeeVer", s2TeeVer)
            raw.put("s2FpName", s2FpName)
            raw.put("s2ChallengeMatch", s2ChallengeMatch ?: "n/a")
            raw.put("s2SigSalt", s2SigSalt)
            raw.put("s6ChainBad", s6ChainBad)

            // -----------------------------------------------------------------
            // [S4] Cross-UID getDeviceId() (code 11) divergence: main UID vs isolated UID
            // -----------------------------------------------------------------
            val mainDev = queryDeviceIdFromCurrentProcess(svc)
            val isoDev = queryIsolatedDeviceId(appCtx, svc)
            raw.put("s4Main", mainDev)
            raw.put("s4Iso", isoDev)
            val mainDevOk = mainDev.optBoolean("ok", false)
            val isoDevOk = isoDev.optBoolean("ok", false)
            val mainHex = mainDev.optString("hex", "")
            val isoHex = isoDev.optString("hex", "")
            val mainNorm = mainDev.optString("norm", mainHex)
            val isoNorm = isoDev.optString("norm", isoHex)
            val s4Hit = mainDevOk && isoDevOk && mainHex.isNotEmpty() && isoHex.isNotEmpty() &&
                mainHex != isoHex && !mainNorm.equals(isoNorm, ignoreCase = true)
            val s4CpuIdMismatch = (rawAskCpuId.isNotEmpty() && rawAuthCpuId.isNotEmpty() &&
                !rawAskCpuId.equals(rawAuthCpuId, ignoreCase = true)) ||
                (rawAskCpuId.isNotEmpty() && mainDevOk && mainHex.isNotEmpty() &&
                    !deviceIdMatchesCpuId(mainHex, mainNorm, rawAskCpuId))
            raw.put("s4Hit", s4Hit || s4CpuIdMismatch)
            raw.put("s4CpuIdMismatch", s4CpuIdMismatch)
            if (s4Hit) {
                hard += "跨 UID 设备标识分叉 [S4]: main(${mainDev.optInt("uid")})=${mainNorm.take(16)}.. != iso(${isoDev.optInt("uid")})=${isoNorm.take(16)}.."
            }
            if (s4CpuIdMismatch) {
                hard += "ASK / AuthKey / getDeviceId 设备标识不一致 [S4]: ask=${rawAskCpuId.take(16)}.. auth=${rawAuthCpuId.take(16)}.. dev=${mainNorm.take(16)}.."
            }

            // -----------------------------------------------------------------
            // [S8] Hardware SOTER TA / ATTK Liveness & Provisioning Integrity
            // generateAppSecureKey/getAppSecureKey never requires an enrolled
            // fingerprint; if SoterService is bound yet ASK export fails or
            // initSigh fails after AuthKey generation, flag KEY_OR_TA_DAMAGED.
            // Note: legacy tx code 11 (getDeviceId) is absent from official public
            // ISoterService.aidl and legitimately returns rc=0, len=0 on Xiaomi
            // ISoterService v2 (HyperOS 4), so only explicit negative TEE errors
            // when initSigh did not succeed count toward S8.
            // -----------------------------------------------------------------
            val askFailed = (askRc != 0 || askLen <= 0)
            val mainDevRc = mainDev.optInt("rc", -999)
            val signSessionFailed = (genAkRc == 0 && (s2InitRc != 0 || s2Session == 0L))
            val devIdTaError = (mainDevRc <= -2 && mainDevRc > -900) && (s2InitRc != 0)
            val s8TaUnavailable = askFailed || signSessionFailed || devIdTaError
            raw.put("s8TaUnavailable", s8TaUnavailable)
            raw.put("s8AskFailed", askFailed)
            raw.put("s8SignSessionFailed", signSessionFailed)
            raw.put("s8DevIdTaError", devIdTaError)
            raw.put("s8MainDevRc", mainDevRc)
            if (s8TaUnavailable) {
                soft += "生物认证硬件密钥服务底层 TEE/ATTK 不可用或密钥异常 [S8]: genAskRc=$genAskRc, askRc=$askRc(len=$askLen), devIdRc=$mainDevRc, initRc=$s2InitRc"
            }

            // -----------------------------------------------------------------
            // [S10] Vendor SOTER HAL Service Continuity & Restart-Storm Audit
            // - S10a: init.svc.*soter* stayed "stopped" BOTH before key prep AND after
            //   initSigh() succeeded -> software takeover while stock vendor HAL was dead.
            // - S10b: Bionic prop_area serial update count abnormally high (>=30 total, or
            //   >=10 within 15 min of boot) -> repeated stop/start vendor.soter loop.
            // -----------------------------------------------------------------
            val svcAfter = readSoterSvcProps()
            raw.put("halAfter", svcAfter.toJsonArray())
            val maxUpd = maxOf(svcBefore.maxUpdCnt, svcAfter.maxUpdCnt)
            raw.put("halMaxUpdCnt", maxUpd)
            val s10aHalStopped = (s2InitRc == 0 && s2Session != 0L) &&
                svcBefore.allStopped && svcAfter.allStopped
            val s10bRestartStorm = maxUpd >= 30 || (maxUpd >= 10 && svcAfter.uptimeSec in 1L..900L)
            raw.put("s10aHalStopped", s10aHalStopped)
            raw.put("s10bRestartStorm", s10bRestartStorm)
            if (s10aHalStopped) {
                hard += "原厂 SOTER HAL 在密钥准备前与签名会话开启后均处于 stopped 状态，疑似软件层接管 [S10a]"
            }
            if (s10bRestartStorm) {
                soft += "底层 SOTER HAL 服务出现异常高频重启记录 [S10b]: maxUpdCnt=$maxUpd (uptime=${svcAfter.uptimeSec}s)"
            }

            // -----------------------------------------------------------------
            // [S9] Official Tencent/soter SoterCoreTreble SDK <-> Raw Binder Cross-Check
            // Runs the official Tencent/soter SDK path alongside raw IBinder.transact()
            // to collect official SDK telemetry (fpType/fpPos/coreType) and catch
            // in-process Java/Xposed hooking of com.tencent.soter.core.SoterCore.
            // -----------------------------------------------------------------
            var s9Hit = false
            var sdkConnected = false
            var sdkNativeSupport = false
            var sdkAskValid = false
            var sdkImplName = "NONE"
            try {
                SoterCoreTreble.uid = myUid
                val existingImpl = SoterCore.getImpl()
                if (existingImpl == null) {
                    SoterCore.tryToInitSoterTreble(appCtx)
                } else if (existingImpl is SoterCoreTreble && !SoterCore.isTrebleServiceConnected()) {
                    existingImpl.initSoter(appCtx)
                }
                sdkImplName = SoterCore.getImpl()?.javaClass?.simpleName ?: "NONE"
                sdkConnected = SoterCore.isTrebleServiceConnected()
                sdkNativeSupport = SoterCore.isNativeSupportSoter()
                raw.put("sdkImpl", sdkImplName)
                raw.put("sdkCoreType", SoterCore.getSoterCoreType())
                raw.put("sdkTrebleConnected", sdkConnected)
                raw.put("sdkNativeSupport", sdkNativeSupport)

                if (sdkConnected) {
                    sdkAskValid = runCatching { SoterCore.isAppGlobalSecureKeyValid() }.getOrDefault(false)
                    val sdkAskModel = runCatching { SoterCore.getAppGlobalSecureKeyModel() }.getOrNull()
                    raw.put("sdkAskValid", sdkAskValid)
                    raw.put("sdkAskPresent", sdkAskModel != null)
                    if (sdkAskModel != null) {
                        val sdkCpuId = sdkAskModel.cpu_id.orEmpty()
                        raw.put("sdkAskCpuId", sdkCpuId.take(48))
                        raw.put("sdkAskUid", sdkAskModel.uid)
                        raw.put("sdkAskCounter", sdkAskModel.counter)
                        if (askFailed && sdkAskModel.rawJson.orEmpty().isNotEmpty()) {
                            s9Hit = true
                            hard += "SoterCore SDK 返回有效 ASK 但底层原始 Binder 导出失败 [S9]: rawAskRc=$askRc len=$askLen"
                        } else if (sdkCpuId.isNotEmpty() && rawAskCpuId.isNotEmpty() &&
                            !sdkCpuId.equals(rawAskCpuId, ignoreCase = true)
                        ) {
                            s9Hit = true
                            hard += "SoterCore SDK 与底层原始 Binder 返回的 cpu_id 分叉 [S9]: sdk=${sdkCpuId.take(16)}.. != raw=${rawAskCpuId.take(16)}.."
                        }
                    }
                    val fpType = runCatching { SoterExParameters.getInstance().fingerprintType }.getOrDefault(-1)
                    val fpPos = runCatching {
                        SoterExParameters.getInstance().fingerprintHardwarePosition?.joinToString(",")
                    }.getOrNull().orEmpty()
                    raw.put("sdkFpType", fpType)
                    raw.put("sdkFpPos", fpPos)
                }
            } catch (t: Throwable) {
                raw.put("sdkErr", "${t.javaClass.simpleName}:${t.message}")
            } finally {
                runCatching { SoterCore.releaseTrebleServiceConnection() }
            }
            raw.put("s9Hit", s9Hit)
        } finally {
            if (createdTestAk) {
                val rmRes = runCatching {
                    readIntAndRecycle(rawTx(svc, REMOVE_AUTH) {
                        it.writeInt(myUid)
                        it.writeString(TEST_AUTH_ALIAS)
                    })
                }.getOrNull()
                raw.put("removeAuthRc", rmRes?.second ?: -999)
            }
            runCatching { appCtx.unbindService(conn) }
        }

        val soterStatus = when {
            hard.isNotEmpty() -> "FORGED_OR_TAMPERED"
            raw.optBoolean("s8TaUnavailable", false) -> "KEY_OR_TA_DAMAGED"
            soft.isNotEmpty() -> "FORGED_OR_TAMPERED"
            else -> "HEALTHY"
        }
        raw.put("soterStatus", soterStatus)

        val dur = (System.nanoTime() - t0) / 1000L
        val ev = "status=$soterStatus ver=${raw.optInt("svcVersion",-1)} hal=${vintfSoterHal.ifEmpty { "none" }} sdk=${raw.optString("sdkImpl","NONE")}(conn=${raw.optBoolean("sdkTrebleConnected")}) | " +
            "S1(hit=${raw.optBoolean("s1Hit")},salt=${raw.optInt("s1Salt",-1)},askRc=${raw.optInt("askRc",-999)}) | " +
            "S2(hit=${raw.optBoolean("s2Hit")},cls=${raw.optString("s2Class")},akRc=${raw.optInt("genAuthRc",-999)},init=${raw.optInt("s2InitRc",-999)},fin=${raw.optInt("s2FinishRc",-999)},fid='${raw.optString("s2Fid")}') | " +
            "S3a(hit=${raw.optBoolean("s3aHit")},has=${raw.optString("s3aHasAsk")},get=${raw.optString("s3aGetAuth")}) | " +
            "S3b(hit=${raw.optBoolean("s3bHit")},rc=${raw.optInt("s3bTrailRc",-999)}) | " +
            "S4(hit=${raw.optBoolean("s4Hit")},mainOk=${raw.optJSONObject("s4Main")?.optBoolean("ok")},isoOk=${raw.optJSONObject("s4Iso")?.optBoolean("ok")}) | " +
            "S7(hit=${raw.optBoolean("s7Hit")},pkg=${raw.optBoolean("s7PkgVisible")},apkErr=${raw.optInt("s7ApkErrno",-1)},dirErr=${raw.optInt("s7DirErrno",-1)}) | " +
            "S8(taBad=${raw.optBoolean("s8TaUnavailable")},genAsk=${raw.optInt("genAskRc",0)},ask=${raw.optInt("askRc",-999)},devId=${raw.optInt("s8MainDevRc",-999)}) | " +
            "S9(hit=${raw.optBoolean("s9Hit")}) | S10(stop=${raw.optBoolean("s10aHalStopped")},upd=${raw.optInt("halMaxUpdCnt",0)})"

        val softScore = if (raw.optBoolean("s8TaUnavailable", false)) 35 else 25

        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hard.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )

            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 2,
                score = softScore,
                verdict = "SUSPICIOUS",
                summary = soft.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )

            else -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "生物认证硬件密钥签名根、认证门控、参数边界与跨 UID 标识校验均一致",
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
        }
    }
}
