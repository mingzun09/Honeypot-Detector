package com.scdetector.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.util.concurrent.TimeUnit
import kotlin.math.abs

/**
 * HoneyBadger v2.0 Certificate Chain, KeyMint & Keystore2 Suite (A1-A7).
 *
 * - Phase 2A (Consolidated): A1 (PURPOSE_ATTEST_KEY dual-engine split + cross-level),
 *   A2 (Google 2016-2026 roots + RFC 5280 AKI<->SKI + Factory EC-signing-RSA + TEE<->SB collision),
 *   A3 (Canonical DER + Tag 709/724 + /apex/apex-info-list.xml + Tag 710-717 + Vulkan GPU),
 *   A7 (RootOfTrust <-> vbmeta + OEM-safe same-partition SPL + Persistent K_sentinel ReAttest watchdog).
 * - Phase 3A (Segmented): A4 (Native libbinder_ndk IKeystoreService Stable AIDL metadata & singleton).
 * - Phase 4A (Segmented Serial): A6 (maxUsageCount=1 + 0/128/129B + X25519/Ed25519/OAEP-MGF1) ->
 *   A5 (StrongBox prohibited algorithms + concurrent MAX_OPERATIONS slot & LRU pruning).
 */
object KeyAttestationHoneyBadger {

    private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val OID_SKI = "2.5.29.14"
    private const val OID_AKI = "2.5.29.35"
    private const val SENTINEL_ALIAS = "hb_sentinel_v2"

    // Official Google Hardware Attestation Root Certificate DER SHA-256 hashes (2016-2026, incl. PQC CA1)
    private val GOOGLE_HARDWARE_ROOT_DER_SHA256 = setOf(
        "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc", // RSA-4096 (2022-2042)
        "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0", // Key Attestation CA1 EC P-384 (2025-2035)
        "186b2e7eeb8d5b6a644fb6cf26d03ffed25c803da1fb7791d798dac390c4ae28", // PQC Key Attestation CA1 (2026-2036)
        "e8fa196314d2fa180a015007655712a8e43c92412c7e04f3e07134e11755f988", // Legacy RSA-4096 (2016-2026)
        "b8273580a29a57a343b1557a83c5957f8265864415660391f88f31f70a1c7d82", // Legacy EC P-384 (2019-2034)
    )

    private val GOOGLE_SOFTWARE_ROOT_SERIALS = setOf(
        "a2059ed10e435b57",
        "ff94d9dd9f07c80c",
    )

    private val KNOWN_TEST_ROOT_MARKERS = listOf(
        "Android Keystore Software Attestation Root",
        "AOSP",
        "Test",
        "TrickyStore",
        "TEESimulator",
    )

    private data class DerTlv(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNumber: Int,
        val valueStart: Int,
        val valueLen: Int,
        val nextOffset: Int,
        val nonCanonicalLength: Boolean,
    )

    private data class ParsedRootOfTrust(
        val verifiedBootKey: ByteArray,
        val deviceLocked: Boolean,
        val verifiedBootState: Int,
        val verifiedBootHash: ByteArray?,
    )

    private data class ParsedAuthList(
        val derStrictlyAscending: Boolean,
        val outOfOrderDetail: String,
        val nonCanonicalDer: Boolean,
        val purposes: List<Int>,
        val algorithm: Int?,
        val keySize: Int?,
        val ecCurve: Int?,
        val rollbackResistance: Boolean,
        val usageCountLimit: Int?,
        val origin: Int?,
        val creationDateTime: Long?,
        val rootOfTrust: ParsedRootOfTrust?,
        val osVersion: Int?,
        val osPatchLevel: Int?,
        val bootPatchLevel: Int?,
        val vendorPatchLevel: Int?,
        val appIdPackages: List<Pair<String, Long>>,
        val appIdSigHashesHex: List<String>,
        val attBrand: String?,
        val attDevice: String?,
        val attProduct: String?,
        val attManufacturer: String?,
        val attModel: String?,
        val hasModuleHash: Boolean,
        val moduleHashHex: String,
        val moduleHashLen: Int,
    )

    private data class ParsedKeyDescription(
        val attestationVersion: Int,
        val attestationSecurityLevel: Int,
        val keymasterVersion: Int,
        val keymasterSecurityLevel: Int,
        val challenge: ByteArray,
        val swEnforced: ParsedAuthList,
        val teeEnforced: ParsedAuthList,
        val derMalformed: Boolean,
        val derError: String,
    )

    private data class ProbeAttempt(
        val ok: Boolean,
        val chain: List<X509Certificate>,
        val keyDesc: ParsedKeyDescription?,
        val signVerified: Boolean,
        val challenge: ByteArray,
        val error: String,
    )

    fun run(
        context: Context,
        onlyCodes: Set<String>? = null,
    ): Pair<AttestationTelemetry, List<HoneyBadgerFinding>> {
        val findings = mutableListOf<HoneyBadgerFinding>()
        val rng = SecureRandom()
        fun want(code: String): Boolean = onlyCodes == null || code in onlyCodes

        // Query system features, VINTF XML, and normalized vendor API level
        val pm = context.packageManager
        val teeFeatVer = detectFeatureVersion(pm, PackageManager.FEATURE_HARDWARE_KEYSTORE)
        val hasSbFeature = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val sbFeatVer = if (hasSbFeature) detectFeatureVersion(pm, PackageManager.FEATURE_STRONGBOX_KEYSTORE) else 0
        val vendorSbXml = hasVendorStrongBoxXml()
        val vintfInfo = scanVintfKeyMint()
        val firstApiLevel = readSysProp("ro.product.first_api_level").toIntOrNull()
            ?: readSysProp("ro.board.first_api_level").toIntOrNull() ?: 0
        val rawVendorApi = readSysProp("ro.vendor.api_level").toIntOrNull() ?: 0
        val normVendorApi = normalizeVendorApiLevel(rawVendorApi)

        // Phase 3A Native Binder & Vulkan GPU (also feeds A3 GPU cross-check)
        val binderRaw = runCatching { ProbeBridge.nativeRunKeystoreBinderProbe() }.getOrElse { "{}" }
        val binderJson = runCatching { JSONObject(binderRaw) }.getOrElse { JSONObject() }

        // Phase 2A Consolidated Standard Key Matrix
        val c1 = ByteArray(32).also { rng.nextBytes(it) }
        val c2 = ByteArray(32).also { rng.nextBytes(it) }
        val c3 = ByteArray(32).also { rng.nextBytes(it) }
        val c4 = ByteArray(32).also { rng.nextBytes(it) }

        val teeEc1 = runKeyProbe("hb_tee_ec_1", isRsa = false, strongBox = false, challenge = c1)
        val teeEc2 = runKeyProbe("hb_tee_ec_2", isRsa = false, strongBox = false, challenge = c2)
        val teeRsa = runKeyProbe("hb_tee_rsa_1", isRsa = true, strongBox = false, challenge = c3)
        val sbAttempt = if (hasSbFeature || vendorSbXml || vintfInfo.hasStrongBox) {
            runKeyProbe("hb_sb_ec_1", isRsa = false, strongBox = true, challenge = c4)
        } else {
            // Even when StrongBox is NOT declared, probe once to catch CustomMyKeymint fallback ("StrongBox KeyMint 4")!
            runKeyProbe("hb_sb_ec_1", isRsa = false, strongBox = true, challenge = c4)
        }

        val primary = if (teeEc1.ok) teeEc1 else if (sbAttempt.ok) sbAttempt else teeRsa
        val kd = primary.keyDesc
        val rot = kd?.teeEnforced?.rootOfTrust ?: kd?.swEnforced?.rootOfTrust
        val teeKmVer = kd?.keymasterVersion ?: teeFeatVer

        val propVbState = readSysProp("ro.boot.verifiedbootstate")
        val propFlashLocked = readSysProp("ro.boot.flash.locked")
        val propVbDevState = readSysProp("ro.boot.vbmeta.device_state")
        val propVbDigest = readSysProp("ro.boot.vbmeta.digest").lowercase()
        val propVbPubKeyDigest = readSysProp("ro.boot.vbmeta.public_key_digest").lowercase()
        val propBootPatch = readSysProp("ro.bootimage.build.security_patch")
        val propVendorPatch = readSysProp("ro.vendor.build.security_patch")

        // =====================================================================
        // [A2] Cryptographic Chain, Root CA Pinning, AKI<->SKI, Factory EC-signing-RSA & Multi-Key Matrix
        // =====================================================================
        var rootClass = "UNAVAILABLE"
        if (want("A2")) {
            val t0 = System.nanoTime()
            if (!primary.ok || primary.chain.isEmpty()) {
                val isXiaomiUnprov = primary.error.contains("-74") || primary.error.contains("ATTESTATION_KEYS_NOT_PROVISIONED")
                findings += HoneyBadgerFinding(
                    id = "att_chain_root",
                    domain = "attestation",
                    title = "证书链签名 / AKI↔SKI / 官方硬件信任根锚定",
                    tier = 1,
                    score = if (isXiaomiUnprov) 0 else 45,
                    verdict = if (isXiaomiUnprov) "UNAVAILABLE" else "SUSPICIOUS",
                    summary = if (isXiaomiUnprov) {
                        "Keystore 返回 -74 (未预置认证密钥，小米常见异常态，非伪造实锤)"
                    } else {
                        "AndroidKeyStore 硬件认证密钥生成失败: ${primary.error}"
                    },
                    evidence = "teeEc=${teeEc1.error} | teeRsa=${teeRsa.error} | sb=${sbAttempt.error}",
                    code = "A2",
                    phase = 2,
                    durationUs = (System.nanoTime() - t0) / 1000L,
                )
            } else {
                val chain = primary.chain
                val root = chain.last()
                val rootDerHash = sha256Hex(root.encoded)
                val rootSerialHex = root.serialNumber.toString(16).lowercase()
                val rootSubject = root.subjectX500Principal.name
                val isOfficialGoogleHw = rootDerHash in GOOGLE_HARDWARE_ROOT_DER_SHA256
                val isHuaweiNonGms = Build.MANUFACTURER.equals("HUAWEI", ignoreCase = true) &&
                    rootSubject.contains("Huawei", ignoreCase = true) && !hasGms(pm)
                val isSoftwareRoot = rootSerialHex in GOOGLE_SOFTWARE_ROOT_SERIALS ||
                    KNOWN_TEST_ROOT_MARKERS.any { rootSubject.contains(it, ignoreCase = true) }

                rootClass = when {
                    isOfficialGoogleHw -> "Google Official Hardware Root"
                    isHuaweiNonGms -> "OEM_NON_GMS_ROOT (Huawei CBG)"
                    isSoftwareRoot -> "AOSP Software / Test Root"
                    else -> "Unknown / Custom Root (OMK/TS?)"
                }

                val chainErrors = mutableListOf<String>()
                if (!primary.signVerified) chainErrors += "leaf PrivateKey sign/verify FAILED"
                var akiSkiPairsChecked = 0
                for (i in 0 until chain.lastIndex) {
                    val child = chain[i]
                    val parent = chain[i + 1]
                    if (child.issuerX500Principal != parent.subjectX500Principal) {
                        chainErrors += "cert[$i].issuer != cert[${i + 1}].subject"
                    }
                    runCatching { child.verify(parent.publicKey) }.onFailure {
                        chainErrors += "cert[$i] signature verify failed: ${it.javaClass.simpleName}"
                    }
                    if (parent.basicConstraints < 0) {
                        chainErrors += "cert[${i + 1}] missing BasicConstraints cA=true"
                    }
                    // RFC 5280 AKI <-> SKI strict pairing (catches resign.rs partial patching!)
                    val childAki = extractAkiKeyIdHex(child)
                    val parentSki = extractSkiKeyIdHex(parent)
                    if (childAki != null && parentSki != null) {
                        akiSkiPairsChecked++
                        if (childAki != parentSki) {
                            chainErrors += "cert[$i].AKI(${childAki.take(12)}) != cert[${i + 1}].SKI(${parentSki.take(12)})"
                        }
                    }
                }
                runCatching { root.verify(root.publicKey) }.onFailure {
                    chainErrors += "root self-signature verify failed"
                }

                // Detect provisioning type (RKP short-lived batch vs Factory long-lived intermediate)
                val interDays = if (chain.size >= 2) {
                    TimeUnit.MILLISECONDS.toDays(chain[1].notAfter.time - chain[1].notBefore.time)
                } else {
                    -1L
                }
                val isRkpChain = chain.size >= 4 && interDays in 1L..180L
                val isLongTermFactory = chain.size >= 2 && interDays > 365L

                val replayBroken = (kd != null && !kd.challenge.contentEquals(primary.challenge)) ||
                    (teeEc1.ok && teeEc2.ok && (
                        teeEc1.chain.first().publicKey == teeEc2.chain.first().publicKey ||
                            (teeEc2.keyDesc != null && !teeEc2.keyDesc.challenge.contentEquals(c2))
                        ))
                if (replayBroken) chainErrors += "challenge binding or ephemeral key uniqueness broken"

                val rawA2 = JSONObject().apply {
                    put("chainLen", chain.size)
                    put("rootClass", rootClass)
                    put("rootSha256", rootDerHash)
                    put("akiSkiPairsChecked", akiSkiPairsChecked)
                    put("interValidityDays", interDays)
                    put("provisioningType", if (isRkpChain) "RKP" else if (isLongTermFactory) "FACTORY" else "OTHER")
                    put("firstApiLevel", firstApiLevel)
                    put("normVendorApi", normVendorApi)
                    put("signVerified", primary.signVerified)
                }.toString()

                val ev = "chainLen=${chain.size} root=$rootClass prov=${if (isRkpChain) "RKP(${interDays}d)" else "Factory(${interDays}d)"} " +
                    "akiSki=$akiSkiPairsChecked rootSha256=${rootDerHash.take(16)}.. signOk=${primary.signVerified}" +
                    if (chainErrors.isNotEmpty()) " | ERR=${chainErrors.joinToString("; ")}" else ""

                val dur = (System.nanoTime() - t0) / 1000L
                when {
                    chainErrors.isNotEmpty() || (!isOfficialGoogleHw && !isHuaweiNonGms) -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "证书链签名 / AKI↔SKI / 官方硬件信任根锚定",
                        tier = 1,
                        score = 70,
                        verdict = "DETECTED",
                        summary = if (!isOfficialGoogleHw && !isHuaweiNonGms) {
                            "未锚定至 Google 官方硬件根（$rootClass）"
                        } else {
                            chainErrors.first()
                        },
                        evidence = ev,
                        code = "A2",
                        phase = 2,
                        durationUs = dur,
                        rawEvidence = rawA2,
                    )

                    isHuaweiNonGms -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "证书链签名 / AKI↔SKI / 官方硬件信任根锚定",
                        tier = 2,
                        score = 0,
                        verdict = "CLEAN",
                        summary = "华为无 GMS 机型锚定 Huawei CBG 硬件根，链校验通过",
                        evidence = ev,
                        code = "A2",
                        phase = 2,
                        durationUs = dur,
                        rawEvidence = rawA2,
                    )

                    else -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "证书链签名 / AKI↔SKI / 官方硬件信任根锚定",
                        tier = 1,
                        score = 0,
                        verdict = "CLEAN",
                        summary = "${chain.size} 级证书链逐级验签与 AKI↔SKI 通过，锚定 Google 官方硬件根",
                        evidence = ev,
                        code = "A2",
                        phase = 2,
                        durationUs = dur,
                        rawEvidence = rawA2,
                    )
                }
            }

            // Multi-Key Matrix: TEE vs StrongBox 4-Way Declaration + Intermediate Collision + Factory EC-signing-RSA
            val tM = System.nanoTime()
            val anomalies = mutableListOf<String>()
            val notes = mutableListOf<String>()
            var hardBreak = false

            // 4-Way StrongBox cross-check: Feature <-> Vendor XML <-> VINTF <-> Reachability
            if ((vendorSbXml || vintfInfo.hasStrongBox) && !hasSbFeature) {
                hardBreak = true
                anomalies += "StrongBox declared in vendor XML/VINTF (xml=$vendorSbXml,vintf=${vintfInfo.hasStrongBox}) yet hasSystemFeature(STRONGBOX)=false (StrongBox mask!)"
            }
            if (hasSbFeature && !sbAttempt.ok) {
                hardBreak = true
                anomalies += "device declares FEATURE_STRONGBOX_KEYSTORE=$sbFeatVer yet StrongBox keygen failed (${sbAttempt.error} — TEESimulator PR#337 broken switch?)"
            }
            if (!hasSbFeature && !vendorSbXml && !vintfInfo.hasStrongBox && sbAttempt.ok) {
                hardBreak = true
                anomalies += "device has NO StrongBox feature/VINTF yet StrongBox keygen succeeded (CustomMyKeymint fallback!)"
            }

            // TEE vs StrongBox Intermediate CA Collision & SecurityLevel check (allowing cross-gen KM versions e.g. 400 vs 300!)
            if (teeEc1.ok && sbAttempt.ok && teeEc1.chain.size >= 2 && sbAttempt.chain.size >= 2) {
                val teeInter = teeEc1.chain[1]
                val sbInter = sbAttempt.chain[1]
                val sameInterPubKey = teeInter.publicKey.encoded.contentEquals(sbInter.publicKey.encoded)
                val sameInterSerial = teeInter.serialNumber == sbInter.serialNumber
                val sbKmVer = sbAttempt.keyDesc?.keymasterVersion ?: -1
                notes += "TEE_km=$teeKmVer(feat=$teeFeatVer) SB_km=$sbKmVer(feat=$sbFeatVer)"
                notes += "TEE_inter=${sha256Hex(teeInter.publicKey.encoded).take(12)} vs SB_inter=${sha256Hex(sbInter.publicKey.encoded).take(12)}"
                if (sameInterPubKey || sameInterSerial) {
                    hardBreak = true
                    anomalies += "TEE and StrongBox chains share IDENTICAL intermediate CA (single-keybox TS/Teesim/OMK!)"
                }
                val sbSec = sbAttempt.keyDesc?.attestationSecurityLevel
                val sbKmSec = sbAttempt.keyDesc?.keymasterSecurityLevel
                if (sbSec != 2 || sbKmSec != 2) {
                    hardBreak = true
                    anomalies += "StrongBox key returned non-StrongBox level (att=${secLevelName(sbSec)}, km=${secLevelName(sbKmSec)})"
                }
                if (sbFeatVer > 0 && sbKmVer > 0 && sbFeatVer != sbKmVer) {
                    // Feature version mismatch vs attested StrongBox KeyMint version (e.g. OMK emitting 400 on NXP 300!)
                    anomalies += "StrongBox feature version ($sbFeatVer) != attested keyMintVersion ($sbKmVer)"
                }
            }

            // RSA-2048 vs EC-P256 + Factory EC-signing-RSA (catches EC-only Factory Keybox!)
            if (teeEc1.ok && !teeRsa.ok) {
                anomalies += "TEE EC-P256 ok but RSA-2048 failed (${teeRsa.error})"
            } else if (teeEc1.ok && teeRsa.ok && teeRsa.chain.size >= 2) {
                val rsaLeaf = teeRsa.chain[0]
                val rsaInter = teeRsa.chain[1]
                val rsaInterDays = TimeUnit.MILLISECONDS.toDays(rsaInter.notAfter.time - rsaInter.notBefore.time)
                val rsaLeafSigAlg = rsaLeaf.sigAlgName
                notes += "RSA_sig=$rsaLeafSigAlg(inter=${rsaInter.publicKey.algorithm},${rsaInterDays}d)"
                if (rsaLeaf.publicKey !is RSAPublicKey) {
                    hardBreak = true
                    anomalies += "RSA attestation returned non-RSA leaf public key"
                }
                if (!teeRsa.signVerified) {
                    hardBreak = true
                    anomalies += "RSA leaf PrivateKey live-sign verification FAILED"
                }
                // Factory long-term (>365d) EC intermediate signing an RSA leaf is impossible on real hardware!
                if (rsaInterDays > 365L && rsaLeafSigAlg.contains("ECDSA", ignoreCase = true)) {
                    hardBreak = true
                    anomalies += "Long-term Factory EC intermediate (${rsaInterDays}d) signed RSA leaf ($rsaLeafSigAlg — EC-only keybox!)"
                }
            }

            val rawMatrix = JSONObject().apply {
                put("teeFeatVer", teeFeatVer)
                put("sbFeatVer", sbFeatVer)
                put("vendorSbXml", vendorSbXml)
                put("vintfTee", vintfInfo.hasTee)
                put("vintfStrongBox", vintfInfo.hasStrongBox)
                put("vintfRkpTee", vintfInfo.hasRkpTee)
                put("vintfRkpSb", vintfInfo.hasRkpSb)
                put("teeEcOk", teeEc1.ok)
                put("teeRsaOk", teeRsa.ok)
                put("sbOk", sbAttempt.ok)
                put("sbKmVer", sbAttempt.keyDesc?.keymasterVersion ?: -1)
            }.toString()

            val ev = "EC1=${teeEc1.ok} RSA=${teeRsa.ok} SB=${sbAttempt.ok}(feat=$sbFeatVer,xml=$vendorSbXml,vintf=${vintfInfo.hasStrongBox})" +
                (if (notes.isNotEmpty()) " | ${notes.joinToString("; ")}" else "") +
                (if (anomalies.isNotEmpty()) " | ANOM=${anomalies.joinToString("; ")}" else "")

            val durM = (System.nanoTime() - tM) / 1000L
            when {
                hardBreak -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与四维 StrongBox/VINTF 声明交叉",
                    tier = 1,
                    score = 65,
                    verdict = "DETECTED",
                    summary = anomalies.first(),
                    evidence = ev,
                    code = "A2",
                    phase = 2,
                    durationUs = durM,
                    rawEvidence = rawMatrix,
                )

                anomalies.isNotEmpty() -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与四维 StrongBox/VINTF 声明交叉",
                    tier = 2,
                    score = 30,
                    verdict = "SUSPICIOUS",
                    summary = anomalies.first(),
                    evidence = ev,
                    code = "A2",
                    phase = 2,
                    durationUs = durM,
                    rawEvidence = rawMatrix,
                )

                else -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与四维 StrongBox/VINTF 声明交叉",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "EC×2 / RSA-2048 / StrongBox 四维声明与中间证书隔离正常",
                    evidence = ev,
                    code = "A2",
                    phase = 2,
                    durationUs = durM,
                    rawEvidence = rawMatrix,
                )
            }
        }

        // =====================================================================
        // [A1] PURPOSE_ATTEST_KEY + setAttestKeyAlias Dual-Engine Split-Brain & Cross-Level
        // =====================================================================
        if (want("A1")) {
            findings += runProbeA1AttestKeySplit(teeEc1, teeKmVer, sbAttempt.ok)
        }

        // =====================================================================
        // [A3] Strict Canonical DER + Tag 709/724 + DeviceProps (Tag 710-717) + Vulkan GPU
        // =====================================================================
        val derValid = kd != null && !kd.derMalformed &&
            kd.teeEnforced.derStrictlyAscending && kd.swEnforced.derStrictlyAscending &&
            !kd.teeEnforced.nonCanonicalDer && !kd.swEnforced.nonCanonicalDer
        if (want("A3")) {
            findings += evaluateA3DerAndDeviceProps(context, primary, kd, teeKmVer, binderJson)
        }

        // =====================================================================
        // [A4] Native libbinder_ndk IKeystoreService Stable AIDL Metadata & Singleton
        // =====================================================================
        if (want("A4")) {
            findings += evaluateA4KeystoreBinder(binderRaw, binderJson, hasSbFeature || vintfInfo.hasStrongBox)
        }

        // =====================================================================
        // [A7] RootOfTrust <-> vbmeta / Same-Partition SPL + Persistent K_sentinel Watchdog
        // =====================================================================
        val vbkHex = rot?.verifiedBootKey?.toHex().orEmpty()
        val vbhHex = rot?.verifiedBootHash?.toHex().orEmpty()
        val vbStateName = bootStateName(rot?.verifiedBootState)
        if (want("A7")) {
            findings += evaluateA7RotAndSpl(
                kd, rot, vbkHex, vbhHex, vbStateName,
                propVbState, propFlashLocked, propVbDevState, propVbDigest, propVbPubKeyDigest,
                propBootPatch, propVendorPatch,
            )
            findings += runProbeA7SentinelWatchdog(context)
        }

        // =====================================================================
        // [A6] Phase 4A FIRST: KeyMint Protocol Bounds (0/128/129B + maxUsageCount=1 + X25519/Ed25519/MGF1)
        // =====================================================================
        if (want("A6")) {
            findings += runProbeA6KeyMintBounds(teeKmVer)
        }

        // =====================================================================
        // [A5] Phase 4A LAST: StrongBox Prohibited Algorithms + Concurrent Slot/Pruning Probe
        // =====================================================================
        if (want("A5")) {
            findings += runProbeA5StrongBoxLimits(hasSbFeature && sbAttempt.ok)
        }

        val telemetry = AttestationTelemetry(
            teeEcOk = teeEc1.ok,
            teeRsaOk = teeRsa.ok,
            strongBoxSupported = hasSbFeature || vendorSbXml || vintfInfo.hasStrongBox,
            strongBoxOk = sbAttempt.ok,
            rootClassification = rootClass,
            chainLength = primary.chain.size,
            attestationVersion = kd?.attestationVersion ?: -1,
            keyMintVersion = kd?.keymasterVersion ?: -1,
            attestationSecLevel = secLevelName(kd?.attestationSecurityLevel),
            keyMintSecLevel = secLevelName(kd?.keymasterSecurityLevel),
            deviceLocked = rot?.deviceLocked,
            verifiedBootState = vbStateName,
            verifiedBootKeyHex = vbkHex,
            verifiedBootHashHex = vbhHex,
            propVbmetaDigest = propVbDigest,
            propVbmetaPubKeyDigest = propVbPubKeyDigest,
            osVersion = kd?.teeEnforced?.osVersion,
            osPatchLevel = kd?.teeEnforced?.osPatchLevel,
            bootPatchLevel = kd?.teeEnforced?.bootPatchLevel,
            vendorPatchLevel = kd?.teeEnforced?.vendorPatchLevel,
            hasModuleHash = (kd?.teeEnforced?.hasModuleHash ?: false) || (kd?.swEnforced?.hasModuleHash ?: false),
            derOrderValid = derValid,
        )

        return telemetry to findings
    }

    // =========================================================================
    // [A1] PURPOSE_ATTEST_KEY Dual-Engine Split-Brain & Cross-Level Isolation
    // =========================================================================
    private fun runProbeA1AttestKeySplit(
        teeNorm: ProbeAttempt,
        teeKmVer: Int,
        sbOk: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || teeKmVer < 100 || !teeNorm.ok) {
            return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "设备不满足 API>=31 & KeyMint>=100 前置条件 (kmVer=$teeKmVer)",
                evidence = "SDK=${Build.VERSION.SDK_INT} kmVer=$teeKmVer",
                code = "A1",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }

        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AndroidKeyStore 加载失败",
                evidence = "KeyStore unavailable",
                code = "A1",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        val rng = SecureRandom()
        val chAttest = ByteArray(32).also { rng.nextBytes(it) }
        val chChild = ByteArray(32).also { rng.nextBytes(it) }
        val aliasAtt = "hb_a1_attest_key"
        val aliasChild = "hb_a1_child_key"
        val aliasMix = "hb_a1_mixed_bad"
        val aliasCrossSb = "hb_a1_cross_sb"

        val hardIssues = mutableListOf<String>()
        var attestOk = false
        var childOk = false
        var childVerifyOk = false
        var mixedAccepted = false
        var crossLevelAccepted = false
        var normModHash = ""
        var childModHash = ""
        var normTag701Tee = false
        var childTag701Tee = false
        var childError = ""

        try {
            listOf(aliasAtt, aliasChild, aliasMix, aliasCrossSb).forEach {
                runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) }
            }

            // 1. Generate K_attest (PURPOSE_ATTEST_KEY ONLY)
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            kpg.initialize(
                KeyGenParameterSpec.Builder(aliasAtt, KeyProperties.PURPOSE_ATTEST_KEY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setAttestationChallenge(chAttest)
                    .build(),
            )
            kpg.generateKeyPair()
            val attChain = ks.getCertificateChain(aliasAtt)?.mapNotNull { it as? X509Certificate }.orEmpty()
            val attLeaf = attChain.firstOrNull()
            val attKd = attLeaf?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
            attestOk = attLeaf != null

            if (attLeaf != null) {
                if (attLeaf.basicConstraints < 0) {
                    hardIssues += "K_attest leaf missing BasicConstraints cA=true"
                }
                val ku = attLeaf.keyUsage
                if (ku != null && ku.size > 5 && !ku[5]) {
                    hardIssues += "K_attest leaf missing keyCertSign KeyUsage"
                }

                // 2. Generate K_child signed by K_attest
                runCatching {
                    val kpgC = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpgC.initialize(
                        KeyGenParameterSpec.Builder(aliasChild, KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(chChild)
                            .setAttestKeyAlias(aliasAtt)
                            .build(),
                    )
                    kpgC.generateKeyPair()
                }.onFailure { childError = "${it.javaClass.simpleName}: ${it.message}" }

                val childChain = ks.getCertificateChain(aliasChild)?.mapNotNull { it as? X509Certificate }.orEmpty()
                val childLeaf = childChain.firstOrNull()
                if (childLeaf != null) {
                    childOk = true
                    childVerifyOk = runCatching {
                        childLeaf.verify(attLeaf.publicKey)
                        true
                    }.getOrDefault(false)
                    if (!childVerifyOk) {
                        hardIssues += "Cert(K_child).verify(K_attest.pub) FAILED (Patch Mode resign break!)"
                    }
                    val childKd = childLeaf.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                    val normKd = teeNorm.keyDesc
                    if (childKd != null && normKd != null) {
                        if (!childKd.challenge.contentEquals(chChild)) {
                            hardIssues += "K_child challenge mismatch"
                        }
                        // Same-TEE Split-Brain checks (K_norm vs K_child)
                        if (childKd.keymasterVersion != normKd.keymasterVersion ||
                            childKd.attestationVersion != normKd.attestationVersion ||
                            childKd.attestationSecurityLevel != normKd.attestationSecurityLevel
                        ) {
                            hardIssues += "K_norm vs K_child engine split: norm(${normKd.attestationVersion}/${normKd.keymasterVersion}) != child(${childKd.attestationVersion}/${childKd.keymasterVersion})"
                        }
                        val nRot = normKd.teeEnforced.rootOfTrust
                        val cRot = childKd.teeEnforced.rootOfTrust
                        if (nRot != null && cRot != null) {
                            if (nRot.deviceLocked != cRot.deviceLocked ||
                                nRot.verifiedBootState != cRot.verifiedBootState ||
                                !nRot.verifiedBootKey.contentEquals(cRot.verifiedBootKey) ||
                                (nRot.verifiedBootHash != null && cRot.verifiedBootHash != null &&
                                    !nRot.verifiedBootHash.contentEquals(cRot.verifiedBootHash))
                            ) {
                                hardIssues += "K_norm vs K_child RootOfTrust split (locked=${nRot.deviceLocked}/${cRot.deviceLocked}, state=${nRot.verifiedBootState}/${cRot.verifiedBootState})!"
                            }
                        }
                        // Compare Tag 724 MODULE_HASH bytes across K_norm & K_child (TEESimulator Patch Mode split!)
                        normModHash = normKd.teeEnforced.moduleHashHex.ifEmpty { normKd.swEnforced.moduleHashHex }
                        childModHash = childKd.teeEnforced.moduleHashHex.ifEmpty { childKd.swEnforced.moduleHashHex }
                        if (normModHash.isNotEmpty() && childModHash.isNotEmpty() && normModHash != childModHash) {
                            hardIssues += "Tag 724 MODULE_HASH split: K_norm(${normModHash.take(12)}) != K_child(${childModHash.take(12)})!"
                        }
                        // Compare Tag 701 placement (teeEnforced vs swEnforced)
                        normTag701Tee = normKd.teeEnforced.creationDateTime != null
                        childTag701Tee = childKd.teeEnforced.creationDateTime != null
                        if (normTag701Tee != childTag701Tee) {
                            hardIssues += "Tag 701 CREATION_DATETIME layer split: K_norm(tee=$normTag701Tee) != K_child(tee=$childTag701Tee)"
                        }
                    }
                }

                // 3. Negative Test A: PURPOSE_ATTEST_KEY | PURPOSE_SIGN (KeyMint 2+ MUST reject!)
                if (teeKmVer >= 200) {
                    mixedAccepted = runCatching {
                        val kpgM = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpgM.initialize(
                            KeyGenParameterSpec.Builder(
                                aliasMix,
                                KeyProperties.PURPOSE_ATTEST_KEY or KeyProperties.PURPOSE_SIGN,
                            )
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(chChild)
                                .build(),
                        )
                        kpgM.generateKeyPair()
                        true
                    }.getOrDefault(false)
                    if (mixedAccepted) {
                        hardIssues += "Mixed PURPOSE_ATTEST_KEY|PURPOSE_SIGN unexpectedly accepted on KeyMint $teeKmVer"
                    }
                }

                // 4. Negative Test B: Cross-level TEE K_attest signing StrongBox K_sb_child (MUST reject!)
                if (sbOk && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    crossLevelAccepted = runCatching {
                        val kpgS = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpgS.initialize(
                            KeyGenParameterSpec.Builder(aliasCrossSb, KeyProperties.PURPOSE_SIGN)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(chChild)
                                .setIsStrongBoxBacked(true)
                                .setAttestKeyAlias(aliasAtt)
                                .build(),
                        )
                        kpgS.generateKeyPair()
                        true
                    }.getOrDefault(false)
                    if (crossLevelAccepted) {
                        hardIssues += "Cross-level TEE K_attest signed StrongBox child key (violates hardware isolation!)"
                    }
                }
            }
            // Keep attKd referenced for raw telemetry
            val attKmVer = attKd?.keymasterVersion ?: -1
            val raw = JSONObject().apply {
                put("attestOk", attestOk)
                put("attKmVer", attKmVer)
                put("childOk", childOk)
                put("childVerifyOk", childVerifyOk)
                put("childError", childError)
                put("mixedAccepted", mixedAccepted)
                put("crossLevelAccepted", crossLevelAccepted)
                put("normModHashPrefix", normModHash.take(16))
                put("childModHashPrefix", childModHash.take(16))
                put("normTag701Tee", normTag701Tee)
                put("childTag701Tee", childTag701Tee)
            }.toString()

            val dur = (System.nanoTime() - t0) / 1000L
            val ev = "attest=$attestOk child=$childOk verify=$childVerifyOk mixedAcc=$mixedAccepted " +
                "crossSbAcc=$crossLevelAccepted modHashMatch=${normModHash == childModHash}" +
                if (hardIssues.isNotEmpty()) " | ERR=${hardIssues.joinToString("; ")}" else ""

            return when {
                hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_attest_key_split",
                    domain = "attestation",
                    title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                    tier = 1,
                    score = 65,
                    verdict = "DETECTED",
                    summary = hardIssues.first(),
                    evidence = ev,
                    code = "A1",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )

                !attestOk || !childOk -> HoneyBadgerFinding(
                    id = "att_attest_key_split",
                    domain = "attestation",
                    title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                    tier = 2,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "设备未完整支持 PURPOSE_ATTEST_KEY ($childError)",
                    evidence = ev,
                    code = "A1",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )

                else -> HoneyBadgerFinding(
                    id = "att_attest_key_split",
                    domain = "attestation",
                    title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "K_norm 与 K_child 同源一致，跨级签发与混合用途均被硬件正确拒绝",
                    evidence = ev,
                    code = "A1",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )
            }
        } catch (t: Throwable) {
            return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "PURPOSE_ATTEST_KEY 双引擎分裂与跨级隔离探针",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "PURPOSE_ATTEST_KEY 不可用: ${t.javaClass.simpleName}",
                evidence = t.message ?: "",
                code = "A1",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        } finally {
            listOf(aliasAtt, aliasChild, aliasMix, aliasCrossSb).forEach {
                runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) }
            }
        }
    }

    // =========================================================================
    // [A3] Strict Canonical DER + Tag 709/724 + DeviceProps (Tag 710-717) + Vulkan GPU
    // =========================================================================
    private fun evaluateA3DerAndDeviceProps(
        context: Context,
        primary: ProbeAttempt,
        kd: ParsedKeyDescription?,
        teeKmVer: Int,
        binderJson: JSONObject,
    ): List<HoneyBadgerFinding> {
        val out = mutableListOf<HoneyBadgerFinding>()
        val t0 = System.nanoTime()

        // 3A: Strict Canonical DER & KeyDescription
        if (kd == null) {
            out += HoneyBadgerFinding(
                id = "att_der_structure",
                domain = "attestation",
                title = "KeyDescription 严格 DER 规范与 Tag 709/724 审计",
                tier = 1,
                score = 55,
                verdict = "DETECTED",
                summary = "叶子证书缺失或无法解析 Key Attestation 扩展 ($ATTESTATION_OID)",
                evidence = primary.error,
                code = "A3",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        } else {
            val hardIssues = mutableListOf<String>()
            val softIssues = mutableListOf<String>()

            if (kd.derMalformed) hardIssues += "malformed DER: ${kd.derError}"
            if (!kd.teeEnforced.derStrictlyAscending) hardIssues += "teeEnforced tags out-of-order (${kd.teeEnforced.outOfOrderDetail})"
            if (!kd.swEnforced.derStrictlyAscending) hardIssues += "swEnforced tags out-of-order (${kd.swEnforced.outOfOrderDetail})"
            if (kd.teeEnforced.nonCanonicalDer || kd.swEnforced.nonCanonicalDer) {
                hardIssues += "non-canonical DER length encoding"
            }
            if (kd.attestationSecurityLevel != kd.keymasterSecurityLevel) {
                hardIssues += "securityLevel mismatch: att=${secLevelName(kd.attestationSecurityLevel)} != km=${secLevelName(kd.keymasterSecurityLevel)}"
            }
            if (kd.attestationSecurityLevel == 0 || kd.keymasterSecurityLevel == 0) {
                hardIssues += "SOFTWARE security level attested"
            }
            if (kd.teeEnforced.origin != null && kd.teeEnforced.origin != 0) {
                hardIssues += "key origin != GENERATED (${kd.teeEnforced.origin})"
            }
            val hasModHash = kd.teeEnforced.hasModuleHash || kd.swEnforced.hasModuleHash
            val modHashLen = if (kd.teeEnforced.hasModuleHash) kd.teeEnforced.moduleHashLen else kd.swEnforced.moduleHashLen
            val modHashHex = kd.teeEnforced.moduleHashHex.ifEmpty { kd.swEnforced.moduleHashHex }
            if (hasModHash && modHashLen != 32) {
                hardIssues += "Tag 724 moduleHash invalid length ${modHashLen}B (expected 32B)"
            }

            val leafCert = primary.chain.firstOrNull()
            if (leafCert != null) {
                if (leafCert.criticalExtensionOIDs?.contains(ATTESTATION_OID) == true) {
                    hardIssues += "attestation extension marked CRITICAL"
                }
                if (leafCert.basicConstraints >= 0) hardIssues += "leaf cert has CA BasicConstraints"
                val ku = leafCert.keyUsage
                if (ku != null && ku.isNotEmpty() && !ku[0]) hardIssues += "signing leaf missing digitalSignature"
            }

            val (localVer, localSigs) = readOwnAppIdentity(context)
            val swAppPkgs = kd.swEnforced.appIdPackages
            val swAppSigs = kd.swEnforced.appIdSigHashesHex
            val osVer = kd.teeEnforced.osVersion ?: 0
            if (swAppPkgs.isEmpty()) {
                softIssues += "missing AttestationApplicationId (tag 709)"
            } else {
                val isUnknownPkg = swAppPkgs.size == 1 && swAppPkgs[0].first == "UnknownPackage"
                if (isUnknownPkg && osVer in 1..159999) {
                    // Google official ConstraintConfig.kt exemption for Android <= 15
                    softIssues += "tag 709 UnknownPackage (tolerated on osVersion=$osVer <= 159999)"
                } else {
                    if (swAppPkgs.none { it.first == context.packageName }) {
                        hardIssues += "tag 709 package mismatch (${swAppPkgs.map { it.first }})"
                    }
                    if (localSigs.isNotEmpty() && swAppSigs.isNotEmpty() && localSigs.none { it in swAppSigs }) {
                        hardIssues += "tag 709 APK signing SHA-256 mismatch"
                    }
                }
            }

            val apexCount = countActiveApexPackages()
            val raw = JSONObject().apply {
                put("attVer", kd.attestationVersion)
                put("kmVer", kd.keymasterVersion)
                put("hasModHash", hasModHash)
                put("modHashInSw", kd.swEnforced.hasModuleHash)
                put("modHashInTee", kd.teeEnforced.hasModuleHash)
                put("modHashPrefix", modHashHex.take(16))
                put("activeApexXmlCount", apexCount)
                put("tag709Pkgs", swAppPkgs.size)
            }.toString()

            val ev = "attVer=${kd.attestationVersion} kmVer=${kd.keymasterVersion} " +
                "sec=${secLevelName(kd.attestationSecurityLevel)}/${secLevelName(kd.keymasterSecurityLevel)} " +
                "modHash=$hasModHash(${modHashLen}B,apex=$apexCount) tag709Pkgs=${swAppPkgs.size} ver=$localVer" +
                (if (hardIssues.isNotEmpty()) " | HARD=${hardIssues.joinToString("; ")}" else "") +
                (if (softIssues.isNotEmpty()) " | SOFT=${softIssues.joinToString("; ")}" else "")

            val dur = (System.nanoTime() - t0) / 1000L
            out += when {
                hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_der_structure",
                    domain = "attestation",
                    title = "KeyDescription 严格 DER 规范与 Tag 709/724 审计",
                    tier = 1,
                    score = 65,
                    verdict = "DETECTED",
                    summary = hardIssues.first(),
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )

                softIssues.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_der_structure",
                    domain = "attestation",
                    title = "KeyDescription 严格 DER 规范与 Tag 709/724 审计",
                    tier = 2,
                    score = 20,
                    verdict = "SUSPICIOUS",
                    summary = softIssues.first(),
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )

                else -> HoneyBadgerFinding(
                    id = "att_der_structure",
                    domain = "attestation",
                    title = "KeyDescription 严格 DER 规范与 Tag 709/724 审计",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "DER Tag 严格递增、安全级别对齐、Tag 709/724 完整",
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = raw,
                )
            }
        }

        // 3B: Device Properties Attestation (Tag 710-717) Silent-Drop + Vulkan Physical GPU Cross-Check
        val t1 = System.nanoTime()
        val gpuOk = binderJson.optBoolean("gpuOk", false)
        val gpuVendor = binderJson.optString("gpuVendorId", "0x0").lowercase()
        val gpuName = binderJson.optString("gpuName", "")
        val isQualcommGpu = (gpuVendor == "0x5143") || gpuName.contains("Adreno", ignoreCase = true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && teeKmVer >= 100) {
            val aliasDp = "hb_a3_devprops"
            val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            var dpOk = false
            var dpUnsupported = false
            var dpErr = ""
            var dpKd: ParsedKeyDescription? = null

            if (ks != null) {
                try {
                    runCatching { if (ks.containsAlias(aliasDp)) ks.deleteEntry(aliasDp) }
                    val ch = ByteArray(32).also { SecureRandom().nextBytes(it) }
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpg.initialize(
                        KeyGenParameterSpec.Builder(aliasDp, KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(ch)
                            .setDevicePropertiesAttestationIncluded(true)
                            .build(),
                    )
                    kpg.generateKeyPair()
                    val cert = ks.getCertificateChain(aliasDp)?.firstOrNull() as? X509Certificate
                    dpKd = cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                    dpOk = (dpKd != null)
                } catch (t: Throwable) {
                    dpErr = "${t.javaClass.simpleName}: ${t.message}"
                    // CANNOT_ATTEST_IDS (-66) on unprovisioned/legacy OEM devices -> UNSUPPORTED (0 FP!)
                    dpUnsupported = true
                } finally {
                    runCatching { if (ks.containsAlias(aliasDp)) ks.deleteEntry(aliasDp) }
                }
            }

            val hardDp = mutableListOf<String>()
            val hw = dpKd?.teeEnforced
            val hasAnyId = hw != null && listOf(
                hw.attBrand, hw.attDevice, hw.attProduct, hw.attManufacturer, hw.attModel,
            ).any { !it.isNullOrEmpty() }

            if (dpOk && !hasAnyId) {
                // TEESimulator strips mismatched ATTESTATION_ID_* to dodge -66 -> succeeds WITHOUT Tag 710-717!
                hardDp += "setDevicePropertiesAttestationIncluded(true) succeeded yet returned ZERO Tag 710-717 (silent strip!)"
            } else if (dpOk && hw != null) {
                // OEM-safe AOSP multi-partition property set match (case-insensitive)
                val validBrands = collectAospPropSet("brand", Build.BRAND)
                val validMfrs = collectAospPropSet("manufacturer", Build.MANUFACTURER)
                val validModels = collectAospPropSet("model", Build.MODEL)
                val brandOk = hw.attBrand.isNullOrEmpty() || validBrands.any { it.equals(hw.attBrand, ignoreCase = true) }
                val mfrOk = hw.attManufacturer.isNullOrEmpty() || validMfrs.any { it.equals(hw.attManufacturer, ignoreCase = true) }
                val modelOk = hw.attModel.isNullOrEmpty() || validModels.any {
                    it.equals(hw.attModel, ignoreCase = true) ||
                        it.contains(hw.attModel, ignoreCase = true) ||
                        hw.attModel.contains(it, ignoreCase = true)
                }
                if (!brandOk && !mfrOk) {
                    hardDp += "Tag 710/716 brand/mfr (${hw.attBrand}/${hw.attManufacturer}) contradicts all partitions ($validBrands/$validMfrs)"
                }
                if (!modelOk && !mfrOk) {
                    hardDp += "Tag 717 model (${hw.attModel}) contradicts all partitions ($validModels)"
                }
                // Vulkan Physical GPU vs Pixel PIF hard contradiction (modern Pixel uses Tensor Mali/IMG, NEVER SM8850 Adreno!)
                val claimsPixel = (Build.BRAND.equals("google", true) || Build.MODEL.startsWith("Pixel", true) ||
                    hw.attBrand.equals("google", true) || (hw.attModel?.startsWith("Pixel", true) == true))
                if (gpuOk && isQualcommGpu && claimsPixel && Build.VERSION.SDK_INT >= 33) {
                    hardDp += "PIF/Hardware contradiction: claims Pixel/Google yet physical Vulkan GPU is Qualcomm ($gpuVendor / $gpuName)"
                }
            }

            // Even if dpUnsupported, still check Build Pixel vs Qualcomm Adreno GPU contradiction!
            if (dpUnsupported && gpuOk && isQualcommGpu && Build.VERSION.SDK_INT >= 33 &&
                (Build.BRAND.equals("google", true) && Build.MODEL.startsWith("Pixel", true))
            ) {
                hardDp += "PIF contradiction: Build=${Build.BRAND}/${Build.MODEL} yet Vulkan GPU is Qualcomm ($gpuName)"
            }

            val rawDp = JSONObject().apply {
                put("dpOk", dpOk)
                put("dpUnsupported", dpUnsupported)
                put("dpErr", dpErr)
                put("attBrand", hw?.attBrand ?: "")
                put("attDevice", hw?.attDevice ?: "")
                put("attProduct", hw?.attProduct ?: "")
                put("attManufacturer", hw?.attManufacturer ?: "")
                put("attModel", hw?.attModel ?: "")
                put("gpuOk", gpuOk)
                put("gpuVendorId", gpuVendor)
                put("gpuName", gpuName)
            }.toString()

            val ev = "dpOk=$dpOk id=(${hw?.attBrand}/${hw?.attManufacturer}/${hw?.attModel}) " +
                "gpu=($gpuVendor:$gpuName)" +
                if (hardDp.isNotEmpty()) " | ERR=${hardDp.joinToString("; ")}" else if (dpErr.isNotEmpty()) " | err=$dpErr" else ""

            val dur = (System.nanoTime() - t1) / 1000L
            out += when {
                hardDp.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_device_props_gpu",
                    domain = "attestation",
                    title = "设备属性证明 (Tag 710–717) 与 Vulkan 物理 GPU 交叉核验",
                    tier = 1,
                    score = 65,
                    verdict = "DETECTED",
                    summary = hardDp.first(),
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = rawDp,
                )

                dpUnsupported -> HoneyBadgerFinding(
                    id = "att_device_props_gpu",
                    domain = "attestation",
                    title = "设备属性证明 (Tag 710–717) 与 Vulkan 物理 GPU 交叉核验",
                    tier = 2,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "设备未烧录 Device ID 证明（返回 -66，属 OEM 合法态）",
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = rawDp,
                )

                else -> HoneyBadgerFinding(
                    id = "att_device_props_gpu",
                    domain = "attestation",
                    title = "设备属性证明 (Tag 710–717) 与 Vulkan 物理 GPU 交叉核验",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "Tag 710–717 完整返回并与多分区属性及物理 GPU ($gpuName) 一致",
                    evidence = ev,
                    code = "A3",
                    phase = 2,
                    durationUs = dur,
                    rawEvidence = rawDp,
                )
            }
        }
        return out
    }

    // =========================================================================
    // [A4] Native libbinder_ndk IKeystoreService Stable AIDL Metadata & Singleton
    // =========================================================================
    private fun evaluateA4KeystoreBinder(
        raw: String,
        j: JSONObject,
        expectStrongBox: Boolean,
    ): HoneyBadgerFinding {
        val dur = j.optLong("durationUs", 0L)
        val avail = j.optBoolean("binderAvail", false)
        val svcOk = j.optBoolean("svcOk", false)
        if (!avail || !svcOk) {
            return HoneyBadgerFinding(
                id = "att_binder_aidl",
                domain = "attestation",
                title = "Native libbinder_ndk Keystore2 AIDL 元数据与句柄单例审计",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "libbinder_ndk 动态解析或 IKeystoreService 不可达 (avail=$avail svc=$svcOk)",
                evidence = raw.take(260),
                code = "A4",
                phase = 3,
                durationUs = dur,
                rawEvidence = raw,
            )
        }

        val svcVer = j.optInt("svcVer", -1)
        val svcHash = j.optString("svcHash", "")
        val teeOk = j.optBoolean("teeOk", false)
        val teeSingleton = j.optInt("teeSingleton", -1)
        val teeVer = j.optInt("teeVer", -1)
        val teeHash = j.optString("teeHash", "")
        val sbOk = j.optBoolean("sbOk", false)
        val sbVer = j.optInt("sbVer", -1)
        val sbHash = j.optString("sbHash", "")

        val hard = mutableListOf<String>()
        if (svcVer <= 0 || svcHash.length < 32) {
            hard += "IKeystoreService AIDL meta invalid (ver=$svcVer hashLen=${svcHash.length})"
        }
        if (!teeOk) {
            hard += "IKeystoreService::getSecurityLevel(TEE) failed via libbinder_ndk"
        } else {
            if (teeSingleton == 0) {
                hard += "getSecurityLevel(TEE) returned non-singleton IBinder handles (Binder proxy rewrite!)"
            }
            if (teeVer <= 0 || teeHash.length < 32) {
                hard += "IKeystoreSecurityLevel(TEE) AIDL meta missing/unforwarded (ver=$teeVer hashLen=${teeHash.length})"
            }
            if (svcVer > 0 && teeVer > 0 && svcVer != teeVer) {
                hard += "AIDL compilation unit split: IKeystoreService(v$svcVer) != SecurityLevel(TEE,v$teeVer)"
            }
            if (svcHash.isNotEmpty() && teeHash.isNotEmpty() && svcHash != teeHash) {
                hard += "AIDL hash split: IKeystoreService(${svcHash.take(10)}) != SecurityLevel(TEE,${teeHash.take(10)})"
            }
        }
        if (sbOk) {
            if (sbVer <= 0 || sbHash.length < 32) {
                hard += "IKeystoreSecurityLevel(SB) AIDL meta missing (ver=$sbVer)"
            } else if (teeOk && (sbVer != teeVer || sbHash != teeHash)) {
                hard += "TEE vs StrongBox SecurityLevel AIDL split (TEE=v$teeVer/${teeHash.take(8)} vs SB=v$sbVer/${sbHash.take(8)})"
            }
        } else if (expectStrongBox) {
            hard += "StrongBox expected by system feature/VINTF yet getSecurityLevel(STRONGBOX) returned null"
        }

        val ev = "svc=v$svcVer(${svcHash.take(10)}) tee=v$teeVer(${teeHash.take(10)},singleton=$teeSingleton) " +
            "sb=${if (sbOk) "v$sbVer(${sbHash.take(10)})" else "none"}" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "att_binder_aidl",
                domain = "attestation",
                title = "Native libbinder_ndk Keystore2 AIDL 元数据与句柄单例审计",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "A4",
                phase = 3,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "att_binder_aidl",
                domain = "attestation",
                title = "Native libbinder_ndk Keystore2 AIDL 元数据与句柄单例审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "IKeystoreService 与 TEE/StrongBox SecurityLevel AIDL v$svcVer 哈希同源且句柄单例一致",
                evidence = ev,
                code = "A4",
                phase = 3,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    // =========================================================================
    // [A7] RootOfTrust <-> vbmeta + OEM-Safe Same-Partition SPL & K_sentinel Watchdog
    // =========================================================================
    private fun evaluateA7RotAndSpl(
        kd: ParsedKeyDescription?,
        rot: ParsedRootOfTrust?,
        vbkHex: String,
        vbhHex: String,
        vbStateName: String,
        propVbState: String,
        propFlashLocked: String,
        propVbDevState: String,
        propVbDigest: String,
        propVbPubKeyDigest: String,
        propBootPatch: String,
        propVendorPatch: String,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val hardIssues = mutableListOf<String>()
        val softIssues = mutableListOf<String>()

        if (rot == null) {
            hardIssues += "RootOfTrust (tag 704) missing from hardwareEnforced"
        } else {
            if (!rot.deviceLocked) hardIssues += "RootOfTrust.deviceLocked == false (Bootloader unlocked)"
            if (rot.verifiedBootState != 0) hardIssues += "RootOfTrust.verifiedBootState == $vbStateName (expected VERIFIED)"
            if (rot.verifiedBootKey.size != 32 || rot.verifiedBootKey.all { it == 0.toByte() }) {
                hardIssues += "RootOfTrust.verifiedBootKey invalid/all-zero"
            }
            if (rot.verifiedBootHash == null || rot.verifiedBootHash.size != 32 ||
                rot.verifiedBootHash.all { it == 0.toByte() }
            ) {
                hardIssues += "RootOfTrust.verifiedBootHash missing or all-zero"
            }
            if (propFlashLocked == "1" && !rot.deviceLocked) {
                hardIssues += "ro.boot.flash.locked=1 contradicts hardware deviceLocked=false"
            }
            if (propVbState.equals("green", ignoreCase = true) && rot.verifiedBootState != 0) {
                hardIssues += "ro.boot.verifiedbootstate=green contradicts hardware $vbStateName"
            }
            if (propVbDigest.length == 64 && vbhHex.length == 64 && !propVbDigest.equals(vbhHex, ignoreCase = true)) {
                hardIssues += "ro.boot.vbmeta.digest != hardware verifiedBootHash"
            }
            if (propVbPubKeyDigest.length == 64 && vbkHex.length == 64 && !propVbPubKeyDigest.equals(vbkHex, ignoreCase = true)) {
                softIssues += "ro.boot.vbmeta.public_key_digest != hardware verifiedBootKey"
            }
        }

        // OEM-safe SAME-PARTITION SPL alignment ONLY (NEVER compare vendorPatch vs osPatch!)
        val hw = kd?.teeEnforced
        val devOsPatchYm = Build.VERSION.SECURITY_PATCH.filter { it.isDigit() }.take(6)
        val certOsPatch = hw?.osPatchLevel?.toString().orEmpty()
        if (devOsPatchYm.length == 6 && certOsPatch.length >= 6 && certOsPatch.take(6) != devOsPatchYm) {
            hardIssues += "osPatchLevel mismatch: cert=$certOsPatch != Build=$devOsPatchYm"
        }
        val devBootPatch = propBootPatch.filter { it.isDigit() }
        val certBootPatch = hw?.bootPatchLevel?.toString().orEmpty()
        if (devBootPatch.length >= 6 && certBootPatch.length >= 6 && devBootPatch.take(6) != certBootPatch.take(6)) {
            softIssues += "bootPatchLevel mismatch: cert=$certBootPatch != prop=$devBootPatch"
        }
        val devVendorPatch = propVendorPatch.filter { it.isDigit() }
        val certVendorPatch = hw?.vendorPatchLevel?.toString().orEmpty()
        if (devVendorPatch.length >= 6 && certVendorPatch.length >= 6 && devVendorPatch.take(6) != certVendorPatch.take(6)) {
            softIssues += "vendorPatchLevel mismatch: cert=$certVendorPatch != prop=$devVendorPatch"
        }

        val ev = "locked=${rot?.deviceLocked} state=$vbStateName(prop=$propVbState/$propFlashLocked/$propVbDevState) " +
            "vbh=${vbhHex.take(16)}.. propVb=${propVbDigest.take(16)}.. " +
            "patch(os=${hw?.osPatchLevel},boot=${hw?.bootPatchLevel},vnd=${hw?.vendorPatchLevel})" +
            (if (hardIssues.isNotEmpty()) " | HARD=${hardIssues.joinToString("; ")}" else "") +
            (if (softIssues.isNotEmpty()) " | SOFT=${softIssues.joinToString("; ")}" else "")

        val rawRot = JSONObject().apply {
            put("deviceLocked", rot?.deviceLocked)
            put("verifiedBootState", vbStateName)
            put("propVerifiedBootState", propVbState)
            put("propFlashLocked", propFlashLocked)
            put("propVbmetaDeviceState", propVbDevState)
            put("verifiedBootHash", vbhHex)
            put("propVbmetaDigest", propVbDigest)
            put("verifiedBootKey", vbkHex)
            put("propVbmetaPubKeyDigest", propVbPubKeyDigest)
            put("certOsPatch", hw?.osPatchLevel ?: -1)
            put("buildSecurityPatch", Build.VERSION.SECURITY_PATCH)
            put("certBootPatch", hw?.bootPatchLevel ?: -1)
            put("propBootPatch", propBootPatch)
            put("certVendorPatch", hw?.vendorPatchLevel ?: -1)
            put("propVendorPatch", propVendorPatch)
        }.toString()

        val dur = (System.nanoTime() - t0) / 1000L
        return when {
            hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_rot_vbmeta",
                domain = "attestation",
                title = "RootOfTrust ↔ GBL/vbmeta 摘要与同源安全补丁核验",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hardIssues.first(),
                evidence = ev,
                code = "A7",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawRot,
            )

            softIssues.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_rot_vbmeta",
                domain = "attestation",
                title = "RootOfTrust ↔ GBL/vbmeta 摘要与同源安全补丁核验",
                tier = 2,
                score = 30,
                verdict = "SUSPICIOUS",
                summary = softIssues.first(),
                evidence = ev,
                code = "A7",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawRot,
            )

            else -> HoneyBadgerFinding(
                id = "att_rot_vbmeta",
                domain = "attestation",
                title = "RootOfTrust ↔ GBL/vbmeta 摘要与同源安全补丁核验",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "硬件 RootOfTrust、vbmeta 摘要与同源分区安全补丁完全对齐",
                evidence = ev,
                code = "A7",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawRot,
            )
        }
    }

    private fun runProbeA7SentinelWatchdog(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val anchorFile = File(context.filesDir, "sentinel_anchor.json")
        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_sentinel_immutability",
                domain = "attestation",
                title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "KeyStore 不可用",
                evidence = "",
                code = "A7",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        return try {
            val fixedChallenge = "HoneyBadger-Sentinel-v2-Immutability".toByteArray(Charsets.UTF_8)
            var freshlyCreated = false
            if (!ks.containsAlias(SENTINEL_ALIAS)) {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                kpg.initialize(
                    KeyGenParameterSpec.Builder(SENTINEL_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAttestationChallenge(fixedChallenge)
                        .build(),
                )
                kpg.generateKeyPair()
                freshlyCreated = true
            }

            val chain = ks.getCertificateChain(SENTINEL_ALIAS)?.mapNotNull { it as? X509Certificate }.orEmpty()
            if (chain.isEmpty()) {
                return HoneyBadgerFinding(
                    id = "att_sentinel_immutability",
                    domain = "attestation",
                    title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                    tier = 1,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "哨兵密钥证书链为空",
                    evidence = "",
                    code = "A7",
                    phase = 2,
                    durationUs = (System.nanoTime() - t0) / 1000L,
                )
            }

            val leafHash = sha256Hex(chain[0].encoded)
            val interHash = if (chain.size >= 2) sha256Hex(chain[1].encoded) else ""
            val pubHash = sha256Hex(chain[0].publicKey.encoded)

            if (freshlyCreated || !anchorFile.exists()) {
                val snap = JSONObject().apply {
                    put("leafSha256", leafHash)
                    put("interSha256", interHash)
                    put("pubSha256", pubHash)
                    put("chainLen", chain.size)
                }.toString()
                runCatching { anchorFile.writeText(snap) }
                HoneyBadgerFinding(
                    id = "att_sentinel_immutability",
                    domain = "attestation",
                    title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "已初始化持久哨兵锚点 (后续重启/重测将校验证书链终身不可变)",
                    evidence = "initialized leaf=${leafHash.take(16)}.. inter=${interHash.take(16)}.. len=${chain.size}",
                    code = "A7",
                    phase = 2,
                    durationUs = (System.nanoTime() - t0) / 1000L,
                    rawEvidence = snap,
                )
            } else {
                val saved = JSONObject(anchorFile.readText())
                val prevLeaf = saved.optString("leafSha256", "")
                val prevInter = saved.optString("interSha256", "")
                val prevPub = saved.optString("pubSha256", "")
                val mutated = (prevPub == pubHash) && (prevLeaf != leafHash || prevInter != interHash)
                val raw = JSONObject().apply {
                    put("prevLeaf", prevLeaf)
                    put("currLeaf", leafHash)
                    put("prevInter", prevInter)
                    put("currInter", interHash)
                    put("samePubKey", prevPub == pubHash)
                    put("mutated", mutated)
                }.toString()

                if (mutated) {
                    HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                        tier = 1,
                        score = 70,
                        verdict = "DETECTED",
                        summary = "既有持久密钥证书链在私钥未变的情况下发生静默变异 (ReAttest SQLite 覆写!)",
                        evidence = "pub=${pubHash.take(12)} unchanged yet leaf ${prevLeaf.take(12)}->${leafHash.take(12)}",
                        code = "A7",
                        phase = 2,
                        durationUs = (System.nanoTime() - t0) / 1000L,
                        rawEvidence = raw,
                    )
                } else {
                    HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                        tier = 1,
                        score = 0,
                        verdict = "CLEAN",
                        summary = "持久哨兵密钥证书链跨会话逐字节一致（未发生 ReAttest 篡改）",
                        evidence = "leaf=${leafHash.take(16)}.. inter=${interHash.take(16)}.. immutable=true",
                        code = "A7",
                        phase = 2,
                        durationUs = (System.nanoTime() - t0) / 1000L,
                        rawEvidence = raw,
                    )
                }
            }
        } catch (t: Throwable) {
            HoneyBadgerFinding(
                id = "att_sentinel_immutability",
                domain = "attestation",
                title = "持久化哨兵密钥不可变性监测 (ReAttest 篡改监测)",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "哨兵检测异常: ${t.javaClass.simpleName}",
                evidence = t.message ?: "",
                code = "A7",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
    }

    // =========================================================================
    // [A6] Phase 4A FIRST: KeyMint Protocol Bounds (0/128/129B + maxUsage=1 + X25519/Ed25519/MGF1)
    // =========================================================================
    private fun runProbeA6KeyMintBounds(teeKmVer: Int): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "KeyMint 协议边界 (128B/129B · 单次密钥 · X25519/Ed25519)",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AndroidKeyStore 不可用",
                evidence = "",
                code = "A6",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        val rng = SecureRandom()
        val aliases = listOf("hb_a6_ch0", "hb_a6_ch128", "hb_a6_ch129", "hb_a6_use1", "hb_a6_x25519", "hb_a6_ed25519")
        val hard = mutableListOf<String>()

        var ch0Ok = false
        var ch128Ok = false
        var ch129Rejected = false
        var use1Sign1Ok = false
        var use1Sign2Rejected = false
        var use1TagInTee = false
        var x25519Ok = false
        var x25519KuBad = false
        var ed25519Ok = false

        try {
            // 1. Challenge length exact bounds: 0B, 128B must succeed; 129B MUST be rejected!
            val p0 = runKeyProbe("hb_a6_ch0", isRsa = false, strongBox = false, challenge = ByteArray(0))
            ch0Ok = p0.ok && p0.keyDesc?.challenge?.isEmpty() == true
            val b128 = ByteArray(128).also { rng.nextBytes(it) }
            val p128 = runKeyProbe("hb_a6_ch128", isRsa = false, strongBox = false, challenge = b128)
            ch128Ok = p128.ok && p128.keyDesc?.challenge?.contentEquals(b128) == true
            val b129 = ByteArray(129).also { rng.nextBytes(it) }
            val p129 = runKeyProbe("hb_a6_ch129", isRsa = false, strongBox = false, challenge = b129)
            ch129Rejected = !p129.ok
            if (!ch129Rejected) {
                hard += "129B attestation challenge unexpectedly ACCEPTED (violates KeyMint 128B hard limit!)"
            }

            // 2. Single-use key: setMaxUsageCount(1) (API 31+)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runCatching {
                    val ch = ByteArray(16).also { rng.nextBytes(it) }
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpg.initialize(
                        KeyGenParameterSpec.Builder("hb_a6_use1", KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(ch)
                            .setMaxUsageCount(1)
                            .build(),
                    )
                    val kp = kpg.generateKeyPair()
                    val cert = ks.getCertificateChain("hb_a6_use1")?.firstOrNull() as? X509Certificate
                    val uKd = cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                    use1TagInTee = (uKd?.teeEnforced?.usageCountLimit == 1)
                    val priv = (ks.getKey("hb_a6_use1", null) as? PrivateKey) ?: kp.private
                    use1Sign1Ok = runCatching {
                        Signature.getInstance("SHA256withECDSA").run {
                            initSign(priv)
                            update(ch)
                            sign().isNotEmpty()
                        }
                    }.getOrDefault(false)
                    val sign2Ok = runCatching {
                        val p2 = (ks.getKey("hb_a6_use1", null) as? PrivateKey) ?: kp.private
                        Signature.getInstance("SHA256withECDSA").run {
                            initSign(p2)
                            update(ch)
                            sign().isNotEmpty()
                        }
                    }.getOrDefault(false)
                    use1Sign2Rejected = !sign2Ok
                    if (use1Sign1Ok && !use1Sign2Rejected) {
                        hard += "setMaxUsageCount(1) key signed TWICE without invalidation!"
                    }
                }
            }

            // 3. X25519 (PURPOSE_AGREE_KEY) & Ed25519 (API 33+ & KeyMint >= 200)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && teeKmVer >= 200) {
                runCatching {
                    val ch = ByteArray(16).also { rng.nextBytes(it) }
                    val kpgX = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpgX.initialize(
                        KeyGenParameterSpec.Builder("hb_a6_x25519", KeyProperties.PURPOSE_AGREE_KEY)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                            .setAttestationChallenge(ch)
                            .build(),
                    )
                    kpgX.generateKeyPair()
                    val cert = ks.getCertificateChain("hb_a6_x25519")?.firstOrNull() as? X509Certificate
                    if (cert != null) {
                        x25519Ok = true
                        val ku = cert.keyUsage
                        if (ku != null && ku.isNotEmpty() && ku[0]) {
                            x25519KuBad = true
                            hard += "X25519 PURPOSE_AGREE_KEY cert illegally asserts KeyUsage.digitalSignature!"
                        }
                    }
                }
                runCatching {
                    val ch = ByteArray(16).also { rng.nextBytes(it) }
                    val kpgE = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpgE.initialize(
                        KeyGenParameterSpec.Builder("hb_a6_ed25519", KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                            .setDigests(KeyProperties.DIGEST_NONE)
                            .setAttestationChallenge(ch)
                            .build(),
                    )
                    val kpE = kpgE.generateKeyPair()
                    val cert = ks.getCertificateChain("hb_a6_ed25519")?.firstOrNull() as? X509Certificate
                    if (cert != null) {
                        ed25519Ok = runCatching {
                            val sig = Signature.getInstance("Ed25519").run {
                                initSign(kpE.private); update(ch); sign()
                            }
                            Signature.getInstance("Ed25519").run {
                                initVerify(cert.publicKey); update(ch); verify(sig)
                            }
                        }.getOrDefault(false)
                    }
                }
            }
        } finally {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
        }

        val raw = JSONObject().apply {
            put("ch0Ok", ch0Ok)
            put("ch128Ok", ch128Ok)
            put("ch129Rejected", ch129Rejected)
            put("use1Sign1Ok", use1Sign1Ok)
            put("use1Sign2Rejected", use1Sign2Rejected)
            put("use1TagInTee", use1TagInTee)
            put("x25519Ok", x25519Ok)
            put("x25519KuBad", x25519KuBad)
            put("ed25519Ok", ed25519Ok)
        }.toString()

        val ev = "ch(0B=$ch0Ok,128B=$ch128Ok,129B_rej=$ch129Rejected) use1(s1=$use1Sign1Ok,s2_rej=$use1Sign2Rejected,teeTag=$use1TagInTee) " +
            "x25519=$x25519Ok ed25519=$ed25519Ok" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "KeyMint 协议边界 (128B/129B · 单次密钥 · X25519/Ed25519)",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "A6",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "KeyMint 协议边界 (128B/129B · 单次密钥 · X25519/Ed25519)",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "128B/129B 长度边界、单次密钥防复用与高阶曲线协议行为全部合规",
                evidence = ev,
                code = "A6",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    // =========================================================================
    // [A5] Phase 4A LAST: StrongBox Prohibited Algorithms + Concurrent Slot Limit & Pruning
    // =========================================================================
    private fun runProbeA5StrongBoxLimits(sbActive: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!sbActive || Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "StrongBox 硬件禁区算法与并发槽位/LRU 驱逐探测",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "设备无可用硬件 StrongBox，跳过 StrongBox 边界压测",
                evidence = "sbActive=$sbActive",
                code = "A5",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }

        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "StrongBox 硬件禁区算法与并发槽位/LRU 驱逐探测",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "KeyStore 不可用",
                evidence = "",
                code = "A5",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        val aliases = listOf("hb_a5_sb_p384", "hb_a5_sb_rsa4096", "hb_a5_sb_x25519", "hb_a5_sb_slots")
        val hard = mutableListOf<String>()
        var p384Accepted = false
        var rsa4096Accepted = false
        var x25519Accepted = false
        var sbSlotsOpened = 0
        var sbOp0Pruned = false
        var sbRefuseErr = ""

        try {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
            val ch = ByteArray(16).also { SecureRandom().nextBytes(it) }

            // 1. Prohibited StrongBox curves/sizes (KeyMint VTS MUST reject all 3!)
            p384Accepted = runCatching {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                kpg.initialize(
                    KeyGenParameterSpec.Builder("hb_a5_sb_p384", KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1"))
                        .setDigests(KeyProperties.DIGEST_SHA384)
                        .setAttestationChallenge(ch)
                        .setIsStrongBoxBacked(true)
                        .build(),
                )
                kpg.generateKeyPair()
                true
            }.getOrDefault(false)
            if (p384Accepted) hard += "StrongBox illegally accepted EC P-384 (software kmr-ta leak!)"

            rsa4096Accepted = runCatching {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
                kpg.initialize(
                    KeyGenParameterSpec.Builder("hb_a5_sb_rsa4096", KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                        .setAttestationChallenge(ch)
                        .setIsStrongBoxBacked(true)
                        .build(),
                )
                kpg.generateKeyPair()
                true
            }.getOrDefault(false)
            if (rsa4096Accepted) hard += "StrongBox illegally accepted RSA-4096 (software kmr-ta leak!)"

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                x25519Accepted = runCatching {
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpg.initialize(
                        KeyGenParameterSpec.Builder("hb_a5_sb_x25519", KeyProperties.PURPOSE_AGREE_KEY)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                            .setAttestationChallenge(ch)
                            .setIsStrongBoxBacked(true)
                            .build(),
                    )
                    kpg.generateKeyPair()
                    true
                }.getOrDefault(false)
                if (x25519Accepted) hard += "StrongBox illegally accepted X25519 (software kmr-ta leak!)"
            }

            // 2. Concurrent StrongBox operation slot & LRU pruning telemetry (always released in finally!)
            val openSigs = mutableListOf<Signature>()
            try {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                kpg.initialize(
                    KeyGenParameterSpec.Builder("hb_a5_sb_slots", KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setIsStrongBoxBacked(true)
                        .build(),
                )
                val kp = kpg.generateKeyPair()
                val priv = (ks.getKey("hb_a5_sb_slots", null) as? PrivateKey) ?: kp.private
                for (k in 1..8) {
                    try {
                        val s = Signature.getInstance("SHA256withECDSA")
                        s.initSign(priv)
                        openSigs += s
                        sbSlotsOpened = k
                    } catch (e: Throwable) {
                        sbRefuseErr = "${e.javaClass.simpleName}: ${e.message}"
                        break
                    }
                }
                if (openSigs.isNotEmpty()) {
                    val op0Ok = runCatching {
                        openSigs[0].update(ch)
                        openSigs[0].sign().isNotEmpty()
                    }.getOrDefault(false)
                    sbOp0Pruned = !op0Ok
                }
            } finally {
                // Immediately finish/drain all open StrongBox slots so hardware SE stays clean!
                for (i in openSigs.indices.reversed()) {
                    runCatching { openSigs[i].update(ch); openSigs[i].sign() }
                }
                openSigs.clear()
            }
        } finally {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
        }

        val raw = JSONObject().apply {
            put("p384Accepted", p384Accepted)
            put("rsa4096Accepted", rsa4096Accepted)
            put("x25519Accepted", x25519Accepted)
            put("sbSlotsOpened", sbSlotsOpened)
            put("sbOp0Pruned", sbOp0Pruned)
            put("sbRefuseErr", sbRefuseErr)
        }.toString()

        val ev = "prohibited(P384=$p384Accepted,RSA4096=$rsa4096Accepted,X25519=$x25519Accepted) " +
            "concurrent(opened=$sbSlotsOpened,op0Pruned=$sbOp0Pruned)" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return if (hard.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "StrongBox 硬件禁区算法与并发槽位/LRU 驱逐探测",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "A5",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "StrongBox 硬件禁区算法与并发槽位/LRU 驱逐探测",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "StrongBox 正确拒绝全部禁区算法，并发硬件槽位行为正常 (op0Pruned=$sbOp0Pruned)",
                evidence = ev,
                code = "A5",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    // =========================================================================
    // Helpers (Keygen, VINTF, APEX, Features, AKI/SKI, DER Parser)
    // =========================================================================
    private fun runKeyProbe(
        alias: String,
        isRsa: Boolean,
        strongBox: Boolean,
        challenge: ByteArray,
    ): ProbeAttempt {
        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
            .getOrElse { return ProbeAttempt(false, emptyList(), null, false, challenge, "KeyStore load: ${it.message}") }
        return try {
            runCatching { if (ks.containsAlias(alias)) ks.deleteEntry(alias) }
            val alg = if (isRsa) KeyProperties.KEY_ALGORITHM_RSA else KeyProperties.KEY_ALGORITHM_EC
            val kpg = KeyPairGenerator.getInstance(alg, "AndroidKeyStore")
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
            if (isRsa) {
                builder.setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                builder.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            } else {
                builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            }
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            val kp = kpg.apply { initialize(builder.build()) }.generateKeyPair()
            val rawChain = ks.getCertificateChain(alias)
                ?.mapNotNull { it as? X509Certificate }
                .orEmpty()
            if (rawChain.isEmpty()) {
                return ProbeAttempt(false, emptyList(), null, false, challenge, "empty cert chain")
            }

            val payload = ByteArray(64).also { SecureRandom().nextBytes(it) }
            val sigAlg = if (isRsa) "SHA256withRSA" else "SHA256withECDSA"
            val signOk = runCatching {
                val priv = (ks.getKey(alias, null) as? PrivateKey) ?: kp.private
                val sigBytes = Signature.getInstance(sigAlg).run {
                    initSign(priv)
                    update(payload)
                    sign()
                }
                Signature.getInstance(sigAlg).run {
                    initVerify(rawChain.first().publicKey)
                    update(payload)
                    verify(sigBytes)
                }
            }.getOrDefault(false)

            val extVal = rawChain.first().getExtensionValue(ATTESTATION_OID)
            val parsed = extVal?.let { parseKeyDescriptionFromExtension(it) }
            ProbeAttempt(true, rawChain, parsed, signOk, challenge, "")
        } catch (e: StrongBoxUnavailableException) {
            ProbeAttempt(false, emptyList(), null, false, challenge, "StrongBoxUnavailableException")
        } catch (t: Throwable) {
            ProbeAttempt(false, emptyList(), null, false, challenge, "${t.javaClass.simpleName}: ${t.message}")
        } finally {
            runCatching { if (ks.containsAlias(alias)) ks.deleteEntry(alias) }
        }
    }

    private fun detectFeatureVersion(pm: PackageManager, feature: String): Int {
        if (!pm.hasSystemFeature(feature)) return 0
        val versions = listOf(500, 400, 300, 200, 100, 41, 40)
        for (v in versions) {
            if (pm.hasSystemFeature(feature, v)) return v
        }
        return 1
    }

    private fun normalizeVendorApiLevel(raw: Int): Int =
        if (raw >= 202404) 35 + (raw - 202404) / 100 else raw

    private data class VintfScan(
        val hasTee: Boolean,
        val hasStrongBox: Boolean,
        val hasRkpTee: Boolean,
        val hasRkpSb: Boolean,
    )

    private fun scanVintfKeyMint(): VintfScan {
        var hasTee = false
        var hasSb = false
        var hasRkpTee = false
        var hasRkpSb = false
        val dirs = listOf(
            File("/vendor/etc/vintf/manifest"),
            File("/odm/etc/vintf/manifest"),
            File("/vendor/etc/vintf"),
            File("/odm/etc/vintf"),
        )
        for (d in dirs) {
            val files = runCatching { d.listFiles() }.getOrNull() ?: continue
            for (f in files) {
                if (!f.isFile || !f.name.endsWith(".xml")) continue
                val txt = runCatching { f.readText() }.getOrNull() ?: continue
                if (txt.contains("IKeyMintDevice/default") || txt.contains("IKeymasterDevice")) hasTee = true
                if (txt.contains("IKeyMintDevice/strongbox") || txt.contains("strongbox")) {
                    if (txt.contains("IKeyMintDevice") || txt.contains("IKeymasterDevice")) hasSb = true
                }
                if (txt.contains("IRemotelyProvisionedComponent/default")) hasRkpTee = true
                if (txt.contains("IRemotelyProvisionedComponent/strongbox")) hasRkpSb = true
            }
        }
        return VintfScan(hasTee, hasSb, hasRkpTee, hasRkpSb)
    }

    private fun countActiveApexPackages(): Int = runCatching {
        val f = File("/apex/apex-info-list.xml")
        if (!f.canRead()) return -1
        f.readText().split("<apex-info ").drop(1).count { it.contains("isActive=\"true\"") }
    }.getOrDefault(-1)

    private fun hasGms(pm: PackageManager): Boolean = runCatching {
        pm.getPackageInfo("com.google.android.gms", 0)
        true
    }.getOrDefault(false)

    private fun collectAospPropSet(field: String, buildVal: String): Set<String> {
        val candidates = listOf(
            "ro.product.${field}_for_attestation",
            "ro.product.vendor.$field",
            "ro.product.odm.$field",
            "ro.product.system.$field",
            "ro.product.$field",
        )
        return buildSet {
            if (buildVal.isNotEmpty()) add(buildVal)
            for (k in candidates) {
                val v = readSysProp(k)
                if (v.isNotEmpty()) add(v)
            }
        }
    }

    private fun extractSkiKeyIdHex(cert: X509Certificate): String? {
        val raw = cert.getExtensionValue(OID_SKI) ?: return null
        val outer = readDerTlv(raw, 0, raw.size) ?: return null
        val inner = readDerTlv(raw, outer.valueStart, outer.valueStart + outer.valueLen) ?: return null
        if (inner.tagClass != 0 || inner.tagNumber != 4 || inner.valueLen <= 0) return null
        return raw.copyOfRange(inner.valueStart, inner.valueStart + inner.valueLen).toHex()
    }

    private fun extractAkiKeyIdHex(cert: X509Certificate): String? {
        val raw = cert.getExtensionValue(OID_AKI) ?: return null
        val outer = readDerTlv(raw, 0, raw.size) ?: return null
        val seq = readDerTlv(raw, outer.valueStart, outer.valueStart + outer.valueLen) ?: return null
        if (seq.tagClass != 0 || seq.tagNumber != 16) return null
        var p = seq.valueStart
        val end = seq.valueStart + seq.valueLen
        while (p < end) {
            val child = readDerTlv(raw, p, end) ?: break
            // [0] IMPLICIT KeyIdentifier
            if (child.tagClass == 2 && child.tagNumber == 0 && child.valueLen > 0) {
                return raw.copyOfRange(child.valueStart, child.valueStart + child.valueLen).toHex()
            }
            p = child.nextOffset
        }
        return null
    }

    // =========================================================================
    // Strict Canonical ASN.1 DER Parser for Key Attestation Extension
    // =========================================================================
    private fun readDerTlv(buf: ByteArray, offset: Int, limit: Int): DerTlv? {
        if (offset >= limit) return null
        var p = offset
        val b0 = buf[p++].toInt() and 0xFF
        val tagClass = (b0 ushr 6) and 0x03
        val constructed = (b0 and 0x20) != 0
        var tagNum = b0 and 0x1F
        if (tagNum == 0x1F) {
            tagNum = 0
            var count = 0
            while (p < limit && count < 4) {
                val b = buf[p++].toInt() and 0xFF
                tagNum = (tagNum shl 7) or (b and 0x7F)
                count++
                if ((b and 0x80) == 0) break
            }
        }
        if (p >= limit) return null
        val lenByte = buf[p++].toInt() and 0xFF
        var nonCanonical = false
        val len: Int
        if ((lenByte and 0x80) == 0) {
            len = lenByte
        } else {
            val nBytes = lenByte and 0x7F
            if (nBytes == 0 || nBytes > 4 || p + nBytes > limit) return null
            var v = 0
            for (i in 0 until nBytes) {
                val b = buf[p++].toInt() and 0xFF
                if (i == 0 && b == 0) nonCanonical = true
                v = (v shl 8) or b
            }
            if (v < 128) nonCanonical = true
            len = v
        }
        if (p + len > limit || len < 0) return null
        return DerTlv(tagClass, constructed, tagNum, p, len, p + len, nonCanonical)
    }

    private fun readDerInt(buf: ByteArray, tlv: DerTlv): Long {
        if (tlv.valueLen <= 0 || tlv.valueLen > 8) return 0L
        return BigInteger(buf.copyOfRange(tlv.valueStart, tlv.valueStart + tlv.valueLen)).toLong()
    }

    private fun readDerUtf8(buf: ByteArray, tlv: DerTlv): String {
        if (tlv.valueLen <= 0) return ""
        return String(buf, tlv.valueStart, tlv.valueLen, Charsets.UTF_8)
    }

    private fun parseKeyDescriptionFromExtension(extOctetWrapped: ByteArray): ParsedKeyDescription {
        val outer = readDerTlv(extOctetWrapped, 0, extOctetWrapped.size)
            ?: return malformedKd("outer octet string missing")
        val seq = readDerTlv(extOctetWrapped, outer.valueStart, outer.valueStart + outer.valueLen)
            ?: return malformedKd("KeyDescription sequence missing")
        if (seq.tagClass != 0 || seq.tagNumber != 16) return malformedKd("root element not SEQUENCE")

        val items = mutableListOf<DerTlv>()
        var p = seq.valueStart
        val end = seq.valueStart + seq.valueLen
        while (p < end) {
            val child = readDerTlv(extOctetWrapped, p, end) ?: return malformedKd("truncated KeyDescription child")
            items += child
            p = child.nextOffset
        }
        if (items.size < 8) return malformedKd("KeyDescription has ${items.size} items (<8)")

        val attVer = readDerInt(extOctetWrapped, items[0]).toInt()
        val attSec = readDerInt(extOctetWrapped, items[1]).toInt()
        val kmVer = readDerInt(extOctetWrapped, items[2]).toInt()
        val kmSec = readDerInt(extOctetWrapped, items[3]).toInt()
        val challenge = extOctetWrapped.copyOfRange(items[4].valueStart, items[4].valueStart + items[4].valueLen)
        val swList = parseAuthList(extOctetWrapped, items[6])
        val teeList = parseAuthList(extOctetWrapped, items[7])

        return ParsedKeyDescription(
            attestationVersion = attVer,
            attestationSecurityLevel = attSec,
            keymasterVersion = kmVer,
            keymasterSecurityLevel = kmSec,
            challenge = challenge,
            swEnforced = swList,
            teeEnforced = teeList,
            derMalformed = false,
            derError = "",
        )
    }

    private fun parseAuthList(buf: ByteArray, seqTlv: DerTlv): ParsedAuthList {
        var strictlyAsc = true
        var outOrderDetail = ""
        var nonCanon = seqTlv.nonCanonicalLength
        var prevTag = -1

        val purposes = mutableListOf<Int>()
        var algorithm: Int? = null
        var keySize: Int? = null
        var ecCurve: Int? = null
        var rollbackResistance = false
        var usageCountLimit: Int? = null
        var origin: Int? = null
        var creationDateTime: Long? = null
        var rootOfTrust: ParsedRootOfTrust? = null
        var osVersion: Int? = null
        var osPatchLevel: Int? = null
        var bootPatchLevel: Int? = null
        var vendorPatchLevel: Int? = null
        val appPkgs = mutableListOf<Pair<String, Long>>()
        val appSigs = mutableListOf<String>()
        var attBrand: String? = null
        var attDevice: String? = null
        var attProduct: String? = null
        var attManufacturer: String? = null
        var attModel: String? = null
        var hasModuleHash = false
        var moduleHashHex = ""
        var moduleHashLen = 0

        var p = seqTlv.valueStart
        val end = seqTlv.valueStart + seqTlv.valueLen
        while (p < end) {
            val tagObj = readDerTlv(buf, p, end) ?: break
            if (tagObj.nonCanonicalLength) nonCanon = true
            if (tagObj.tagClass == 2) {
                val tn = tagObj.tagNumber
                if (tn <= prevTag) {
                    strictlyAsc = false
                    if (outOrderDetail.isEmpty()) outOrderDetail = "tag $tn after $prevTag"
                }
                prevTag = tn
                val inner = readDerTlv(buf, tagObj.valueStart, tagObj.valueStart + tagObj.valueLen)
                if (inner != null) {
                    if (inner.nonCanonicalLength) nonCanon = true
                    when (tn) {
                        1 -> {
                            var q = inner.valueStart
                            val qe = inner.valueStart + inner.valueLen
                            while (q < qe) {
                                val it = readDerTlv(buf, q, qe) ?: break
                                purposes += readDerInt(buf, it).toInt()
                                q = it.nextOffset
                            }
                        }
                        2 -> algorithm = readDerInt(buf, inner).toInt()
                        3 -> keySize = readDerInt(buf, inner).toInt()
                        10 -> ecCurve = readDerInt(buf, inner).toInt()
                        303 -> rollbackResistance = true
                        405 -> usageCountLimit = readDerInt(buf, inner).toInt()
                        701 -> creationDateTime = readDerInt(buf, inner)
                        702 -> origin = readDerInt(buf, inner).toInt()
                        704 -> rootOfTrust = parseRootOfTrust(buf, inner)
                        705 -> osVersion = readDerInt(buf, inner).toInt()
                        706 -> osPatchLevel = readDerInt(buf, inner).toInt()
                        709 -> parseAttestationAppId(buf, inner, appPkgs, appSigs)
                        710 -> attBrand = readDerUtf8(buf, inner)
                        711 -> attDevice = readDerUtf8(buf, inner)
                        712 -> attProduct = readDerUtf8(buf, inner)
                        716 -> attManufacturer = readDerUtf8(buf, inner)
                        717 -> attModel = readDerUtf8(buf, inner)
                        718 -> vendorPatchLevel = readDerInt(buf, inner).toInt()
                        719 -> bootPatchLevel = readDerInt(buf, inner).toInt()
                        724 -> {
                            hasModuleHash = true
                            moduleHashLen = inner.valueLen
                            moduleHashHex = buf.copyOfRange(inner.valueStart, inner.valueStart + inner.valueLen).toHex()
                        }
                        // Unknown future Android 17/18 tags silently skipped!
                    }
                }
            }
            p = tagObj.nextOffset
        }

        return ParsedAuthList(
            derStrictlyAscending = strictlyAsc,
            outOfOrderDetail = outOrderDetail,
            nonCanonicalDer = nonCanon,
            purposes = purposes,
            algorithm = algorithm,
            keySize = keySize,
            ecCurve = ecCurve,
            rollbackResistance = rollbackResistance,
            usageCountLimit = usageCountLimit,
            origin = origin,
            creationDateTime = creationDateTime,
            rootOfTrust = rootOfTrust,
            osVersion = osVersion,
            osPatchLevel = osPatchLevel,
            bootPatchLevel = bootPatchLevel,
            vendorPatchLevel = vendorPatchLevel,
            appIdPackages = appPkgs,
            appIdSigHashesHex = appSigs,
            attBrand = attBrand,
            attDevice = attDevice,
            attProduct = attProduct,
            attManufacturer = attManufacturer,
            attModel = attModel,
            hasModuleHash = hasModuleHash,
            moduleHashHex = moduleHashHex,
            moduleHashLen = moduleHashLen,
        )
    }

    private fun parseRootOfTrust(buf: ByteArray, seq: DerTlv): ParsedRootOfTrust? {
        val elems = mutableListOf<DerTlv>()
        var p = seq.valueStart
        val end = seq.valueStart + seq.valueLen
        while (p < end) {
            val e = readDerTlv(buf, p, end) ?: break
            elems += e
            p = e.nextOffset
        }
        if (elems.size < 3) return null
        val vbk = buf.copyOfRange(elems[0].valueStart, elems[0].valueStart + elems[0].valueLen)
        val locked = elems[1].valueLen > 0 && buf[elems[1].valueStart] != 0.toByte()
        val state = readDerInt(buf, elems[2]).toInt()
        val vbh = if (elems.size >= 4) {
            buf.copyOfRange(elems[3].valueStart, elems[3].valueStart + elems[3].valueLen)
        } else {
            null
        }
        return ParsedRootOfTrust(vbk, locked, state, vbh)
    }

    private fun parseAttestationAppId(
        buf: ByteArray,
        octet: DerTlv,
        outPkgs: MutableList<Pair<String, Long>>,
        outSigs: MutableList<String>,
    ) {
        val seq = readDerTlv(buf, octet.valueStart, octet.valueStart + octet.valueLen) ?: return
        var p = seq.valueStart
        val end = seq.valueStart + seq.valueLen
        val pkgSet = readDerTlv(buf, p, end) ?: return
        p = pkgSet.nextOffset
        val sigSet = readDerTlv(buf, p, end)

        var q = pkgSet.valueStart
        val qe = pkgSet.valueStart + pkgSet.valueLen
        while (q < qe) {
            val pkgSeq = readDerTlv(buf, q, qe) ?: break
            val nameTlv = readDerTlv(buf, pkgSeq.valueStart, pkgSeq.valueStart + pkgSeq.valueLen)
            val verTlv = nameTlv?.let { readDerTlv(buf, it.nextOffset, pkgSeq.valueStart + pkgSeq.valueLen) }
            if (nameTlv != null && verTlv != null) {
                val pkgName = String(buf, nameTlv.valueStart, nameTlv.valueLen, Charsets.UTF_8)
                val ver = readDerInt(buf, verTlv)
                outPkgs += pkgName to ver
            }
            q = pkgSeq.nextOffset
        }

        if (sigSet != null) {
            var s = sigSet.valueStart
            val se = sigSet.valueStart + sigSet.valueLen
            while (s < se) {
                val d = readDerTlv(buf, s, se) ?: break
                outSigs += buf.copyOfRange(d.valueStart, d.valueStart + d.valueLen).toHex()
                s = d.nextOffset
            }
        }
    }

    private fun malformedKd(err: String): ParsedKeyDescription {
        val empty = ParsedAuthList(
            false, err, true, emptyList(), null, null, null, false, null, null, null,
            null, null, null, null, null, emptyList(), emptyList(),
            null, null, null, null, null, false, "", 0,
        )
        return ParsedKeyDescription(-1, -1, -1, -1, ByteArray(0), empty, empty, true, err)
    }

    private fun hasVendorStrongBoxXml(): Boolean {
        val dirs = listOf("/vendor/etc/permissions", "/odm/etc/permissions", "/system/etc/permissions")
        for (d in dirs) {
            val files = runCatching { File(d).listFiles() }.getOrNull() ?: continue
            if (files.any { it.name.contains("strongbox", ignoreCase = true) }) return true
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun readOwnAppIdentity(context: Context): Pair<Long, List<String>> = runCatching {
        val pm = context.packageManager
        val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val ver = info.longVersionCode
        val signers = info.signingInfo?.let { si ->
            if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        }.orEmpty()
        ver to signers.map { sha256Hex(it.toByteArray()) }
    }.getOrDefault(0L to emptyList())

    private fun readSysProp(key: String): String = runCatching {
        val cls = Class.forName("android.os.SystemProperties")
        val m = cls.getMethod("get", String::class.java, String::class.java)
        (m.invoke(null, key, "") as? String)?.trim().orEmpty()
    }.getOrDefault("")

    private fun secLevelName(lvl: Int?): String = when (lvl) {
        0 -> "SOFTWARE"
        1 -> "TEE"
        2 -> "STRONGBOX"
        else -> "UNKNOWN($lvl)"
    }

    private fun bootStateName(s: Int?): String = when (s) {
        0 -> "VERIFIED"
        1 -> "SELF_SIGNED"
        2 -> "UNVERIFIED"
        3 -> "FAILED"
        else -> "UNKNOWN($s)"
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
