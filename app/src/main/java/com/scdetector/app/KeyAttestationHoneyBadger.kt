package com.scdetector.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.WrappedKeyEntry
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs
import kotlin.math.ln

/**
 * HoneyBadger v2.0 Certificate Chain, KeyMint & Keystore2 Suite (A1-A7).
 *
 * - Phase 2A (Consolidated): A1 (PURPOSE_ATTEST_KEY dual-engine split + cross-level),
 *   A2 (Google 2016-2026 roots + RFC 5280 AKI<->SKI + Factory EC-signing-RSA + TEE<->SB collision),
 *   A3 (Canonical DER + Tag 709/724 + /apex/apex-info-list.xml + Tag 710-717 + Vulkan GPU),
 *   A7 (RootOfTrust <-> vbmeta + OEM-safe same-partition SPL + Persistent K_sentinel ReAttest watchdog).
 * - Phase 3A (Segmented): A4 (Native libbinder_ndk IKeystoreService Stable AIDL metadata & singleton).
 * - Phase 4A (Segmented Serial): A6 (maxUsageCount=1 + 0/128/129B + X25519 KeyUsage + ORIGIN_IMPORTED) ->
 *   A5 (StrongBox prohibited algorithms RSA-4096 / X25519 / P-384).
 */
object KeyAttestationHoneyBadger {

    private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"
    private const val OID_SKI = "2.5.29.14"
    private const val OID_AKI = "2.5.29.35"
    private const val SENTINEL_ALIAS = "hb_sentinel_v2"
    private const val SHARED_ATTEST_KEY_ALIAS = "hb_a1_attest_key"
    private const val SHARED_USE1_ALIAS = "hb_a6_use1"
    private const val RKPD_SLOW_THRESHOLD_MS = 1500L
    private const val LEGACY_RSA_ROOT_SHA256 = "e8fa196314d2fa180a015007655712a8e43c92412c7e04f3e07134e11755f988"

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

    // TODO: Pin verified official Huawei CBG / Honor hardware attestation root DER SHA-256 hashes
    // once extracted directly from official OEM hardware root certificates (never invent placeholder hashes).
    private val LEGACY_QUALCOMM_PIXEL_CODENAMES = setOf(
        "sailfish", "marlin",         // Pixel 1 / XL
        "walleye", "taimen",          // Pixel 2 / XL
        "blueline", "crosshatch",     // Pixel 3 / XL
        "sargo", "bonito",            // Pixel 3a / XL
        "flame", "coral",             // Pixel 4 / XL
        "sunfish",                    // Pixel 4a
        "redfin", "bramble",          // Pixel 5 / 4a (5G)
        "barbet",                     // Pixel 5a (5G)
    )

    private val LEGACY_QUALCOMM_PIXEL_MODEL_REGEX =
        Regex("^pixel(\\s+(xl|[1-5]a?(\\s+xl|\\s*\\(5g\\)|\\s+5g)?))?$", RegexOption.IGNORE_CASE)

    // Process-lifetime immutable caches (saves ~300-600ms on repeated scans)
    @Volatile
    private var cachedCrlMap: Map<String, Pair<String, String>>? = null
    @Volatile
    private var cachedVintfScan: VintfScan? = null
    @Volatile
    private var cachedVendorSbXml: Boolean? = null

    internal data class DerTlv(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNumber: Int,
        val valueStart: Int,
        val valueLen: Int,
        val nextOffset: Int,
        val nonCanonicalLength: Boolean,
    )

    internal data class ParsedRootOfTrust(
        val verifiedBootKey: ByteArray,
        val deviceLocked: Boolean,
        val verifiedBootState: Int,
        val verifiedBootHash: ByteArray?,
        val nonCanonicalBool: Boolean = false,
    )

    internal data class ParsedAuthList(
        val derStrictlyAscending: Boolean,
        val outOfOrderDetail: String,
        val nonCanonicalDer: Boolean,
        val derTruncated: Boolean,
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

    internal data class ParsedKeyDescription(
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

    internal data class RkpProvisioningInfo(
        val certsIssued: Long?,
        val attestedEntity: String,
        val isLostDevice: Boolean?,
        val sysPatchLevel: Long?,
        val vbState: String,
        val certIndex: Int,
        val nonCanonicalDer: Boolean,
    )

    private data class ProbeAttempt(
        val ok: Boolean,
        val chain: List<X509Certificate>,
        val keyDesc: ParsedKeyDescription?,
        val signVerified: Boolean,
        val challenge: ByteArray,
        val error: String,
        val keyInfoSecLevel: Int = -1,
        val keyInfoOrigin: Int = -1,
        val keyInfoPurposes: Int = 0,
        val genStartMs: Long = 0L,
        val genEndMs: Long = 0L,
        val keystoreCharsJson: String = "",
    )

    private data class PreGeneratedUse1(
        val ok: Boolean,
        val challenge: ByteArray,
        val keyDesc: ParsedKeyDescription?,
        val privateKey: PrivateKey?,
    )

    internal fun shouldUseRkpdBypassAttestKey(
        teeEc1GenMs: Long,
        sharedAttestReady: Boolean,
    ): Boolean = sharedAttestReady && teeEc1GenMs >= RKPD_SLOW_THRESHOLD_MS

    fun run(
        context: Context,
        onlyCodes: Set<String>? = null,
        onStatusHint: ((String) -> Unit)? = null,
    ): Pair<AttestationTelemetry, List<HoneyBadgerFinding>> {
        val findings = mutableListOf<HoneyBadgerFinding>()
        val rng = SecureRandom()
        fun want(code: String): Boolean = onlyCodes == null || code in onlyCodes

        // Query system features, VINTF XML, and normalized vendor API level
        val pm = context.packageManager
        val teeFeatVer = detectFeatureVersion(pm, PackageManager.FEATURE_HARDWARE_KEYSTORE)
        val hasSbFeature = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val sbFeatVer = if (hasSbFeature) detectFeatureVersion(pm, PackageManager.FEATURE_STRONGBOX_KEYSTORE) else 0
        val hasAppAttestKey = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            pm.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY)
        val vendorSbXml = hasVendorStrongBoxXml()
        val vintfInfo = scanVintfKeyMint()
        val firstApiLevel = readSysProp("ro.product.first_api_level").toIntOrNull()
            ?: readSysProp("ro.board.first_api_level").toIntOrNull() ?: 0
        val rawVendorApi = readSysProp("ro.vendor.api_level").toIntOrNull() ?: 0
        val normVendorApi = normalizeVendorApiLevel(rawVendorApi)

        // Phase 3A Native Binder & Vulkan GPU (also feeds A3 GPU cross-check & A9 SoC gate)
        val needBinder = want("A2") || want("A3") || want("A4") || want("A9") || onlyCodes == null
        val binderRaw = if (needBinder) runCatching { ProbeBridge.nativeRunKeystoreBinderProbe() }.getOrElse { "{}" } else "{}"
        val binderJson = runCatching { JSONObject(binderRaw) }.getOrElse { JSONObject() }

        // Reuse single loaded AndroidKeyStore instance across sequential Phase 2A/4A checks
        val sharedKs = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()

        // Phase 2A Consolidated Standard Key Matrix (skip entirely if only A4 or A9 was requested!)
        val needKeyMatrix = onlyCodes == null || listOf("A1", "A2", "A3", "A5", "A7", "A8", "A10").any { it in onlyCodes }
        val needSecondEc = needKeyMatrix && (onlyCodes == null || want("A2") || want("A3"))
        val needRsa = needKeyMatrix && (onlyCodes == null || want("A2") || want("A7") || want("A8"))
        val needSb = needKeyMatrix && (onlyCodes == null || want("A1") || want("A2") || want("A5") || want("A7") || want("A8"))
        val needSharedAttestKey = hasAppAttestKey && (onlyCodes == null || want("A1") || want("A10") || want("A6") || want("A3"))
        val needPreUse1 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && (onlyCodes == null || want("A6"))
        val needPreSentinel = (onlyCodes == null || want("A7")) &&
            sharedKs != null && !runCatching { sharedKs.containsAlias(SENTINEL_ALIAS) }.getOrDefault(true)

        val emptyAttempt = ProbeAttempt(false, emptyList(), null, false, ByteArray(0), "skipped")
        val c1 = ByteArray(32).also { rng.nextBytes(it) }
        val c2 = ByteArray(32).also { rng.nextBytes(it) }
        val c3 = ByteArray(32).also { rng.nextBytes(it) }
        val c4 = ByteArray(32).also { rng.nextBytes(it) }
        val chAttestShared = ByteArray(32).also { rng.nextBytes(it) }
        val chUse1Pre = ByteArray(16).also { rng.nextBytes(it) }

        var sharedAttestCreated = false
        var preUse1Consumed = false
        val keygenPool = Executors.newFixedThreadPool(5)

        try {
            // Overlap independent direct-attested keygens (no open op handles, zero TEE slot contention).
            // Eliminates 100%-duplicate A10 keys and overlaps rkpd network fallback timeouts on restricted networks!
            val ec1Future = if (needKeyMatrix) {
                keygenPool.submit(Callable {
                    runKeyProbe(
                        alias = "hb_tee_ec_1",
                        isRsa = false,
                        strongBox = false,
                        challenge = c1,
                        sharedKs = null,
                        captureKeyChars = (onlyCodes == null || want("A10")),
                    )
                })
            } else {
                null
            }
            val rsaFuture = if (needRsa) {
                keygenPool.submit(Callable {
                    runKeyProbe("hb_tee_rsa_1", isRsa = true, strongBox = false, challenge = c3, sharedKs = null)
                })
            } else {
                null
            }
            val sbFuture = if (needSb) {
                keygenPool.submit(Callable {
                    // Even when StrongBox is NOT declared, probe once to catch CustomMyKeymint fallback!
                    runKeyProbe("hb_sb_ec_1", isRsa = false, strongBox = true, challenge = c4, sharedKs = null)
                })
            } else {
                null
            }
            val attestKeyFuture = if (needSharedAttestKey) {
                keygenPool.submit(Callable {
                    runCatching {
                        val ksLocal = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                        if (ksLocal.containsAlias(SHARED_ATTEST_KEY_ALIAS)) {
                            ksLocal.deleteEntry(SHARED_ATTEST_KEY_ALIAS)
                        }
                        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpg.initialize(
                            KeyGenParameterSpec.Builder(SHARED_ATTEST_KEY_ALIAS, KeyProperties.PURPOSE_ATTEST_KEY)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setAttestationChallenge(chAttestShared)
                                .build(),
                        )
                        kpg.generateKeyPair()
                        ksLocal.containsAlias(SHARED_ATTEST_KEY_ALIAS)
                    }.getOrDefault(false)
                })
            } else {
                null
            }
            val use1Future = if (needPreUse1) {
                keygenPool.submit(Callable {
                    runCatching {
                        val ksLocal = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                        if (ksLocal.containsAlias(SHARED_USE1_ALIAS)) {
                            ksLocal.deleteEntry(SHARED_USE1_ALIAS)
                        }
                        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpg.initialize(
                            KeyGenParameterSpec.Builder(SHARED_USE1_ALIAS, KeyProperties.PURPOSE_SIGN)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(chUse1Pre)
                                .setMaxUsageCount(1)
                                .build(),
                        )
                        val kp = kpg.generateKeyPair()
                        val cert = ksLocal.getCertificateChain(SHARED_USE1_ALIAS)?.firstOrNull() as? X509Certificate
                        val uKd = cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                        PreGeneratedUse1(ok = true, challenge = chUse1Pre, keyDesc = uKd, privateKey = kp.private)
                    }.getOrNull()
                })
            } else {
                null
            }
            val sentinelPreFuture = if (needPreSentinel) {
                keygenPool.submit(Callable {
                    runCatching {
                        val fixedChallenge = "HoneyBadger-Sentinel-v2-Immutability".toByteArray(Charsets.UTF_8)
                        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpg.initialize(
                            KeyGenParameterSpec.Builder(SENTINEL_ALIAS, KeyProperties.PURPOSE_SIGN)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(fixedChallenge)
                                .build(),
                        )
                        kpg.generateKeyPair()
                        true
                    }.getOrDefault(false)
                })
            } else {
                null
            }

            val teeEc1 = ec1Future?.let { runCatching { it.get() }.getOrElse { emptyAttempt } } ?: emptyAttempt
            val teeRsa = rsaFuture?.let { runCatching { it.get() }.getOrElse { emptyAttempt } } ?: emptyAttempt
            val sbAttempt = sbFuture?.let { runCatching { it.get() }.getOrElse { emptyAttempt } } ?: emptyAttempt
            sharedAttestCreated = attestKeyFuture?.let { runCatching { it.get() }.getOrDefault(false) } ?: false
            val preUse1 = use1Future?.let { runCatching { it.get() }.getOrNull() }
            val preSentinelCreated = sentinelPreFuture?.let { runCatching { it.get() }.getOrDefault(false) } ?: false
            keygenPool.shutdown()

            val teeEc1GenMs = (teeEc1.genEndMs - teeEc1.genStartMs).coerceAtLeast(0L)
            val sbGenMs = (sbAttempt.genEndMs - sbAttempt.genStartMs).coerceAtLeast(0L)
            val rkpdSlowFallback = shouldUseRkpdBypassAttestKey(teeEc1GenMs, sharedAttestCreated)
            val sbRkpdSlowFallback = sbAttempt.ok && sbGenMs >= RKPD_SLOW_THRESHOLD_MS
            val rkpdBypassAttestAlias = if (rkpdSlowFallback) SHARED_ATTEST_KEY_ALIAS else null
            if (rkpdSlowFallback) {
                onStatusHint?.invoke("rkpd_fallback")
            }

            val teeEc2 = if (needSecondEc) {
                runCatching { Thread.sleep(6L) }
                runKeyProbe(
                    alias = "hb_tee_ec_2",
                    isRsa = false,
                    strongBox = false,
                    challenge = c2,
                    sharedKs = sharedKs,
                    attestKeyAlias = rkpdBypassAttestAlias,
                )
            } else {
                emptyAttempt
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

        // Compute rootClass UNCONDITIONALLY before A2/A8 so single-probe runs (onlyCodes=setOf("A8")) never FP!
        val oemManufacturer = readSysProp("ro.product.manufacturer").ifEmpty { Build.MANUFACTURER.orEmpty() }
        val oemBrand = readSysProp("ro.product.brand").ifEmpty { Build.BRAND.orEmpty() }
        val primaryRoot = primary.chain.lastOrNull()
        val primaryRootDerHash = primaryRoot?.let { sha256Hex(it.encoded) }.orEmpty()
        val primaryRootSerialHex = primaryRoot?.serialNumber?.toString(16)?.lowercase().orEmpty()
        val primaryRootSubject = primaryRoot?.subjectX500Principal?.name.orEmpty()
        val isOfficialGoogleHw = primaryRoot != null && primaryRootDerHash in GOOGLE_HARDWARE_ROOT_DER_SHA256
        val isSoftwareRoot = primaryRoot != null && (primaryRootSerialHex in GOOGLE_SOFTWARE_ROOT_SERIALS ||
            KNOWN_TEST_ROOT_MARKERS.any { primaryRootSubject.contains(it, ignoreCase = true) })
        // Support BOTH Huawei & Honor (even if user sideloaded GMS/MicroG on CN ROM); require
        // Subject/Issuer consistency, valid self-signed RSA/EC CA constraints, and non-test markers.
        // Because official Huawei CBG / Honor root DER SHA-256 hashes are NOT yet pinned, this is
        // strictly classified as UNPINNED_OEM_ROOT (never NATIVE_GREEN or A2 CLEAN).
        val isUnpinnedOemRoot = !isOfficialGoogleHw && !isSoftwareRoot &&
            isVerifiedHuaweiHonorOemRoot(oemManufacturer, oemBrand, primaryRoot)
        val rootClass = when {
            primaryRoot == null -> "UNAVAILABLE"
            isOfficialGoogleHw -> "Google Official Hardware Root"
            isUnpinnedOemRoot -> "UNPINNED_OEM_ROOT (Huawei/Honor CBG)"
            isSoftwareRoot -> "AOSP Software / Test Root"
            else -> "Unknown / Custom Root"
        }

        // =====================================================================
        // [A2] Cryptographic Chain, Root CA Pinning, AKI<->SKI, Factory EC-signing-RSA & Multi-Key Matrix
        // =====================================================================
        if (want("A2")) {
            val t0 = System.nanoTime()
            if (!primary.ok || primary.chain.isEmpty()) {
                val isUnprovOrOfflineRkp = isUnprovisionedOrOfflineRkpError(primary.error)
                findings += HoneyBadgerFinding(
                    id = "att_chain_root",
                    domain = "attestation",
                    title = "硬件证书链签名与信任根校验",
                    tier = 1,
                    score = if (isUnprovOrOfflineRkp) 0 else 45,
                    verdict = if (isUnprovOrOfflineRkp) "UNAVAILABLE" else "SUSPICIOUS",
                    summary = if (isUnprovOrOfflineRkp) {
                        "Keystore 未预置证明密钥或纯 RKP 离线无网 (code -74 / 24 OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY)"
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
                val rootDerHash = primaryRootDerHash

                val chainErrors = mutableListOf<String>()
                var akiSkiPairsChecked = 0
                fun verifyChainIntegrity(label: String, attempt: ProbeAttempt) {
                    if (!attempt.ok || attempt.chain.isEmpty()) return
                    val ch = attempt.chain
                    val rt = ch.last()
                    if (!attempt.signVerified) chainErrors += "$label leaf PrivateKey sign/verify FAILED"
                    if (attempt.keyDesc != null && !attempt.keyDesc.challenge.contentEquals(attempt.challenge)) {
                        chainErrors += "$label challenge binding mismatch"
                    }
                    for (i in 0 until ch.lastIndex) {
                        val child = ch[i]
                        val parent = ch[i + 1]
                        if (child.issuerX500Principal != parent.subjectX500Principal) {
                            chainErrors += "$label cert[$i].issuer != cert[${i + 1}].subject"
                        }
                        runCatching { child.verify(parent.publicKey) }.onFailure {
                            chainErrors += "$label cert[$i] signature verify failed: ${it.javaClass.simpleName}"
                        }
                        if (parent.basicConstraints < 0) {
                            chainErrors += "$label cert[${i + 1}] missing BasicConstraints cA=true"
                        }
                        val childAki = extractAkiKeyIdHex(child)
                        val parentSki = extractSkiKeyIdHex(parent)
                        if (childAki != null && parentSki != null) {
                            akiSkiPairsChecked++
                            if (childAki != parentSki) {
                                chainErrors += "$label cert[$i].AKI(${childAki.take(12)}) != cert[${i + 1}].SKI(${parentSki.take(12)})"
                            }
                        }
                    }
                    runCatching { rt.verify(rt.publicKey) }.onFailure {
                        chainErrors += "$label root self-signature verify failed"
                    }
                    val rtHash = sha256Hex(rt.encoded)
                    if (isOfficialGoogleHw && rtHash !in GOOGLE_HARDWARE_ROOT_DER_SHA256) {
                        chainErrors += "$label chain not anchored to Google Official Hardware Root (${rtHash.take(12)}..)"
                    } else if (isUnpinnedOemRoot && !isVerifiedHuaweiHonorOemRoot(oemManufacturer, oemBrand, rt)) {
                        chainErrors += "$label chain root failed Huawei/Honor OEM CA consistency checks (${rtHash.take(12)}..)"
                    }
                }

                verifyChainIntegrity("primary", primary)
                if (teeRsa.ok && teeRsa !== primary) verifyChainIntegrity("teeRsa", teeRsa)
                if (sbAttempt.ok && sbAttempt !== primary) verifyChainIntegrity("strongBox", sbAttempt)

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
                    chainErrors.isNotEmpty() || (!isOfficialGoogleHw && !isUnpinnedOemRoot) -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "硬件证书链签名与信任根校验",
                        tier = 1,
                        score = 70,
                        verdict = "DETECTED",
                        summary = if (!isOfficialGoogleHw && !isUnpinnedOemRoot) {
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

                    isUnpinnedOemRoot -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "硬件证书链签名与信任根校验",
                        tier = 2,
                        score = 0,
                        verdict = "UNAVAILABLE",
                        summary = "华为/荣耀 OEM 根证书尚未内置官方 SHA-256 指纹锚定 (UNPINNED_OEM_ROOT)，证书链逐级验签与 CA 约束通过但根锚定校验不可用",
                        evidence = ev,
                        code = "A2",
                        phase = 2,
                        durationUs = dur,
                        rawEvidence = rawA2,
                    )

                    else -> findings += HoneyBadgerFinding(
                        id = "att_chain_root",
                        domain = "attestation",
                        title = "硬件证书链签名与信任根校验",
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
            var sbLivenessOk = false
            var sbLivenessSecLevel = -1
            var sbLivenessErr = ""
            var sbAttestUnprovisioned = false
            val binderSbHealthy = binderJson.optBoolean("sbOk", false) &&
                binderJson.optString("sbHash", "").let { it.length >= 32 && it == binderJson.optString("svcHash", "") }

            if ((vendorSbXml || vintfInfo.hasStrongBox) && !hasSbFeature) {
                hardBreak = true
                anomalies += "StrongBox declared in vendor XML/VINTF (xml=$vendorSbXml,vintf=${vintfInfo.hasStrongBox}) yet hasSystemFeature(STRONGBOX)=false (StrongBox mask!)"
            }
            if (hasSbFeature && !sbAttempt.ok) {
                // Distinguish genuine CN-ROM / offline RKP-only unprovisioned StrongBox from broken/spoofed StrongBox:
                // Probe non-attested StrongBox keygen & KeyInfo.securityLevel == STRONGBOX (2)!
                val live = runStrongBoxLivenessProbe()
                sbLivenessOk = live.first
                sbLivenessSecLevel = live.second
                sbLivenessErr = live.third

                if (sbLivenessOk && sbLivenessSecLevel in 0..1) {
                    // Non-attested StrongBox key silently downgraded to SOFTWARE/TEE!
                    hardBreak = true
                    anomalies += "StrongBox non-attested key silently downgraded to ${secLevelName(sbLivenessSecLevel)}"
                } else if (sbLivenessOk || (vintfInfo.hasRkpSb && binderSbHealthy)) {
                    // Real hardware StrongBox SE is alive (liveness or AIDL v6 match); only attestation keys are unprovisioned (CN-ROM / offline RKP-only!)
                    sbAttestUnprovisioned = true
                    notes += "SB_attest=UNPROVISIONED_RKP(liveness=$sbLivenessOk,sec=${secLevelName(sbLivenessSecLevel)},aidl=$binderSbHealthy,err=${sbAttempt.error})"
                } else {
                    hardBreak = true
                    anomalies += "device declares FEATURE_STRONGBOX_KEYSTORE=$sbFeatVer yet StrongBox keygen & liveness both failed (att=${sbAttempt.error}; live=$sbLivenessErr)"
                }
            }
            if (!hasSbFeature && !vendorSbXml && !vintfInfo.hasStrongBox && sbAttempt.ok) {
                hardBreak = true
                anomalies += "device has NO StrongBox feature/VINTF yet StrongBox keygen succeeded (synthetic StrongBox fallback)"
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
                    anomalies += "TEE and StrongBox chains share IDENTICAL intermediate CA (single-keybox reuse)"
                }
                val sbSec = sbAttempt.keyDesc?.attestationSecurityLevel
                val sbKmSec = sbAttempt.keyDesc?.keymasterSecurityLevel
                if (sbSec != 2 || sbKmSec != 2) {
                    hardBreak = true
                    anomalies += "StrongBox key returned non-StrongBox level (att=${secLevelName(sbSec)}, km=${secLevelName(sbKmSec)})"
                }
                val normSbFeat = normalizeKeyMintGeneration(sbFeatVer)
                val normSbKm = normalizeKeyMintGeneration(sbKmVer)
                if (sbFeatVer > 0 && sbKmVer > 0 && normSbFeat != normSbKm) {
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
                put("sbAttestUnprovisioned", sbAttestUnprovisioned)
                put("sbLivenessOk", sbLivenessOk)
                put("sbLivenessSecLevel", sbLivenessSecLevel)
                put("binderSbHealthy", binderSbHealthy)
                if (sbAttempt.error.isNotEmpty()) put("sbAttestErr", sbAttempt.error)
                if (sbLivenessErr.isNotEmpty()) put("sbLivenessErr", sbLivenessErr)
            }.toString()

            val ev = "EC1=${teeEc1.ok} RSA=${teeRsa.ok} SB=${sbAttempt.ok}(feat=$sbFeatVer,xml=$vendorSbXml,vintf=${vintfInfo.hasStrongBox})" +
                (if (notes.isNotEmpty()) " | ${notes.joinToString("; ")}" else "") +
                (if (anomalies.isNotEmpty()) " | ANOM=${anomalies.joinToString("; ")}" else "")

            val durM = (System.nanoTime() - tM) / 1000L
            when {
                hardBreak -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与安全芯片声明一致性",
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
                    title = "多密钥矩阵与安全芯片声明一致性",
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

                !primary.ok || primary.chain.isEmpty() -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与安全芯片声明一致性",
                    tier = 1,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "主硬件证明密钥链不可用（未预置或纯 RKP 离线待联网），跳过多密钥矩阵与中间证书隔离校验",
                    evidence = ev,
                    code = "A2",
                    phase = 2,
                    durationUs = durM,
                    rawEvidence = rawMatrix,
                )

                else -> findings += HoneyBadgerFinding(
                    id = "att_multikey_matrix",
                    domain = "attestation",
                    title = "多密钥矩阵与安全芯片声明一致性",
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
            findings += runProbeA1AttestKeySplit(
                teeNorm = teeEc1,
                teeKmVer = teeKmVer,
                sbOk = sbAttempt.ok,
                hasAppAttestKey = hasAppAttestKey,
                sharedKs = sharedKs,
                preCreatedAttestAlias = if (sharedAttestCreated) SHARED_ATTEST_KEY_ALIAS else null,
            )
        }

        // =====================================================================
        // [A3] Strict Canonical DER + Tag 709/724 + DeviceProps (Tag 710-717) + Vulkan GPU
        // =====================================================================
        val derValid = kd != null && !kd.derMalformed &&
            kd.teeEnforced.derStrictlyAscending && kd.swEnforced.derStrictlyAscending &&
            !kd.teeEnforced.nonCanonicalDer && !kd.swEnforced.nonCanonicalDer
        if (want("A3")) {
            findings += evaluateA3DerAndDeviceProps(
                context = context,
                primary = primary,
                teeEc1 = teeEc1,
                teeEc2 = teeEc2,
                kd = kd,
                teeKmVer = teeKmVer,
                firstApiLevel = firstApiLevel,
                binderJson = binderJson,
                sharedKs = sharedKs,
                rkpdBypassAttestAlias = rkpdBypassAttestAlias,
            )
        }

        // =====================================================================
        // [A4] Native libbinder_ndk IKeystoreService Stable AIDL Metadata & Singleton
        // =====================================================================
        if (want("A4")) {
            findings += evaluateA4KeystoreBinder(binderRaw, binderJson, hasSbFeature || vintfInfo.hasStrongBox)
        }

        // =====================================================================
        // [A7] RootOfTrust <-> vbmeta / Same-Partition SPL / Cross-Key RoT + Persistent K_sentinel
        // =====================================================================
        val vbkHex = rot?.verifiedBootKey?.toHex().orEmpty()
        val vbhHex = rot?.verifiedBootHash?.toHex().orEmpty()
        val vbStateName = bootStateName(rot?.verifiedBootState)
        if (want("A7")) {
            findings += evaluateA7RotAndSpl(
                kd, rot, vbkHex, vbhHex, vbStateName,
                propVbState, propFlashLocked, propVbDevState, propVbDigest, propVbPubKeyDigest,
                propBootPatch, propVendorPatch,
                teeEc1, teeRsa, sbAttempt,
                isOfficialGoogleHw,
                primaryUnprovOrOffline = (!primary.ok && primary.chain.isEmpty() && isUnprovisionedOrOfflineRkpError(primary.error)),
                primaryErr = primary.error,
            )
            findings += runProbeA7SentinelWatchdog(context, sharedKs, preCreatedFreshly = preSentinelCreated)
        }

        // =====================================================================
        // [A6] Phase 4A FIRST: KeyMint Protocol Bounds (0/128/129B + maxUsage=1 + X25519 + Imported)
        // =====================================================================
        var a6DirectUse1Kd: ParsedKeyDescription? = null
        if (want("A6")) {
            val (a6Finding, u1Kd) = runProbeA6KeyMintBounds(
                teeKmVer = teeKmVer,
                sharedKs = sharedKs,
                rkpdBypassAttestAlias = rkpdBypassAttestAlias,
                preUse1 = preUse1,
            )
            preUse1Consumed = true
            a6DirectUse1Kd = u1Kd
            findings += a6Finding
        }

        // =====================================================================
        // [A5] Phase 4A LAST: StrongBox Prohibited Algorithms
        // =====================================================================
        if (want("A5")) {
            findings += runProbeA5StrongBoxLimits(
                sbActive = hasSbFeature && sbAttempt.ok,
                sharedKs = sharedKs,
                sbRkpdSlowFallback = sbRkpdSlowFallback,
            )
        }

        // =====================================================================
        // [A9] Phase 4A OMK / Keystore2 Native Binder Honeypot Oracle (OMK-1/2/4/5 + A9+)
        //      Runs BEFORE A8 so any T1 break automatically flags SPOOFED_GREEN (eGreen)
        // =====================================================================
        if (want("A9")) {
            findings += runProbeA9OmkBinderOracle(binderJson, teeKmVer)
        }

        // =====================================================================
        // [A10] Phase 4A KeyMint VTS Characteristics & Wrapped-Import / Usage Differential
        //       (H1 cert==chars, H1b EC==AES chars, H3a importWrappedKey diff, H4a maxUsage=1 diff)
        // =====================================================================
        if (want("A10")) {
            findings += runProbeA10CharAndWrapDiff(
                context = context,
                sharedKs = sharedKs,
                primaryEc = if (teeEc1.ok && teeEc1.keystoreCharsJson.isNotEmpty()) teeEc1 else null,
                sharedAttestAlias = if (sharedAttestCreated) SHARED_ATTEST_KEY_ALIAS else null,
                a6DirectUse1Kd = a6DirectUse1Kd,
            )
        }

        // =====================================================================
        // [A8] RKP ProvisioningInfo (OID .30) + Google Official CRL + API 36 MODULE_HASH + eGreen/fOrange
        // =====================================================================
        val a8Res = if (want("A8") || onlyCodes == null) {
            runCatching {
                evaluateA8RkpCrlAndBootClass(
                    context = context,
                    primary = primary,
                    teeEc1 = teeEc1,
                    teeRsa = teeRsa,
                    sbAttempt = sbAttempt,
                    kd = kd,
                    rot = rot,
                    rootClass = rootClass,
                    teeKmVer = teeKmVer,
                    vintfRkpTee = vintfInfo.hasRkpTee,
                    propVbState = propVbState,
                    propFlashLocked = propFlashLocked,
                    propVbDevState = propVbDevState,
                    priorFindings = findings,
                )
            }.getOrElse { e ->
                A8Result(
                    finding = HoneyBadgerFinding(
                        id = "att_rkp_crl_egreen",
                        domain = "attestation",
                        title = "远程配置、证书吊销与启动态判别",
                        tier = 1,
                        score = 0,
                        verdict = "UNAVAILABLE",
                        summary = "A8 解析异常: ${e.javaClass.simpleName}",
                        evidence = e.message ?: "",
                        code = "A8",
                        phase = 2,
                    ),
                    bootStateClass = "UNAVAILABLE",
                    rkpVbState = "",
                    rkpAttestedEntity = "",
                    crlStatus = "UNAVAILABLE",
                )
            }
        } else {
            A8Result(
                finding = HoneyBadgerFinding(
                    id = "att_rkp_crl_egreen",
                    domain = "attestation",
                    title = "",
                    tier = 1,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "",
                    evidence = "",
                    code = "A8",
                ),
                bootStateClass = "UNKNOWN",
                rkpVbState = "",
                rkpAttestedEntity = "",
                crlStatus = "SKIPPED",
            )
        }
        if (want("A8")) {
            findings += a8Res.finding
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
            bootStateClass = a8Res.bootStateClass,
            rkpVbState = a8Res.rkpVbState,
            rkpAttestedEntity = a8Res.rkpAttestedEntity,
            crlStatus = a8Res.crlStatus,
        )

        return telemetry to findings
        } finally {
            keygenPool.shutdownNow()
            if (sharedAttestCreated && sharedKs != null) {
                runCatching { if (sharedKs.containsAlias(SHARED_ATTEST_KEY_ALIAS)) sharedKs.deleteEntry(SHARED_ATTEST_KEY_ALIAS) }
            }
            if (!preUse1Consumed && sharedKs != null) {
                runCatching { if (sharedKs.containsAlias(SHARED_USE1_ALIAS)) sharedKs.deleteEntry(SHARED_USE1_ALIAS) }
            }
        }
    }

    // =========================================================================
    // [A1] PURPOSE_ATTEST_KEY Dual-Engine Split-Brain & Cross-Level Isolation
    // =========================================================================
    private fun runProbeA1AttestKeySplit(
        teeNorm: ProbeAttempt,
        teeKmVer: Int,
        sbOk: Boolean,
        hasAppAttestKey: Boolean,
        sharedKs: KeyStore?,
        preCreatedAttestAlias: String? = null,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || teeKmVer < 100 || !teeNorm.ok) {
            return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "证明密钥双引擎一致性与跨级隔离",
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
        if (!hasAppAttestKey) {
            val rawUnavail = JSONObject().apply {
                put("hasAppAttestKey", false)
                put("sdkInt", Build.VERSION.SDK_INT)
                put("teeKmVer", teeKmVer)
            }.toString()
            return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "证明密钥双引擎一致性与跨级隔离",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "设备未声明 FEATURE_KEYSTORE_APP_ATTEST_KEY 特性，跳过自建证明密钥校验",
                evidence = "SDK=${Build.VERSION.SDK_INT} kmVer=$teeKmVer hasAppAttestKey=false",
                code = "A1",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = rawUnavail,
            )
        }

        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_attest_key_split",
                domain = "attestation",
                title = "证明密钥双引擎一致性与跨级隔离",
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
        val aliasAtt = preCreatedAttestAlias ?: SHARED_ATTEST_KEY_ALIAS
        val ownsAttestKey = (preCreatedAttestAlias == null)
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
        var attLeafHasCa = false
        var attLeafHasKeyCertSign = false
        var attHasPurpose7 = false
        var oemX509Quirk = false

        try {
            val preClean = if (ownsAttestKey) listOf(aliasAtt, aliasChild, aliasMix, aliasCrossSb) else listOf(aliasChild, aliasMix, aliasCrossSb)
            preClean.forEach {
                runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) }
            }

            // 1. Generate K_attest (PURPOSE_ATTEST_KEY ONLY) unless pre-created in Phase 2A parallel batch
            if (ownsAttestKey || !ks.containsAlias(aliasAtt)) {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                kpg.initialize(
                    KeyGenParameterSpec.Builder(aliasAtt, KeyProperties.PURPOSE_ATTEST_KEY)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setAttestationChallenge(chAttest)
                        .build(),
                )
                kpg.generateKeyPair()
            }
            val attChain = ks.getCertificateChain(aliasAtt)?.mapNotNull { it as? X509Certificate }.orEmpty()
            val attLeaf = attChain.firstOrNull()
            val attKd = attLeaf?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
            attestOk = attLeaf != null

            if (attLeaf != null) {
                attLeafHasCa = attLeaf.basicConstraints >= 0
                val ku = attLeaf.keyUsage
                attLeafHasKeyCertSign = (ku == null || (ku.size > 5 && ku[5]))
                attHasPurpose7 = (attKd?.teeEnforced?.purposes?.contains(7) == true)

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
                    if (childKd == null || childKd.derMalformed) {
                        hardIssues += "K_child attestation extension missing or malformed (${childKd?.derError ?: "null"})"
                    } else if (normKd != null) {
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
                        // Compare Tag 724 MODULE_HASH bytes across K_norm & K_child (incl. one-sided presence split on KM>=400!)
                        normModHash = normKd.teeEnforced.moduleHashHex.ifEmpty { normKd.swEnforced.moduleHashHex }
                        childModHash = childKd.teeEnforced.moduleHashHex.ifEmpty { childKd.swEnforced.moduleHashHex }
                        if (normModHash.isNotEmpty() && childModHash.isNotEmpty() && normModHash != childModHash) {
                            hardIssues += "Tag 724 MODULE_HASH split: K_norm(${normModHash.take(12)}) != K_child(${childModHash.take(12)})!"
                        } else if (teeKmVer >= 400 && (normModHash.isNotEmpty() != childModHash.isNotEmpty())) {
                            hardIssues += "Tag 724 MODULE_HASH one-sided split: K_norm(has=${normModHash.isNotEmpty()}) != K_child(has=${childModHash.isNotEmpty()})!"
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
            // Evaluate K_attest X.509 CA/KeyUsage template:
            // Stock MediaTek Dimensity KeyMint 3.0 TA omits BasicConstraints cA=true & keyCertSign on K_attest leaf
            // even while enforcing PURPOSE_ATTEST_KEY (7) in hardware & signing K_child cleanly.
            if (attestOk && (!attLeafHasCa || !attLeafHasKeyCertSign)) {
                if (childVerifyOk && attHasPurpose7) {
                    oemX509Quirk = true
                } else {
                    if (!attLeafHasCa) hardIssues += "K_attest leaf missing BasicConstraints cA=true (and purpose7=$attHasPurpose7, verify=$childVerifyOk)"
                    if (!attLeafHasKeyCertSign) hardIssues += "K_attest leaf missing keyCertSign KeyUsage"
                }
            }

            // Keep attKd referenced for raw telemetry
            val attKmVer = attKd?.keymasterVersion ?: -1
            val raw = JSONObject().apply {
                put("attestOk", attestOk)
                put("attKmVer", attKmVer)
                put("attHasPurpose7", attHasPurpose7)
                put("attLeafHasCa", attLeafHasCa)
                put("attLeafHasKeyCertSign", attLeafHasKeyCertSign)
                put("oemX509Quirk", oemX509Quirk)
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
            val ev = "attest=$attestOk(p7=$attHasPurpose7,ca=$attLeafHasCa,kcs=$attLeafHasKeyCertSign) child=$childOk verify=$childVerifyOk " +
                "mixedAcc=$mixedAccepted crossSbAcc=$crossLevelAccepted modHashMatch=${normModHash == childModHash}" +
                (if (oemX509Quirk) " | note=OEM_X509_CA_OMITTED" else "") +
                if (hardIssues.isNotEmpty()) " | ERR=${hardIssues.joinToString("; ")}" else ""

            return when {
                hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_attest_key_split",
                    domain = "attestation",
                    title = "证明密钥双引擎一致性与跨级隔离",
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
                    title = "证明密钥双引擎一致性与跨级隔离",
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
                    title = "证明密钥双引擎一致性与跨级隔离",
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
                title = "证明密钥双引擎一致性与跨级隔离",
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
            val postClean = if (ownsAttestKey) listOf(aliasAtt, aliasChild, aliasMix, aliasCrossSb) else listOf(aliasChild, aliasMix, aliasCrossSb)
            postClean.forEach {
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
        teeEc1: ProbeAttempt,
        teeEc2: ProbeAttempt,
        kd: ParsedKeyDescription?,
        teeKmVer: Int,
        firstApiLevel: Int,
        binderJson: JSONObject,
        sharedKs: KeyStore?,
        rkpdBypassAttestAlias: String? = null,
    ): List<HoneyBadgerFinding> {
        val out = mutableListOf<HoneyBadgerFinding>()
        val t0 = System.nanoTime()

        // 3A: Strict Canonical DER & KeyDescription
        if (kd == null) {
            val isUnprovOrOffline = !primary.ok && primary.chain.isEmpty() &&
                isUnprovisionedOrOfflineRkpError(primary.error)
            out += HoneyBadgerFinding(
                id = "att_der_structure",
                domain = "attestation",
                title = "硬件证明 DER 结构与扩展字段校验",
                tier = 1,
                score = if (isUnprovOrOffline) 0 else 55,
                verdict = if (isUnprovOrOffline) "UNAVAILABLE" else "DETECTED",
                summary = if (isUnprovOrOffline) {
                    "设备未预置证明密钥或纯 RKP 离线待联网，跳过 DER 结构校验"
                } else {
                    "叶子证书缺失或无法解析 Key Attestation 扩展 ($ATTESTATION_OID)"
                },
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

            // KeyInfo cross-API consistency (catches Java-layer KeyStoreSpi.engineGetCertificateChain spoofing!)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && primary.keyInfoSecLevel >= 0) {
                val kiSec = primary.keyInfoSecLevel
                // KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT = 1, STRONGBOX = 2, SOFTWARE = 0
                if (kiSec in 0..2 && kd.keymasterSecurityLevel in 0..2 && kiSec != kd.keymasterSecurityLevel) {
                    hardIssues += "KeyInfo.securityLevel($kiSec) != cert.keymasterSecurityLevel(${kd.keymasterSecurityLevel})"
                }
            }
            if (primary.keyInfoOrigin > 0 && kd.teeEnforced.origin != null) {
                // KeyProperties.ORIGIN_GENERATED = 1 maps to ASN.1 Tag 702 GENERATED = 0
                val expectedAsn1Origin = when (primary.keyInfoOrigin) {
                    KeyProperties.ORIGIN_GENERATED -> 0
                    KeyProperties.ORIGIN_IMPORTED -> 2
                    else -> -1
                }
                if (expectedAsn1Origin >= 0 && kd.teeEnforced.origin != expectedAsn1Origin) {
                    hardIssues += "KeyInfo.origin(${primary.keyInfoOrigin}) != cert.origin(${kd.teeEnforced.origin})"
                }
            }

            // Tag 701 CREATION_DATETIME freshness & freeze audit (tolerate 1-second-granularity TEE clocks!)
            val cdt1 = teeEc1.keyDesc?.teeEnforced?.creationDateTime ?: teeEc1.keyDesc?.swEnforced?.creationDateTime
            val cdt2 = teeEc2.keyDesc?.teeEnforced?.creationDateTime ?: teeEc2.keyDesc?.swEnforced?.creationDateTime
            if (cdt1 != null) {
                val driftMs = abs(cdt1 - teeEc1.genStartMs)
                if (cdt1 == 0L || cdt1 < 1_577_836_800_000L) {
                    softIssues += "Tag 701 creationDateTime implausible ($cdt1)"
                } else if (driftMs > 86_400_000L) {
                    softIssues += "Tag 701 creationDateTime drifts >24h from wall clock (drift=${driftMs / 1000}s)"
                }
                val isSecondGranularity = (cdt1 % 1000L == 0L) && (cdt2 != null && cdt2 % 1000L == 0L)
                if (cdt2 != null && !isSecondGranularity && cdt1 == cdt2 && (teeEc2.genStartMs - teeEc1.genEndMs) >= 4L) {
                    softIssues += "Tag 701 creationDateTime frozen identically across two sequential keys ($cdt1)"
                }
            }

            // Tag 705 OS_VERSION major version alignment:
            // Only flag major mismatch when abs(devMajor - certMajor) >= 2 (diff == 1 is recorded
            // as telemetry only to avoid GSI / vendor-freeze / Android Beta false positives).
            val devMajor = Build.VERSION.RELEASE.takeWhile { it.isDigit() }.toIntOrNull() ?: 0
            val certOsVer = kd.teeEnforced.osVersion ?: 0
            val certMajor = certOsVer / 10000
            val osMajorDiff = if (devMajor >= 13 && certOsVer > 0 && certMajor > 0) abs(devMajor - certMajor) else 0
            val osDiff1Tolerated = (devMajor >= 13 && certOsVer > 0 && certMajor > 0 && osMajorDiff == 1)
            if (devMajor >= 13 && certOsVer > 0) {
                if (certMajor <= 0 || abs(devMajor - certMajor) >= 2) {
                    hardIssues += "Tag 705 osVersion major split: cert=$certOsVer(A$certMajor) vs Build=A$devMajor"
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
                put("keyInfoSecLevel", primary.keyInfoSecLevel)
                put("keyInfoOrigin", primary.keyInfoOrigin)
                put("tag701Ec1", cdt1 ?: -1L)
                put("tag701Ec2", cdt2 ?: -1L)
                put("tag705OsVer", certOsVer)
                put("buildReleaseMajor", devMajor)
                put("osVersionMajorDiff", osMajorDiff)
                put("osVersionDiff1Tolerated", osDiff1Tolerated)
            }.toString()

            val ev = "attVer=${kd.attestationVersion} kmVer=${kd.keymasterVersion} " +
                "sec=${secLevelName(kd.attestationSecurityLevel)}/${secLevelName(kd.keymasterSecurityLevel)} " +
                "modHash=$hasModHash(${modHashLen}B,apex=$apexCount) tag709Pkgs=${swAppPkgs.size} ver=$localVer" +
                (if (osDiff1Tolerated) " osMajorDiff1(cert=A$certMajor,dev=A$devMajor)" else "") +
                (if (hardIssues.isNotEmpty()) " | HARD=${hardIssues.joinToString("; ")}" else "") +
                (if (softIssues.isNotEmpty()) " | SOFT=${softIssues.joinToString("; ")}" else "")

            val dur = (System.nanoTime() - t0) / 1000L
            out += when {
                hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                    id = "att_der_structure",
                    domain = "attestation",
                    title = "硬件证明 DER 结构与扩展字段校验",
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
                    title = "硬件证明 DER 结构与扩展字段校验",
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
                    title = "硬件证明 DER 结构与扩展字段校验",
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
            val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            var dpOk = false
            var dpUnsupported = false
            var dpErr = ""
            var dpKd: ParsedKeyDescription? = null

            if (ks != null) {
                try {
                    fun runDevPropsKeygen(useAttestAlias: String?): ParsedKeyDescription? {
                        runCatching { if (ks.containsAlias(aliasDp)) ks.deleteEntry(aliasDp) }
                        val ch = ByteArray(32).also { SecureRandom().nextBytes(it) }
                        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        val b = KeyGenParameterSpec.Builder(aliasDp, KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(ch)
                            .setDevicePropertiesAttestationIncluded(true)
                        if (useAttestAlias != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            b.setAttestKeyAlias(useAttestAlias)
                        }
                        kpg.initialize(b.build())
                        kpg.generateKeyPair()
                        val cert = ks.getCertificateChain(aliasDp)?.firstOrNull() as? X509Certificate
                        return cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                    }

                    dpKd = if (rkpdBypassAttestAlias != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        try {
                            runDevPropsKeygen(rkpdBypassAttestAlias)
                        } catch (t: Throwable) {
                            val msg = "${t.message}${formatThrowableCause(t)}"
                            val isCannotAttestIds = msg.contains("-66") ||
                                msg.contains("CANNOT_ATTEST_IDS", ignoreCase = true) ||
                                msg.contains("device properties", ignoreCase = true)
                            if (isCannotAttestIds) throw t else runDevPropsKeygen(null)
                        }
                    } else {
                        runDevPropsKeygen(null)
                    }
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
                // Vulkan Physical GPU vs Pixel PIF hard contradiction:
                // Explicitly exclude legacy Qualcomm Pixels (Pixel 1..5a codenames/models) on SDK <= 34,
                // and unconditionally enforce on SDK >= 35 (Pixel 5a EOL'd at Android 14), so spoofing
                // ro.product.first_api_level=30 cannot bypass!
                if (isTensorPixelQualcommContradiction(
                        gpuOk = gpuOk,
                        isQualcommGpu = isQualcommGpu,
                        sdkInt = Build.VERSION.SDK_INT,
                        buildBrand = Build.BRAND,
                        buildDevice = Build.DEVICE,
                        buildProduct = Build.PRODUCT,
                        buildModel = Build.MODEL,
                        attBrand = hw.attBrand,
                        attDevice = hw.attDevice,
                        attProduct = hw.attProduct,
                        attModel = hw.attModel,
                        requireBothBrandAndModelForBuildOnly = false,
                    )
                ) {
                    hardDp += "PIF/Hardware contradiction: claims Tensor Pixel/Google (SDK=${Build.VERSION.SDK_INT}, model=${hw.attModel ?: Build.MODEL}, firstApi=$firstApiLevel) yet physical Vulkan GPU is Qualcomm ($gpuVendor / $gpuName)"
                }
            }

            // Even if dpUnsupported, still check Build Pixel vs Qualcomm Adreno GPU contradiction!
            if (dpUnsupported && isTensorPixelQualcommContradiction(
                    gpuOk = gpuOk,
                    isQualcommGpu = isQualcommGpu,
                    sdkInt = Build.VERSION.SDK_INT,
                    buildBrand = Build.BRAND,
                    buildDevice = Build.DEVICE,
                    buildProduct = Build.PRODUCT,
                    buildModel = Build.MODEL,
                    requireBothBrandAndModelForBuildOnly = true,
                )
            ) {
                hardDp += "PIF contradiction: Build=${Build.BRAND}/${Build.MODEL}/${Build.DEVICE} (SDK=${Build.VERSION.SDK_INT}, firstApi=$firstApiLevel) yet Vulkan GPU is Qualcomm ($gpuName)"
            }

            val rawDp = JSONObject().apply {
                put("dpOk", dpOk)
                put("dpUnsupported", dpUnsupported)
                put("dpErr", dpErr)
                put("firstApiLevel", firstApiLevel)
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
                    title = "设备属性证明与物理 GPU 一致性",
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
                    title = "设备属性证明与物理 GPU 一致性",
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
                    title = "设备属性证明与物理 GPU 一致性",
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
        } else {
            // Emit explicit UNAVAILABLE finding on SDK_INT < 31 || teeKmVer < 100 so total probe count
            // remains a constant 53 across API 28-38!
            val rawDp = JSONObject().apply {
                put("dpOk", false)
                put("dpUnsupported", true)
                put("sdkInt", Build.VERSION.SDK_INT)
                put("teeKmVer", teeKmVer)
                put("firstApiLevel", firstApiLevel)
                put("gpuOk", gpuOk)
                put("gpuVendorId", gpuVendor)
                put("gpuName", gpuName)
            }.toString()
            out += HoneyBadgerFinding(
                id = "att_device_props_gpu",
                domain = "attestation",
                title = "设备属性证明与物理 GPU 一致性",
                tier = 2,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "设备不满足 API>=31 & KeyMint>=100 前置条件，跳过设备属性证明 (SDK=${Build.VERSION.SDK_INT}, kmVer=$teeKmVer)",
                evidence = "SDK=${Build.VERSION.SDK_INT} kmVer=$teeKmVer gpu=($gpuVendor:$gpuName)",
                code = "A3",
                phase = 2,
                durationUs = (System.nanoTime() - t1) / 1000L,
                rawEvidence = rawDp,
            )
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
                title = "原生密钥库 AIDL 元数据与句柄单例",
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
                title = "原生密钥库 AIDL 元数据与句柄单例",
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
                title = "原生密钥库 AIDL 元数据与句柄单例",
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

    internal fun isUnprovisionedOrOfflineRkpError(error: String): Boolean {
        if (error.isBlank()) return false
        return error.contains("-74") ||
            error.contains("ATTESTATION_KEYS_NOT_PROVISIONED", ignoreCase = true) ||
            error.contains("OUT_OF_KEYS", ignoreCase = true) ||
            error.contains("Pending internet connectivity", ignoreCase = true) ||
            error.contains("ERROR_PENDING_INTERNET_CONNECTIVITY", ignoreCase = true) ||
            error.contains("ERROR_ATTESTATION_KEYS_UNAVAILABLE", ignoreCase = true) ||
            error.contains("ERROR_PERMANENTLY_UNSUPPORTED", ignoreCase = true) ||
            error.contains("/16)") ||
            error.contains("(22/") ||
            error.contains("(24/") ||
            error.contains("(25/") ||
            error.contains("(26/")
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
        teeEc1: ProbeAttempt,
        teeRsa: ProbeAttempt,
        sbAttempt: ProbeAttempt,
        isOfficialGoogleHw: Boolean,
        primaryUnprovOrOffline: Boolean = false,
        primaryErr: String = "",
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (kd == null && rot == null && primaryUnprovOrOffline) {
            return HoneyBadgerFinding(
                id = "att_rot_vbmeta",
                domain = "attestation",
                title = "RootOfTrust 与同分区安全补丁对齐",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "设备未预置证明密钥或纯 RKP 离线待联网，跳过 RootOfTrust 校验",
                evidence = primaryErr.take(260),
                code = "A7",
                phase = 2,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val hardIssues = mutableListOf<String>()
        val softIssues = mutableListOf<String>()
        var vbkEntropy = 0.0
        var vbhEntropy = 0.0
        var teeSbRotMatch = true
        var ecRsaRotMatch = true
        var validLockedSelfSigned = false

        if (rot == null) {
            hardIssues += "RootOfTrust (tag 704) missing from hardwareEnforced"
        } else {
            vbkEntropy = shannonEntropyBits(rot.verifiedBootKey)
            vbhEntropy = rot.verifiedBootHash?.let { shannonEntropyBits(it) } ?: 0.0

            // Boolean <-> Enum self-consistency (catches malformed spoof / fOrange split)
            if (rot.deviceLocked && rot.verifiedBootState == 2) {
                hardIssues += "RootOfTrust contradiction: deviceLocked=true yet verifiedBootState=UNVERIFIED (fOrange split!)"
            }
            if (!rot.deviceLocked && rot.verifiedBootState == 0) {
                hardIssues += "RootOfTrust contradiction: deviceLocked=false yet verifiedBootState=VERIFIED (fOrange split!)"
            }
            if (!rot.deviceLocked) hardIssues += "RootOfTrust.deviceLocked == false (Bootloader unlocked)"

            // Locked custom-AVB ROMs (e.g., GrapheneOS / CalyxOS): when deviceLocked=true,
            // verifiedBootState=SELF_SIGNED(1), Google hardware root, valid high-entropy VBK/VBH,
            // and zero prop-vs-RoT contradictions, treat SELF_SIGNED as informational telemetry
            // so A8 classifies it honestly as SELF_SIGNED_YELLOW instead of cascading into SPOOFED_YELLOW.
            validLockedSelfSigned = isValidLockedSelfSignedCustomAvb(
                rot = rot,
                isOfficialGoogleHw = isOfficialGoogleHw,
                propVbState = propVbState,
                propFlashLocked = propFlashLocked,
                propVbDevState = propVbDevState,
                propVbDigest = propVbDigest,
            )
            if (rot.verifiedBootState == 1) {
                if (!validLockedSelfSigned) {
                    if (rot.deviceLocked && (
                            propVbState.equals("orange", ignoreCase = true) ||
                                propVbState.equals("red", ignoreCase = true) ||
                                propFlashLocked == "0" ||
                                propVbDevState.equals("unlocked", ignoreCase = true)
                            )
                    ) {
                        hardIssues += "RootOfTrust SELF_SIGNED/locked contradicts props ($propVbState/$propFlashLocked/$propVbDevState)"
                    }
                    hardIssues += "RootOfTrust.verifiedBootState == $vbStateName (expected VERIFIED)"
                }
            } else if (rot.verifiedBootState != 0) {
                hardIssues += "RootOfTrust.verifiedBootState == $vbStateName (expected VERIFIED)"
            }

            // VBK & VBH length, all-zero, collision, and placeholder/entropy invariants
            if (rot.verifiedBootKey.size != 32 || rot.verifiedBootKey.all { it == 0.toByte() }) {
                if (rot.deviceLocked) hardIssues += "RootOfTrust.verifiedBootKey invalid/all-zero while locked"
            } else if (rot.deviceLocked) {
                val uniqVbk = rot.verifiedBootKey.toSet().size
                if (uniqVbk <= 4 || vbkEntropy < 3.5) {
                    hardIssues += "RootOfTrust.verifiedBootKey low-entropy placeholder (uniq=$uniqVbk, H=${String.format(Locale.US, "%.2f", vbkEntropy)}b)"
                }
            }
            if (!rot.deviceLocked && rot.verifiedBootKey.any { it != 0.toByte() }) {
                softIssues += "Unlocked RootOfTrust.verifiedBootKey is non-zero (deviates from AOSP CTS)"
            }

            if (rot.verifiedBootHash == null || rot.verifiedBootHash.size != 32 ||
                rot.verifiedBootHash.all { it == 0.toByte() }
            ) {
                hardIssues += "RootOfTrust.verifiedBootHash missing or all-zero"
            } else if (rot.deviceLocked) {
                val uniqVbh = rot.verifiedBootHash.toSet().size
                if (uniqVbh <= 4 || vbhEntropy < 3.5) {
                    hardIssues += "RootOfTrust.verifiedBootHash low-entropy placeholder (uniq=$uniqVbh, H=${String.format(Locale.US, "%.2f", vbhEntropy)}b)"
                }
            }

            // Cryptographic collision invariant: VBK (AVB pubkey SHA-256) can NEVER equal VBH (vbmeta digest)!
            if (rot.verifiedBootKey.size == 32 && rot.verifiedBootHash?.size == 32 &&
                rot.verifiedBootKey.contentEquals(rot.verifiedBootHash)
            ) {
                hardIssues += "RootOfTrust cryptographic collision: verifiedBootKey == verifiedBootHash (synthetic keybox!)"
            }

            // Bidirectional ro.boot.* contradiction checks
            if (propFlashLocked == "1" && !rot.deviceLocked) {
                hardIssues += "ro.boot.flash.locked=1 contradicts hardware deviceLocked=false (fOrange/resetprop split!)"
            }
            if (propVbState.equals("green", ignoreCase = true) && rot.verifiedBootState != 0) {
                hardIssues += "ro.boot.verifiedbootstate=green contradicts hardware $vbStateName (fOrange/resetprop split!)"
            }
            // Reverse direction: cert claims VERIFIED/locked yet bootloader props say orange/unlocked (eGreen leak / GBL Mode 2!)
            if (rot.deviceLocked && rot.verifiedBootState == 0) {
                if (propVbState.equals("orange", ignoreCase = true) ||
                    propFlashLocked == "0" ||
                    propVbDevState.equals("unlocked", ignoreCase = true)
                ) {
                    hardIssues += "Reverse boot-state split (eGreen leak): cert claims VERIFIED/locked yet props report ($propVbState/$propFlashLocked/$propVbDevState)"
                }
            }
            if (propVbDigest.length == 64 && vbhHex.length == 64 && !propVbDigest.equals(vbhHex, ignoreCase = true)) {
                hardIssues += "ro.boot.vbmeta.digest != hardware verifiedBootHash"
            }
            // NOTE: On stock MediaTek Dimensity + OPLUS (e.g. OnePlus Ace 5 Ultra PLC110), bootloader
            // ro.boot.vbmeta.public_key_digest hashes the AVB pubkey blob differently from Trustonic/Beanpod
            // KeyMint TA's verifiedBootKey while verifiedBootHash == ro.boot.vbmeta.digest matches byte-for-byte.
            // Only flag propVbPubKeyDigest mismatch if VBH also failed/was absent!
            val vbhAligned = (propVbDigest.length == 64 && vbhHex.length == 64 && propVbDigest.equals(vbhHex, ignoreCase = true))
            if (!vbhAligned && propVbPubKeyDigest.length == 64 && vbkHex.length == 64 &&
                !propVbPubKeyDigest.all { it == '0' } &&
                !propVbPubKeyDigest.equals(vbkHex, ignoreCase = true)
            ) {
                softIssues += "ro.boot.vbmeta.public_key_digest != hardware verifiedBootKey"
            }
        }

        // Cross-SecurityLevel RootOfTrust byte-for-byte alignment (TEE vs StrongBox)
        val teeRot = teeEc1.keyDesc?.teeEnforced?.rootOfTrust
        val sbRot = sbAttempt.keyDesc?.teeEnforced?.rootOfTrust
        if (teeEc1.ok && sbAttempt.ok && teeRot != null && sbRot != null) {
            teeSbRotMatch = (teeRot.deviceLocked == sbRot.deviceLocked) &&
                (teeRot.verifiedBootState == sbRot.verifiedBootState) &&
                teeRot.verifiedBootKey.contentEquals(sbRot.verifiedBootKey) &&
                (teeRot.verifiedBootHash == null || sbRot.verifiedBootHash == null ||
                    teeRot.verifiedBootHash.contentEquals(sbRot.verifiedBootHash))
            if (!teeSbRotMatch) {
                hardIssues += "TEE vs StrongBox RootOfTrust split (TEE=${teeRot.deviceLocked}/${bootStateName(teeRot.verifiedBootState)} vs SB=${sbRot.deviceLocked}/${bootStateName(sbRot.verifiedBootState)})"
            }
        }

        // Cross-Algorithm RootOfTrust alignment (TEE EC vs TEE RSA)
        val rsaRot = teeRsa.keyDesc?.teeEnforced?.rootOfTrust
        if (teeEc1.ok && teeRsa.ok && teeRot != null && rsaRot != null) {
            ecRsaRotMatch = (teeRot.deviceLocked == rsaRot.deviceLocked) &&
                (teeRot.verifiedBootState == rsaRot.verifiedBootState) &&
                teeRot.verifiedBootKey.contentEquals(rsaRot.verifiedBootKey) &&
                (teeRot.verifiedBootHash == null || rsaRot.verifiedBootHash == null ||
                    teeRot.verifiedBootHash.contentEquals(rsaRot.verifiedBootHash))
            if (!ecRsaRotMatch) {
                hardIssues += "TEE EC vs RSA RootOfTrust split (EC=${teeRot.deviceLocked}/${bootStateName(teeRot.verifiedBootState)} vs RSA=${rsaRot.deviceLocked}/${bootStateName(rsaRot.verifiedBootState)})"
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

        // Whitespace-only property tamper signature: sys.usb.adb.disabled == " " (0x20)
        val rawAdbDisabled = readSysPropRaw("sys.usb.adb.disabled")
        val rawAdbDisabledHex = rawAdbDisabled.toByteArray(Charsets.UTF_8).toHex()
        if (rawAdbDisabled.isNotEmpty() && rawAdbDisabled.all { it == ' ' }) {
            hardIssues += "System property tamper signature: sys.usb.adb.disabled is whitespace-only (len=${rawAdbDisabled.length}, hex=0x$rawAdbDisabledHex)"
        }

        // [OMK-3b] Temporal causality audit: cert security patch cannot lead newest partition build timestamp by > 90 days
        val buildDateUtc = readSysProp("ro.build.date.utc").toLongOrNull() ?: 0L
        val sysBuildDateUtc = readSysProp("ro.system.build.date.utc").toLongOrNull() ?: 0L
        val vendorBuildDateUtc = readSysProp("ro.vendor.build.date.utc").toLongOrNull() ?: 0L
        val productBuildDateUtc = readSysProp("ro.product.build.date.utc").toLongOrNull() ?: 0L
        val bootBuildDateUtc = readSysProp("ro.bootimage.build.date.utc").toLongOrNull() ?: 0L
        val maxBuildUtc = listOf(
            buildDateUtc, sysBuildDateUtc, vendorBuildDateUtc, productBuildDateUtc, bootBuildDateUtc,
        ).maxOrNull() ?: 0L
        val certOsUtc = parsePatchDateUtcSec(certOsPatch)
        val certVndUtc = parsePatchDateUtcSec(certVendorPatch)
        val certMaxPatchUtc = listOfNotNull(certOsUtc, certVndUtc).maxOrNull() ?: 0L
        val patchLeadDays = if (maxBuildUtc > 1_577_836_800L && certMaxPatchUtc > maxBuildUtc) {
            (certMaxPatchUtc - maxBuildUtc) / 86_400L
        } else {
            0L
        }
        if (patchLeadDays > 90L) {
            softIssues += "Temporal causality anomaly: cert SPL (os=$certOsPatch,vnd=$certVendorPatch) leads ROM build date by +${patchLeadDays}d (patch-level/property spoof)"
        }

        val ev = "locked=${rot?.deviceLocked} state=$vbStateName(prop=$propVbState/$propFlashLocked/$propVbDevState) " +
            (if (validLockedSelfSigned) "customAvb=SELF_SIGNED " else "") +
            "teeSbRot=$teeSbRotMatch ecRsaRot=$ecRsaRotMatch H(vbk=${String.format(Locale.US, "%.2f", vbkEntropy)},vbh=${String.format(Locale.US, "%.2f", vbhEntropy)}) " +
            "vbh=${vbhHex.take(16)}.. propVb=${propVbDigest.take(16)}.. " +
            "patch(os=${hw?.osPatchLevel},boot=${hw?.bootPatchLevel},vnd=${hw?.vendorPatchLevel},lead=${patchLeadDays}d)" +
            (if (rawAdbDisabled.isNotEmpty()) " adbDis=0x$rawAdbDisabledHex" else "") +
            (if (hardIssues.isNotEmpty()) " | HARD=${hardIssues.joinToString("; ")}" else "") +
            (if (softIssues.isNotEmpty()) " | SOFT=${softIssues.joinToString("; ")}" else "")

        val rawRot = JSONObject().apply {
            put("deviceLocked", rot?.deviceLocked)
            put("verifiedBootState", vbStateName)
            put("selfSignedCustomAvb", validLockedSelfSigned)
            put("propVerifiedBootState", propVbState)
            put("propFlashLocked", propFlashLocked)
            put("propVbmetaDeviceState", propVbDevState)
            put("verifiedBootHash", vbhHex)
            put("propVbmetaDigest", propVbDigest)
            put("verifiedBootKey", vbkHex)
            put("propVbmetaPubKeyDigest", propVbPubKeyDigest)
            put("vbkEntropyBits", String.format(Locale.US, "%.3f", vbkEntropy))
            put("vbhEntropyBits", String.format(Locale.US, "%.3f", vbhEntropy))
            put("teeSbRotMatch", teeSbRotMatch)
            put("ecRsaRotMatch", ecRsaRotMatch)
            put("certOsPatch", hw?.osPatchLevel ?: -1)
            put("buildSecurityPatch", Build.VERSION.SECURITY_PATCH)
            put("certBootPatch", hw?.bootPatchLevel ?: -1)
            put("propBootPatch", propBootPatch)
            put("certVendorPatch", hw?.vendorPatchLevel ?: -1)
            put("propVendorPatch", propVendorPatch)
            put("buildDateUtc", buildDateUtc)
            put("vendorBuildDateUtc", vendorBuildDateUtc)
            put("maxBuildDateUtc", maxBuildUtc)
            put("patchLeadDays", patchLeadDays)
            put("rawAdbDisabledLen", rawAdbDisabled.length)
            put("rawAdbDisabledHex", rawAdbDisabledHex)
        }.toString()

        val dur = (System.nanoTime() - t0) / 1000L
        return when {
            hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_rot_vbmeta",
                domain = "attestation",
                title = "信任根摘要与同源安全补丁一致性",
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
                title = "信任根摘要与同源安全补丁一致性",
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
                title = "信任根摘要与同源安全补丁一致性",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = if (validLockedSelfSigned) {
                    "已锁自定义 AVB (SELF_SIGNED_YELLOW) 硬件 RootOfTrust、vbmeta 摘要与同源补丁对齐"
                } else {
                    "硬件 RootOfTrust、vbmeta 摘要与同源分区安全补丁完全对齐"
                },
                evidence = ev,
                code = "A7",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawRot,
            )
        }
    }

    private fun runProbeA7SentinelWatchdog(
        context: Context,
        sharedKs: KeyStore?,
        preCreatedFreshly: Boolean = false,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val anchorFile = File(context.filesDir, "sentinel_anchor.json")
        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_sentinel_immutability",
                domain = "attestation",
                title = "持久化哨兵密钥链不可变性监测",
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
            var freshlyCreated = preCreatedFreshly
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
                    title = "持久化哨兵密钥链不可变性监测",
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

            // Live signature verification against stored leaf public key (catches key-pair/cert desync!)
            val sentinelSignOk = runCatching {
                val priv = ks.getKey(SENTINEL_ALIAS, null) as? PrivateKey ?: return@runCatching false
                val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
                val sig = Signature.getInstance("SHA256withECDSA").run {
                    initSign(priv); update(nonce); sign()
                }
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(chain[0].publicKey); update(nonce); verify(sig)
                }
            }.getOrDefault(false)

            val leafHash = sha256Hex(chain[0].encoded)
            val interHash = if (chain.size >= 2) sha256Hex(chain[1].encoded) else ""
            val pubHash = sha256Hex(chain[0].publicKey.encoded)

            val saved = if (!freshlyCreated && anchorFile.exists()) {
                runCatching { JSONObject(anchorFile.readText()) }.getOrNull()
            } else {
                null
            }

            if (freshlyCreated || saved == null) {
                val snap = JSONObject().apply {
                    put("leafSha256", leafHash)
                    put("interSha256", interHash)
                    put("pubSha256", pubHash)
                    put("chainLen", chain.size)
                    put("sentinelSignOk", sentinelSignOk)
                }.toString()
                runCatching { anchorFile.writeText(snap) }
                if (!sentinelSignOk) {
                    return HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥链不可变性监测",
                        tier = 1,
                        score = 70,
                        verdict = "DETECTED",
                        summary = "持久哨兵私钥实时验签失败（证书与硬件私钥脱钩!）",
                        evidence = "initialized leaf=${leafHash.take(16)}.. sentinelSignOk=false",
                        code = "A7",
                        phase = 2,
                        durationUs = (System.nanoTime() - t0) / 1000L,
                        rawEvidence = snap,
                    )
                }
                HoneyBadgerFinding(
                    id = "att_sentinel_immutability",
                    domain = "attestation",
                    title = "持久化哨兵密钥链不可变性监测",
                    tier = 1,
                    score = 0,
                    verdict = "CLEAN",
                    summary = "已初始化持久哨兵锚点 (后续重启/重测将校验证书链终身不可变)",
                    evidence = "initialized leaf=${leafHash.take(16)}.. inter=${interHash.take(16)}.. len=${chain.size} signOk=$sentinelSignOk",
                    code = "A7",
                    phase = 2,
                    durationUs = (System.nanoTime() - t0) / 1000L,
                    rawEvidence = snap,
                )
            } else {
                val prevLeaf = saved.optString("leafSha256", "")
                val prevInter = saved.optString("interSha256", "")
                val prevPub = saved.optString("pubSha256", "")
                val certMutated = (prevPub == pubHash) && (prevLeaf != leafHash || prevInter != interHash)
                val keyReplaced = prevPub.isNotEmpty() && prevPub != pubHash
                val raw = JSONObject().apply {
                    put("prevLeaf", prevLeaf)
                    put("currLeaf", leafHash)
                    put("prevInter", prevInter)
                    put("currInter", interHash)
                    put("samePubKey", prevPub == pubHash)
                    put("certMutated", certMutated)
                    put("keyReplaced", keyReplaced)
                    put("sentinelSignOk", sentinelSignOk)
                }.toString()

                when {
                    certMutated || !sentinelSignOk -> HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥链不可变性监测",
                        tier = 1,
                        score = 70,
                        verdict = "DETECTED",
                        summary = if (!sentinelSignOk) {
                            "持久哨兵私钥实时验签失败（证书链与底层私钥不匹配!）"
                        } else {
                            "既有持久密钥证书链在私钥未变的情况下发生静默变异 (ReAttest SQLite 覆写!)"
                        },
                        evidence = "pub=${pubHash.take(12)} signOk=$sentinelSignOk leaf ${prevLeaf.take(12)}->${leafHash.take(12)}",
                        code = "A7",
                        phase = 2,
                        durationUs = (System.nanoTime() - t0) / 1000L,
                        rawEvidence = raw,
                    )

                    keyReplaced -> HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥链不可变性监测",
                        tier = 1,
                        score = 65,
                        verdict = "DETECTED",
                        summary = "持久哨兵密钥对在别名未删除的情况下被整体替换 (Keystore 数据库篡改!)",
                        evidence = "pub ${prevPub.take(12)}->${pubHash.take(12)} leaf ${prevLeaf.take(12)}->${leafHash.take(12)}",
                        code = "A7",
                        phase = 2,
                        durationUs = (System.nanoTime() - t0) / 1000L,
                        rawEvidence = raw,
                    )

                    else -> HoneyBadgerFinding(
                        id = "att_sentinel_immutability",
                        domain = "attestation",
                        title = "持久化哨兵密钥链不可变性监测",
                        tier = 1,
                        score = 0,
                        verdict = "CLEAN",
                        summary = "持久哨兵密钥证书链跨会话逐字节一致且实时验签通过（未发生 ReAttest 篡改）",
                        evidence = "leaf=${leafHash.take(16)}.. inter=${interHash.take(16)}.. signOk=true immutable=true",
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
                title = "持久化哨兵密钥链不可变性监测",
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
    // [A6] Phase 4A FIRST: KeyMint Protocol Bounds (0/128/129B + maxUsage=1 + X25519 + Imported)
    // =========================================================================
    private fun runProbeA6KeyMintBounds(
        teeKmVer: Int,
        sharedKs: KeyStore?,
        rkpdBypassAttestAlias: String? = null,
        preUse1: PreGeneratedUse1? = null,
    ): Pair<HoneyBadgerFinding, ParsedKeyDescription?> {
        val t0 = System.nanoTime()
        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "密钥证明协议边界与单次使用约束",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AndroidKeyStore 不可用",
                evidence = "",
                code = "A6",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            ) to null

        val rng = SecureRandom()
        val aliases = listOf(
            "hb_a6_ch0", "hb_a6_ch128", "hb_a6_ch129", "hb_a6_ch512", "hb_a6_ch4096",
            SHARED_USE1_ALIAS, "hb_a6_x25519", "hb_a6_imp_aes",
        )
        val hard = mutableListOf<String>()

        var ch0Ok = false
        var ch128Ok = false
        var ch129Rejected = false
        var ch512Rejected = false
        var ch4096Rejected = false
        var use1Sign1Ok = false
        var use1Sign2Rejected = false
        var use1TagInTee = false
        var use1KdOut: ParsedKeyDescription? = null
        var x25519Ok = false
        var x25519KuBad = false
        var importedOrigin = -1
        var importedRoundTripOk = false

        try {
            // 1. Challenge length exact bounds: 0B, 128B must succeed; >=129B MUST be rejected on KeyMint>=100!
            val p0 = runKeyProbe(
                "hb_a6_ch0", isRsa = false, strongBox = false, challenge = ByteArray(0),
                sharedKs = ks, attestKeyAlias = rkpdBypassAttestAlias,
            )
            ch0Ok = p0.ok && p0.keyDesc?.challenge?.isEmpty() == true
            val b128 = ByteArray(128).also { rng.nextBytes(it) }
            val p128 = runKeyProbe(
                "hb_a6_ch128", isRsa = false, strongBox = false, challenge = b128,
                sharedKs = ks, attestKeyAlias = rkpdBypassAttestAlias,
            )
            ch128Ok = p128.ok && p128.keyDesc?.challenge?.contentEquals(b128) == true
            if (teeKmVer >= 100) {
                val b129 = ByteArray(129).also { rng.nextBytes(it) }
                val p129 = runKeyProbe(
                    "hb_a6_ch129", isRsa = false, strongBox = false, challenge = b129,
                    sharedKs = ks, attestKeyAlias = rkpdBypassAttestAlias,
                )
                ch129Rejected = !p129.ok
                if (!ch129Rejected) {
                    hard += "129B attestation challenge unexpectedly ACCEPTED (violates KeyMint 128B hard limit!)"
                    // Only probe 512B/4096B when 129B leaked (short-circuit saves 2 KeyMint ops on clean hardware!)
                    val b512 = ByteArray(512).also { rng.nextBytes(it) }
                    val p512 = runKeyProbe(
                        "hb_a6_ch512", isRsa = false, strongBox = false, challenge = b512,
                        sharedKs = ks, attestKeyAlias = rkpdBypassAttestAlias,
                    )
                    ch512Rejected = !p512.ok
                    if (!ch512Rejected) {
                        hard += "512B attestation challenge unexpectedly ACCEPTED (violates KeyMint 128B limit!)"
                    }
                    val b4096 = ByteArray(4096).also { rng.nextBytes(it) }
                    val p4096 = runKeyProbe(
                        "hb_a6_ch4096", isRsa = false, strongBox = false, challenge = b4096,
                        sharedKs = ks, attestKeyAlias = rkpdBypassAttestAlias,
                    )
                    ch4096Rejected = !p4096.ok
                    if (!ch4096Rejected) {
                        hard += "4096B attestation challenge unexpectedly ACCEPTED (violates KeyMint 128B limit!)"
                    }
                } else {
                    ch512Rejected = true
                    ch4096Rejected = true
                }
            }

            // 2. Single-use key: setMaxUsageCount(1) (API 31+, reuses pre-generated direct key if available!)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runCatching {
                    val ch: ByteArray
                    val uKd: ParsedKeyDescription?
                    val fallbackPriv: PrivateKey?
                    if (preUse1 != null && preUse1.ok && ks.containsAlias(SHARED_USE1_ALIAS)) {
                        ch = preUse1.challenge
                        uKd = preUse1.keyDesc
                        fallbackPriv = preUse1.privateKey
                    } else {
                        ch = ByteArray(16).also { rng.nextBytes(it) }
                        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpg.initialize(
                            KeyGenParameterSpec.Builder(SHARED_USE1_ALIAS, KeyProperties.PURPOSE_SIGN)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(ch)
                                .setMaxUsageCount(1)
                                .build(),
                        )
                        val kp = kpg.generateKeyPair()
                        val cert = ks.getCertificateChain(SHARED_USE1_ALIAS)?.firstOrNull() as? X509Certificate
                        uKd = cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                        fallbackPriv = kp.private
                    }
                    use1KdOut = uKd
                    use1TagInTee = (uKd?.teeEnforced?.usageCountLimit == 1)
                    val priv = (ks.getKey(SHARED_USE1_ALIAS, null) as? PrivateKey) ?: fallbackPriv
                    if (priv != null) {
                        use1Sign1Ok = runCatching {
                            Signature.getInstance("SHA256withECDSA").run {
                                initSign(priv)
                                update(ch)
                                sign().isNotEmpty()
                            }
                        }.getOrDefault(false)
                        val sign2Ok = runCatching {
                            val p2 = (ks.getKey(SHARED_USE1_ALIAS, null) as? PrivateKey) ?: fallbackPriv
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
            }

            // 3. X25519 (PURPOSE_AGREE_KEY) KeyUsage invariant (API 33+ & KeyMint >= 200)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && teeKmVer >= 200) {
                runCatching {
                    val ch = ByteArray(16).also { rng.nextBytes(it) }
                    val kpgX = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    val xBuilder = KeyGenParameterSpec.Builder("hb_a6_x25519", KeyProperties.PURPOSE_AGREE_KEY)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                        .setAttestationChallenge(ch)
                    if (rkpdBypassAttestAlias != null) {
                        xBuilder.setAttestKeyAlias(rkpdBypassAttestAlias)
                    }
                    kpgX.initialize(xBuilder.build())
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
            }

            // 4. ORIGIN_IMPORTED key import boundary (AES-256 SecretKey imported via KeyProtection)
            runCatching {
                val rawKey = ByteArray(32).also { rng.nextBytes(it) }
                val entry = KeyStore.SecretKeyEntry(SecretKeySpec(rawKey, "AES"))
                val prot = KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
                ks.setEntry("hb_a6_imp_aes", entry, prot)
                val sk = ks.getKey("hb_a6_imp_aes", null) as? javax.crypto.SecretKey
                if (sk != null) {
                    val info = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                        .getKeySpec(sk, KeyInfo::class.java) as? KeyInfo
                    importedOrigin = info?.origin ?: -1
                    if (importedOrigin > 0 && importedOrigin != KeyProperties.ORIGIN_IMPORTED) {
                        hard += "Imported AES key reported wrong KeyInfo.origin=$importedOrigin (expected ORIGIN_IMPORTED=2)"
                    }
                    val msg = ByteArray(24).also { rng.nextBytes(it) }
                    val encC = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, sk) }
                    val iv = encC.iv
                    val ct = encC.doFinal(msg)
                    val dec = Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, sk, GCMParameterSpec(128, iv))
                    }.doFinal(ct)
                    importedRoundTripOk = dec.contentEquals(msg)
                }
            }
        } finally {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
        }

        val raw = JSONObject().apply {
            put("teeKmVer", teeKmVer)
            put("ch0Ok", ch0Ok)
            put("ch128Ok", ch128Ok)
            put("ch129Rejected", ch129Rejected)
            put("ch512Rejected", ch512Rejected)
            put("ch4096Rejected", ch4096Rejected)
            put("use1Sign1Ok", use1Sign1Ok)
            put("use1Sign2Rejected", use1Sign2Rejected)
            put("use1TagInTee", use1TagInTee)
            put("x25519Ok", x25519Ok)
            put("x25519KuBad", x25519KuBad)
            put("importedOrigin", importedOrigin)
            put("importedRoundTripOk", importedRoundTripOk)
        }.toString()

        val ev = "ch(0B=$ch0Ok,128B=$ch128Ok,129/512/4096_rej=$ch129Rejected/$ch512Rejected/$ch4096Rejected) " +
            "use1(s1=$use1Sign1Ok,s2_rej=$use1Sign2Rejected,teeTag=$use1TagInTee) " +
            "impOrig=$importedOrigin(ok=$importedRoundTripOk) x25519=$x25519Ok" +
            if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else ""

        val dur = (System.nanoTime() - t0) / 1000L
        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "密钥证明协议边界与单次使用约束",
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

            !ch0Ok && !ch128Ok -> HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "密钥证明协议边界与单次使用约束",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "0B 与 128B 基准密钥均未成功生成，协议边界探针不可用",
                evidence = ev,
                code = "A6",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "att_keymint_bounds",
                domain = "attestation",
                title = "密钥证明协议边界与单次使用约束",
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
        } to use1KdOut
    }

    // =========================================================================
    // [A5] Phase 4A LAST: StrongBox Prohibited Algorithms
    // =========================================================================
    private fun runProbeA5StrongBoxLimits(
        sbActive: Boolean,
        sharedKs: KeyStore?,
        sbRkpdSlowFallback: Boolean = false,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!sbActive || Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "强安全芯片算法禁区与硬件约束",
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

        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "强安全芯片算法禁区与硬件约束",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "KeyStore 不可用",
                evidence = "",
                code = "A5",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        val aliases = listOf("hb_a5_sb_p384", "hb_a5_sb_rsa4096", "hb_a5_sb_x25519")
        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()
        var p384Accepted = false
        var rsa4096Accepted = false
        var x25519Accepted = false

        try {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
            val ch = ByteArray(16).also { SecureRandom().nextBytes(it) }

            // 1. Prohibited StrongBox curves/sizes (RSA-4096 & X25519 are strictly Tier-1 forbidden;
            //    P-384 is Tier-2 heuristic to stay forward-compatible with future StrongBox SE profiles)
            p384Accepted = runCatching {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                val b = KeyGenParameterSpec.Builder("hb_a5_sb_p384", KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1"))
                    .setDigests(KeyProperties.DIGEST_SHA384)
                    .setIsStrongBoxBacked(true)
                if (!sbRkpdSlowFallback) b.setAttestationChallenge(ch)
                kpg.initialize(b.build())
                kpg.generateKeyPair()
                true
            }.getOrDefault(false)
            if (p384Accepted) soft += "StrongBox accepted EC P-384 (unusual for StrongBox SE; check software kmr-ta leak)"

            rsa4096Accepted = runCatching {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
                val b = KeyGenParameterSpec.Builder("hb_a5_sb_rsa4096", KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                    .setIsStrongBoxBacked(true)
                if (!sbRkpdSlowFallback) b.setAttestationChallenge(ch)
                kpg.initialize(b.build())
                kpg.generateKeyPair()
                true
            }.getOrDefault(false)
            if (rsa4096Accepted) hard += "StrongBox illegally accepted RSA-4096 (software kmr-ta leak!)"

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                x25519Accepted = runCatching {
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    val b = KeyGenParameterSpec.Builder("hb_a5_sb_x25519", KeyProperties.PURPOSE_AGREE_KEY)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                        .setIsStrongBoxBacked(true)
                    if (!sbRkpdSlowFallback) b.setAttestationChallenge(ch)
                    kpg.initialize(b.build())
                    kpg.generateKeyPair()
                    true
                }.getOrDefault(false)
                if (x25519Accepted) hard += "StrongBox illegally accepted X25519 (software kmr-ta leak!)"
            }
        } finally {
            aliases.forEach { runCatching { if (ks.containsAlias(it)) ks.deleteEntry(it) } }
        }

        val raw = JSONObject().apply {
            put("p384Accepted", p384Accepted)
            put("rsa4096Accepted", rsa4096Accepted)
            put("x25519Accepted", x25519Accepted)
        }.toString()

        val ev = "prohibited(P384=$p384Accepted,RSA4096=$rsa4096Accepted,X25519=$x25519Accepted)" +
            (if (hard.isNotEmpty()) " | ERR=${hard.joinToString("; ")}" else "") +
            (if (soft.isNotEmpty()) " | WARN=${soft.joinToString("; ")}" else "")

        val dur = (System.nanoTime() - t0) / 1000L
        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "强安全芯片算法禁区与硬件约束",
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

            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "强安全芯片算法禁区与硬件约束",
                tier = 2,
                score = 25,
                verdict = "SUSPICIOUS",
                summary = soft.first(),
                evidence = ev,
                code = "A5",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "att_strongbox_limits",
                domain = "attestation",
                title = "强安全芯片算法禁区与硬件约束",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "StrongBox 正确拒绝全部禁区算法 (RSA-4096 / X25519 / P-384)",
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
        sharedKs: KeyStore? = null,
        attestKeyAlias: String? = null,
        captureKeyChars: Boolean = false,
    ): ProbeAttempt {
        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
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
            if (attestKeyAlias != null && !strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                builder.setAttestKeyAlias(attestKeyAlias)
            }
            val tBefore = System.currentTimeMillis()
            val kp = kpg.apply { initialize(builder.build()) }.generateKeyPair()
            val tAfter = System.currentTimeMillis()
            val rawChain = ks.getCertificateChain(alias)
                ?.mapNotNull { it as? X509Certificate }
                .orEmpty()
            if (rawChain.isEmpty()) {
                return ProbeAttempt(false, emptyList(), null, false, challenge, "empty cert chain")
            }

            val capturedChars = if (captureKeyChars) {
                runCatching { ProbeBridge.nativeGetKeystoreKeyChars(alias) }.getOrDefault("")
            } else {
                ""
            }

            var kiSec = -1
            var kiOrigin = -1
            var kiPurposes = 0
            runCatching {
                val priv = (ks.getKey(alias, null) as? PrivateKey) ?: kp.private
                val ki = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore")
                    .getKeySpec(priv, KeyInfo::class.java)
                kiOrigin = ki.origin
                kiPurposes = ki.purposes
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    kiSec = ki.securityLevel
                }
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
            ProbeAttempt(
                ok = true,
                chain = rawChain,
                keyDesc = parsed,
                signVerified = signOk,
                challenge = challenge,
                error = "",
                keyInfoSecLevel = kiSec,
                keyInfoOrigin = kiOrigin,
                keyInfoPurposes = kiPurposes,
                genStartMs = tBefore,
                genEndMs = tAfter,
                keystoreCharsJson = capturedChars,
            )
        } catch (e: StrongBoxUnavailableException) {
            ProbeAttempt(false, emptyList(), null, false, challenge, "StrongBoxUnavailableException")
        } catch (t: Throwable) {
            val causeStr = formatThrowableCause(t)
            ProbeAttempt(false, emptyList(), null, false, challenge, "${t.javaClass.simpleName}: ${t.message}$causeStr")
        } finally {
            runCatching { if (ks.containsAlias(alias)) ks.deleteEntry(alias) }
        }
    }

    /**
     * Generates a non-attested EC-P256 key in StrongBox to verify hardware StrongBox SE liveness
     * and KeyInfo.securityLevel independently of RKP attestation key provisioning.
     */
    private fun runStrongBoxLivenessProbe(): Triple<Boolean, Int, String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return Triple(false, -1, "API<28")
        val alias = "hb_sb_liveness"
        val ks = runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
            .getOrElse { return Triple(false, -1, "KeyStore: ${it.message}") }
        return try {
            runCatching { if (ks.containsAlias(alias)) ks.deleteEntry(alias) }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            kpg.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(true)
                    .build(),
            )
            val kp = kpg.generateKeyPair()
            val priv = (ks.getKey(alias, null) as? PrivateKey) ?: kp.private
            var secLvl = -1
            runCatching {
                val ki = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore")
                    .getKeySpec(priv, KeyInfo::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    secLvl = ki.securityLevel
                }
            }
            val msg = ByteArray(32).also { SecureRandom().nextBytes(it) }
            val sigOk = runCatching {
                val sig = Signature.getInstance("SHA256withECDSA").run {
                    initSign(priv); update(msg); sign()
                }
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(kp.public); update(msg); verify(sig)
                }
            }.getOrDefault(false)
            Triple(sigOk, secLvl, if (sigOk) "" else "sign_verify_failed")
        } catch (t: Throwable) {
            Triple(false, -1, "${t.javaClass.simpleName}: ${t.message}${formatThrowableCause(t)}")
        } finally {
            runCatching { if (ks.containsAlias(alias)) ks.deleteEntry(alias) }
        }
    }

    private fun extractKeystoreErrorCodeSuffix(t: Throwable): String = runCatching {
        val errCode = runCatching { t.javaClass.getMethod("getErrorCode").invoke(t) }.getOrNull()
        val numCode = runCatching { t.javaClass.getMethod("getNumericErrorCode").invoke(t) }.getOrNull()
        if (errCode != null || numCode != null) "($errCode/$numCode)" else ""
    }.getOrDefault("")

    internal fun formatThrowableCause(t: Throwable): String {
        val sb = StringBuilder()
        val selfCode = extractKeystoreErrorCodeSuffix(t)
        if (selfCode.isNotEmpty()) sb.append(selfCode)
        var cur: Throwable? = t.cause
        var depth = 0
        while (cur != null && depth < 5) {
            val extraCode = extractKeystoreErrorCodeSuffix(cur)
            sb.append(" [cause=${cur.javaClass.simpleName}$extraCode: ${cur.message}]")
            val next = cur.cause
            if (next === cur) break
            cur = next
            depth++
        }
        return sb.toString()
    }

    private fun detectFeatureVersion(pm: PackageManager, feature: String): Int {
        if (!pm.hasSystemFeature(feature)) return 0
        val versions = listOf(600, 500, 410, 400, 300, 200, 100, 41, 40)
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

    private val xmlCommentRegex = Regex("<!--[\\s\\S]*?-->")

    private fun scanVintfKeyMint(): VintfScan {
        cachedVintfScan?.let { return it }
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
                val rawTxt = runCatching { f.readText() }.getOrNull() ?: continue
                val txt = xmlCommentRegex.replace(rawTxt, "")
                val hasKmIface = txt.contains("IKeyMintDevice") || txt.contains("IKeymasterDevice")
                if (txt.contains("IKeyMintDevice/default") || (hasKmIface && txt.contains("<instance>default</instance>"))) {
                    hasTee = true
                }
                if (txt.contains("IKeyMintDevice/strongbox") || (hasKmIface && txt.contains("<instance>strongbox</instance>"))) {
                    hasSb = true
                }
                if (txt.contains("IRemotelyProvisionedComponent/default") ||
                    (txt.contains("IRemotelyProvisionedComponent") && txt.contains("<instance>default</instance>"))
                ) {
                    hasRkpTee = true
                }
                if (txt.contains("IRemotelyProvisionedComponent/strongbox") ||
                    (txt.contains("IRemotelyProvisionedComponent") && txt.contains("<instance>strongbox</instance>"))
                ) {
                    hasRkpSb = true
                }
            }
        }
        return VintfScan(hasTee, hasSb, hasRkpTee, hasRkpSb).also { cachedVintfScan = it }
    }

    private fun parseActiveApexVersions(): Map<String, Long> = runCatching {
        val f = File("/apex/apex-info-list.xml")
        if (!f.canRead()) return emptyMap()
        val txt = f.readText()
        val nameRe = Regex("""moduleName="([^"]+)"""")
        val verRe = Regex("""versionCode="(\d+)"""")
        buildMap {
            for (entry in txt.split("<apex-info ").drop(1)) {
                val endIdx = entry.indexOf('>')
                val tag = if (endIdx >= 0) entry.substring(0, endIdx) else entry
                if (!tag.contains("""isActive="true"""")) continue
                val nm = nameRe.find(tag)?.groupValues?.getOrNull(1) ?: continue
                val vc = verRe.find(tag)?.groupValues?.getOrNull(1)?.toLongOrNull() ?: continue
                put(nm, vc)
            }
        }
    }.getOrDefault(emptyMap())

    private fun countActiveApexPackages(): Int {
        val f = File("/apex/apex-info-list.xml")
        if (!f.canRead()) return -1
        return parseActiveApexVersions().size
    }

    internal fun normalizeKeyMintGeneration(ver: Int): Int = when (ver) {
        40, 41 -> 4
        400, 410 -> 400
        else -> if (ver >= 100) (ver / 100) * 100 else ver
    }

    internal fun matchesHuaweiHonorOemIdentity(manufacturer: String, brand: String): Boolean {
        val nativeMfr = readSysProp("ro.product.manufacturer")
        val nativeBrand = readSysProp("ro.product.brand")
        val m = nativeMfr.ifEmpty { manufacturer }.trim()
        val b = nativeBrand.ifEmpty { brand }.trim()
        return m.equals("HUAWEI", ignoreCase = true) ||
            b.equals("HUAWEI", ignoreCase = true) ||
            m.equals("HONOR", ignoreCase = true) ||
            b.equals("HONOR", ignoreCase = true)
    }

    internal fun matchesHuaweiHonorSubject(subjectName: String): Boolean {
        if (subjectName.isBlank()) return false
        if (KNOWN_TEST_ROOT_MARKERS.any { subjectName.contains(it, ignoreCase = true) }) return false
        return subjectName.contains("CN=Huawei", ignoreCase = true) ||
            subjectName.contains("OU=Huawei CBG", ignoreCase = true) ||
            subjectName.contains("O=Huawei", ignoreCase = true) ||
            subjectName.contains("CN=Honor", ignoreCase = true) ||
            subjectName.contains("OU=Honor", ignoreCase = true) ||
            subjectName.contains("O=Honor", ignoreCase = true)
    }

    internal fun isVerifiedHuaweiHonorOemRoot(
        manufacturer: String,
        brand: String,
        root: X509Certificate?,
    ): Boolean {
        if (root == null || !matchesHuaweiHonorOemIdentity(manufacturer, brand)) return false
        if (root.subjectX500Principal != root.issuerX500Principal) return false
        if (!matchesHuaweiHonorSubject(root.subjectX500Principal.name)) return false
        if (root.basicConstraints < 0) return false
        val alg = root.publicKey.algorithm
        if (!alg.equals("RSA", ignoreCase = true) && !alg.equals("EC", ignoreCase = true)) return false
        return runCatching {
            root.verify(root.publicKey)
            true
        }.getOrDefault(false)
    }

    internal fun isLegacyQualcommPixel(device: String?, product: String?, model: String?): Boolean {
        val d = device?.trim()?.lowercase(Locale.US).orEmpty()
        val p = product?.trim()?.lowercase(Locale.US).orEmpty()
        if (d in LEGACY_QUALCOMM_PIXEL_CODENAMES || p in LEGACY_QUALCOMM_PIXEL_CODENAMES) {
            return true
        }
        val m = model?.trim().orEmpty()
        return m.isNotEmpty() && LEGACY_QUALCOMM_PIXEL_MODEL_REGEX.matches(m)
    }

    internal fun isTensorPixelQualcommContradiction(
        gpuOk: Boolean,
        isQualcommGpu: Boolean,
        sdkInt: Int,
        buildBrand: String,
        buildDevice: String,
        buildProduct: String,
        buildModel: String,
        attBrand: String? = null,
        attDevice: String? = null,
        attProduct: String? = null,
        attModel: String? = null,
        requireBothBrandAndModelForBuildOnly: Boolean = false,
    ): Boolean {
        if (!gpuOk || !isQualcommGpu) return false
        val buildClaimsPixel = if (requireBothBrandAndModelForBuildOnly) {
            buildBrand.equals("google", ignoreCase = true) && buildModel.startsWith("Pixel", ignoreCase = true)
        } else {
            buildBrand.equals("google", ignoreCase = true) || buildModel.startsWith("Pixel", ignoreCase = true)
        }
        val attClaimsPixel = attBrand.equals("google", ignoreCase = true) ||
            (attModel?.startsWith("Pixel", ignoreCase = true) == true)
        if (!buildClaimsPixel && !attClaimsPixel) return false

        // Pixel 5a (barbet, last Qualcomm Pixel) EOL'd at Android 14 (SDK 34).
        // On SDK >= 35, no stock Qualcomm Pixel exists; spoofing first_api_level=30 cannot bypass!
        if (sdkInt >= 35) return true

        val legacyByBuild = isLegacyQualcommPixel(buildDevice, buildProduct, buildModel)
        val hasAttIdentity = !attDevice.isNullOrEmpty() || !attProduct.isNullOrEmpty() || !attModel.isNullOrEmpty()
        val legacyByAtt = isLegacyQualcommPixel(attDevice, attProduct, attModel)
        val isLegacy = if (hasAttIdentity) (legacyByAtt && legacyByBuild) else legacyByBuild
        return !isLegacy
    }

    internal fun isValidLockedSelfSignedCustomAvb(
        rot: ParsedRootOfTrust,
        isOfficialGoogleHw: Boolean,
        propVbState: String,
        propFlashLocked: String,
        propVbDevState: String,
        propVbDigest: String,
    ): Boolean {
        if (!rot.deviceLocked || rot.verifiedBootState != 1 || !isOfficialGoogleHw) return false
        if (rot.verifiedBootKey.size != 32 || rot.verifiedBootKey.all { it == 0.toByte() }) return false
        if (rot.verifiedBootKey.toSet().size <= 4 || shannonEntropyBits(rot.verifiedBootKey) < 3.5) return false
        val vbh = rot.verifiedBootHash ?: return false
        if (vbh.size != 32 || vbh.all { it == 0.toByte() }) return false
        if (vbh.toSet().size <= 4 || shannonEntropyBits(vbh) < 3.5) return false
        if (rot.verifiedBootKey.contentEquals(vbh)) return false

        // Reject any prop-vs-RoT contradiction
        if (propVbState.isNotEmpty() && !propVbState.equals("yellow", ignoreCase = true)) return false
        if (propFlashLocked == "0") return false
        if (propVbDevState.equals("unlocked", ignoreCase = true)) return false
        val vbhHex = vbh.toHex()
        if (propVbDigest.length == 64 && !propVbDigest.equals(vbhHex, ignoreCase = true)) return false
        return true
    }

    internal fun classifyBootState(
        rot: ParsedRootOfTrust?,
        isOfficialGoogleHw: Boolean,
        isOemHwRoot: Boolean,
        crlHardHit: Boolean,
        rkpVbMismatch: Boolean,
        propVbState: String,
        propFlashLocked: String,
        propVbDevState: String,
        anyHardBreak: Boolean,
        isUnpinnedOemRoot: Boolean = false,
    ): String {
        val trustedPinnedRoot = isOfficialGoogleHw || isOemHwRoot
        val reversePropSplit = rot != null && rot.deviceLocked && rot.verifiedBootState == 0 && (
            propVbState.equals("orange", true) ||
                propFlashLocked == "0" ||
                propVbDevState.equals("unlocked", true)
            )
        val selfSignedPropSplit = rot != null && rot.deviceLocked && rot.verifiedBootState == 1 && (
            (propVbState.isNotEmpty() && !propVbState.equals("yellow", true)) ||
                propFlashLocked == "0" ||
                propVbDevState.equals("unlocked", true)
            )
        val forwardPropSplit = rot != null && (!rot.deviceLocked || rot.verifiedBootState != 0) && (
            propVbState.equals("green", true) ||
                propFlashLocked == "1" ||
                propVbDevState.equals("locked", true)
            )

        return when {
            rot == null -> "UNAVAILABLE"
            rot.verifiedBootState == 3 -> "FAILED_RED"
            rot.deviceLocked && rot.verifiedBootState == 0 -> {
                when {
                    crlHardHit || rkpVbMismatch || reversePropSplit || anyHardBreak -> "SPOOFED_GREEN (eGreen)"
                    trustedPinnedRoot -> "NATIVE_GREEN"
                    isUnpinnedOemRoot -> "UNPINNED_OEM_ROOT"
                    else -> "SPOOFED_GREEN (eGreen)"
                }
            }
            rot.deviceLocked && rot.verifiedBootState == 1 -> {
                when {
                    crlHardHit || rkpVbMismatch || selfSignedPropSplit || anyHardBreak -> "SPOOFED_YELLOW"
                    trustedPinnedRoot -> "SELF_SIGNED_YELLOW"
                    isUnpinnedOemRoot -> "UNPINNED_OEM_ROOT"
                    else -> "SPOOFED_YELLOW"
                }
            }
            !rot.deviceLocked && rot.verifiedBootState == 1 -> "SPOOFED_YELLOW"
            (rot.deviceLocked && rot.verifiedBootState == 2) || (!rot.deviceLocked && rot.verifiedBootState == 0) -> {
                "FORCED_OR_SPLIT_ORANGE (fOrange)"
            }
            !rot.deviceLocked && rot.verifiedBootState == 2 -> {
                when {
                    forwardPropSplit || crlHardHit -> "FORCED_OR_SPLIT_ORANGE (fOrange)"
                    trustedPinnedRoot -> "NATIVE_ORANGE"
                    isUnpinnedOemRoot -> "UNPINNED_OEM_ROOT"
                    else -> "FORCED_OR_SPLIT_ORANGE (fOrange)"
                }
            }
            else -> "UNKNOWN(${rot.verifiedBootState})"
        }
    }

    internal fun matchCrlEntry(
        crlMap: Map<String, Pair<String, String>>,
        serial: BigInteger,
    ): Pair<String, String>? {
        val hexNoZero = serial.toString(16).lowercase(Locale.US)
        val hexBytes = serial.toByteArray().toHex()
        val hexTrim = hexBytes.trimStart('0').ifEmpty { "0" }
        val decStr = serial.toString(10)
        return crlMap[hexNoZero] ?: crlMap[hexTrim] ?: crlMap[decStr] ?: crlMap[hexBytes]
    }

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
    internal fun readDerTlv(buf: ByteArray, offset: Int, limit: Int): DerTlv? {
        if (offset < 0 || offset >= limit || limit > buf.size) return null
        var p = offset
        val b0 = buf[p++].toInt() and 0xFF
        val tagClass = (b0 ushr 6) and 0x03
        val constructed = (b0 and 0x20) != 0
        var tagNum = b0 and 0x1F
        var nonCanonical = false
        if (tagNum == 0x1F) {
            tagNum = 0
            var count = 0
            var done = false
            while (p < limit && count < 4) {
                val b = buf[p++].toInt() and 0xFF
                if (count == 0 && (b and 0x7F) == 0) nonCanonical = true // non-minimal base-128 high tag
                tagNum = (tagNum shl 7) or (b and 0x7F)
                count++
                if ((b and 0x80) == 0) {
                    done = true
                    break
                }
            }
            if (!done || tagNum < 31) return null
        }
        if (p >= limit) return null
        val lenByte = buf[p++].toInt() and 0xFF
        val len: Int
        if ((lenByte and 0x80) == 0) {
            len = lenByte
        } else {
            val nBytes = lenByte and 0x7F
            if (nBytes == 0 || nBytes > 4 || p + nBytes > limit) return null
            var v = 0L
            for (i in 0 until nBytes) {
                val b = buf[p++].toInt() and 0xFF
                if (i == 0 && b == 0) nonCanonical = true
                v = (v shl 8) or b.toLong()
            }
            if (v < 128L) nonCanonical = true
            if (v > (limit - p).toLong()) return null
            len = v.toInt()
        }
        if (len < 0 || len > limit - p) return null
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

    internal fun parseKeyDescriptionFromExtension(extOctetWrapped: ByteArray): ParsedKeyDescription {
        val outer = readDerTlv(extOctetWrapped, 0, extOctetWrapped.size)
            ?: return malformedKd("outer octet string missing")
        if (outer.nextOffset != extOctetWrapped.size) return malformedKd("trailing bytes after outer OCTET STRING")
        val seq = readDerTlv(extOctetWrapped, outer.valueStart, outer.valueStart + outer.valueLen)
            ?: return malformedKd("KeyDescription sequence missing")
        if (seq.tagClass != 0 || seq.tagNumber != 16) return malformedKd("root element not SEQUENCE")
        if (seq.nextOffset != outer.valueStart + outer.valueLen) return malformedKd("trailing bytes after KeyDescription SEQUENCE")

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
        val swListRaw = parseAuthList(extOctetWrapped, items[6])
        val teeListRaw = parseAuthList(extOctetWrapped, items[7])
        val outerNonCanon = outer.nonCanonicalLength || seq.nonCanonicalLength
        val swList = if (outerNonCanon) swListRaw.copy(nonCanonicalDer = true) else swListRaw
        val teeList = if (outerNonCanon || teeListRaw.rootOfTrust?.nonCanonicalBool == true) {
            teeListRaw.copy(nonCanonicalDer = true)
        } else {
            teeListRaw
        }
        val anyTrunc = swList.derTruncated || teeList.derTruncated

        return ParsedKeyDescription(
            attestationVersion = attVer,
            attestationSecurityLevel = attSec,
            keymasterVersion = kmVer,
            keymasterSecurityLevel = kmSec,
            challenge = challenge,
            swEnforced = swList,
            teeEnforced = teeList,
            derMalformed = anyTrunc,
            derError = if (anyTrunc) "truncated TLV inside AuthorizationList" else "",
        )
    }

    private fun parseAuthList(buf: ByteArray, seqTlv: DerTlv): ParsedAuthList {
        var strictlyAsc = true
        var outOrderDetail = ""
        var nonCanon = seqTlv.nonCanonicalLength
        var truncated = false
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
            val tagObj = readDerTlv(buf, p, end)
            if (tagObj == null) {
                truncated = true
                break
            }
            if (tagObj.nonCanonicalLength) nonCanon = true
            if (tagObj.tagClass == 2) {
                val tn = tagObj.tagNumber
                if (tn <= prevTag) {
                    strictlyAsc = false
                    if (outOrderDetail.isEmpty()) outOrderDetail = "tag $tn after $prevTag"
                }
                prevTag = tn
                val inner = readDerTlv(buf, tagObj.valueStart, tagObj.valueStart + tagObj.valueLen)
                if (inner == null) {
                    truncated = true
                } else {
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
            derTruncated = truncated,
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
            val e = readDerTlv(buf, p, end) ?: return null
            elems += e
            p = e.nextOffset
        }
        if (elems.size < 3) return null
        val vbk = buf.copyOfRange(elems[0].valueStart, elems[0].valueStart + elems[0].valueLen)
        val boolByte = if (elems[1].valueLen == 1) (buf[elems[1].valueStart].toInt() and 0xFF) else -1
        val nonCanonBool = (elems[1].valueLen != 1 || (boolByte != 0x00 && boolByte != 0xFF))
        val locked = elems[1].valueLen > 0 && buf[elems[1].valueStart] != 0.toByte()
        val state = readDerInt(buf, elems[2]).toInt()
        val vbh = if (elems.size >= 4) {
            buf.copyOfRange(elems[3].valueStart, elems[3].valueStart + elems[3].valueLen)
        } else {
            null
        }
        return ParsedRootOfTrust(vbk, locked, state, vbh, nonCanonBool)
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
            false, err, true, true, emptyList(), null, null, null, false, null, null, null,
            null, null, null, null, null, emptyList(), emptyList(),
            null, null, null, null, null, false, "", 0,
        )
        return ParsedKeyDescription(-1, -1, -1, -1, ByteArray(0), empty, empty, true, err)
    }

    private fun hasVendorStrongBoxXml(): Boolean {
        cachedVendorSbXml?.let { return it }
        val dirs = listOf("/vendor/etc/permissions", "/odm/etc/permissions", "/system/etc/permissions")
        var found = false
        for (d in dirs) {
            val files = runCatching { File(d).listFiles() }.getOrNull() ?: continue
            for (f in files) {
                if (!f.isFile || !f.name.contains("strongbox", ignoreCase = true)) continue
                val txt = runCatching { xmlCommentRegex.replace(f.readText(), "") }.getOrNull()
                if (txt == null) {
                    found = true
                    break
                }
                // Ignore files that only declare <unavailable-feature name="android.hardware.strongbox_keystore"/>
                val hasAvail = txt.contains("<feature") && txt.contains("strongbox_keystore")
                val onlyUnavail = !hasAvail && txt.contains("<unavailable-feature")
                if (!onlyUnavail) {
                    found = true
                    break
                }
            }
            if (found) break
        }
        cachedVendorSbXml = found
        return found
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

    // Direct Bionic /dev/__properties__ read — bypasses Java-layer SystemProperties.get() hooks!
    private fun readSysProp(key: String): String = runCatching {
        ProbeBridge.nativeGetSystemProperty(key).trim()
    }.getOrDefault("")

    private fun readSysPropRaw(key: String): String = runCatching {
        ProbeBridge.nativeGetSystemProperty(key)
    }.getOrDefault("")

    internal fun parsePatchDateUtcSec(patchDigits: String): Long? {
        val d = patchDigits.filter { it.isDigit() }
        if (d.length < 6) return null
        val y = d.substring(0, 4).toIntOrNull() ?: return null
        val m = d.substring(4, 6).toIntOrNull() ?: return null
        val day = if (d.length >= 8) (d.substring(6, 8).toIntOrNull() ?: 1) else 1
        if (y !in 2018..2099 || m !in 1..12 || day !in 1..31) return null
        return runCatching {
            val cal = java.util.GregorianCalendar(java.util.TimeZone.getTimeZone("UTC"))
            cal.clear()
            cal.set(y, m - 1, day, 0, 0, 0)
            cal.timeInMillis / 1000L
        }.getOrNull()
    }

    // =========================================================================
    // [A9] OhMyKeymint / Keystore2 Native Binder Honeypot Oracle (OMK-1/2/4/5)
    // =========================================================================
    private fun runProbeA9OmkBinderOracle(
        binderJson: JSONObject,
        teeKmVer: Int,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val gpuVendor = binderJson.optString("gpuVendorId", "")
        // SoC-gated QTI check: only run 17-op slot + MIN_SECONDS_BETWEEN_OPS differential on QTI KeyMint v1
        val runQtiSlots = gpuVendor.equals("0x5143", ignoreCase = true) && teeKmVer == 100
        val raw = runCatching { ProbeBridge.nativeRunOmkBinderOracle(runQtiSlots) }.getOrElse { "{}" }
        val j = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
        val dur = j.optLong("durationUs", (System.nanoTime() - t0) / 1000L)

        if (!j.optBoolean("avail", false)) {
            return HoneyBadgerFinding(
                id = "att_omk_binder_oracle",
                domain = "attestation",
                title = "密钥库操作句柄生命周期与异常链一致性",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "libbinder_ndk Keystore2 TEE 通道不可达，跳过操作句柄与异常链校验",
                evidence = raw.take(260),
                code = "A9",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        }

        val hitFaaEmpty = j.optBoolean("hitFaaEmpty", false)
        val hitDbRs = j.optBoolean("hitDbRs", false)
        val hitWrapRedacted = j.optBoolean("hitWrapRedacted", false)
        val hitRsbinderFmt = j.optBoolean("hitRsbinderFmt", false)
        val hitCh256OmkFmt = j.optBoolean("hitCh256OmkFmt", false)

        val binderRttP50Us = j.optLong("binderRttP50Us", 0L)
        val aesOkCnt = j.optInt("aesOkCnt", 0)
        val aesMinUs = j.optLong("aesMinUs", 0L)
        val aesP50Us = j.optLong("aesP50Us", 0L)
        val aesMaxUs = j.optLong("aesMaxUs", 0L)
        val aesSpreadUs = j.optLong("aesSpreadUs", 0L)
        val aesInBand = j.optInt("aesInBand", 0)
        // Normalize OMK-4 delay floor against null-TA Binder RTT baseline so slow/throttled devices never FP!
        val minNormalizedP50 = maxOf(12000L, binderRttP50Us * 4L)
        val hitAesDelayFloor = aesOkCnt == 15 && aesMinUs >= 7500L && aesP50Us >= minNormalizedP50 &&
            aesSpreadUs >= 6000L && aesInBand >= 12

        val earlyBootGenExc = j.optInt("earlyBootGenExc", -99)
        val earlyBootOpExc = j.optInt("earlyBootOpExc", -99)
        val earlyBootOpSerr = j.optInt("earlyBootOpSerr", 0)
        // Per AOSP KeyMint spec, generateKey(EARLY_BOOT_ONLY) may succeed, whereas createOperation() MUST reject (-73) after boot!
        val hitEarlyBootAccepted = (earlyBootGenExc == 0 && earlyBootOpExc == 0)

        val qtiProbed = j.optBoolean("qtiProbed", false)
        val slot17Opened = j.optInt("slot17Opened", 0)
        val slot17Op0Exc = j.optInt("slot17Op0Exc", -99)
        val slot35Opened = j.optInt("slot35Opened", 0)
        val slot35Op0Exc = j.optInt("slot35Op0Exc", -99)
        val msboGenExc = j.optInt("msboGenExc", -99)
        val msboGenSerr = j.optInt("msboGenSerr", 0)
        val hitQtiKmrTaMismatch = qtiProbed && slot17Opened == 17 && slot17Op0Exc == 0 &&
            msboGenExc == -8 && msboGenSerr == -38

        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()

        if (hitFaaEmpty) {
            hard += "Synthetic IKeystoreOperation carrier: abort()->finish() returned empty EX_SERVICE_SPECIFIC(-28) msg (psz=${j.optInt("faaPsz")}B vs getMissing=${j.optInt("getMissRawLen")}B)"
        }
        if (hitDbRs) {
            hard += "Non-AOSP Keystore2 source path leaked in Binder exception: system/security/keystore2/src/db.rs"
        }
        if (hitWrapRedacted) {
            hard += "Non-AOSP importWrappedKey() exception format leaked: 'alias_present=... blob_present=...' (AOSP prints KeyDescriptor)"
        }
        if (hitEarlyBootAccepted) {
            hard += "TAG_EARLY_BOOT_ONLY createOperation() unexpectedly succeeded after boot completed (synthetic KeyMint HAL)"
        }

        if (hitAesDelayFloor) {
            soft += "Synthetic operation delay floor on 15x16B AES-GCM update(): min=${aesMinUs}us p50=${aesP50Us}us (rtt=${binderRttP50Us}us) spread=${aesSpreadUs}us ($aesInBand/15 in 8-28ms)"
        }
        if (hitQtiKmrTaMismatch) {
            soft += "Hardware op-slot/rate-limit mismatch (kmVer=100): 17th concurrent op did NOT prune op[0] (slot35=$slot35Opened,op1=$slot35Op0Exc) AND MIN_SECONDS_BETWEEN_OPS rejected (-38)"
        }
        if (hitCh256OmkFmt && hitRsbinderFmt && hard.isEmpty()) {
            soft += "Non-standard Binder Debug format + custom generateKey error string observed (ErrorCode/ResponseCode numeric fmt)"
        }

        val ev = "faaEmpty=$hitFaaEmpty(psz=${j.optInt("faaPsz")},len=${j.optInt("faaRawLen")}) " +
            "markers(dbRs=$hitDbRs,wrapRed=$hitWrapRedacted,rsb=$hitRsbinderFmt,ch256=$hitCh256OmkFmt) " +
            "eb=(gen=$earlyBootGenExc,op=$earlyBootOpExc,serr=$earlyBootOpSerr) " +
            "aes16B(ok=$aesOkCnt/15,rtt=${binderRttP50Us}us,min=${aesMinUs}us,p50=${aesP50Us}us,spread=${aesSpreadUs}us) " +
            "qti(probed=$qtiProbed,s17op0=${slot17Op0Exc},s35=${slot35Opened}/${slot35Op0Exc},msbo=${msboGenSerr})" +
            (if (hard.isNotEmpty()) " | HARD=${hard.joinToString("; ")}" else "") +
            (if (soft.isNotEmpty()) " | SOFT=${soft.joinToString("; ")}" else "")

        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_omk_binder_oracle",
                domain = "attestation",
                title = "密钥库操作句柄生命周期与异常链一致性",
                tier = 1,
                score = 80,
                verdict = "DETECTED",
                summary = hard.first(),
                evidence = ev,
                code = "A9",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_omk_binder_oracle",
                domain = "attestation",
                title = "密钥库操作句柄生命周期与异常链一致性",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = soft.first(),
                evidence = ev,
                code = "A9",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "att_omk_binder_oracle",
                domain = "attestation",
                title = "密钥库操作句柄生命周期与异常链一致性",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "Keystore2 操作句柄生命周期、异常链来源与 16B AES-GCM 延迟分布均符合原生硬件实现",
                evidence = ev,
                code = "A9",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    // =========================================================================
    // [A10] KeyMint VTS Characteristics Closure & Wrapped-Import / Usage Differential
    //  - H1:  Attestation cert hardwareEnforced (705/706/718/719) == keystore2 getKeyEntry TEE chars
    //  - H1b: EC key TEE chars (705/706/718/719) == AES key TEE chars (same boot & security level)
    //  - H3a: importWrappedKey differential (normal RSA WRAP_KEY ctrl vs app-attest-key-attested exp)
    //  - H4a: setMaxUsageCount(1) TEE placement differential (direct vs app-attest-key-attested)
    // =========================================================================
    internal fun derLenBytes(n: Int): ByteArray {
        if (n < 0x80) return byteArrayOf(n.toByte())
        val tmp = ByteArrayOutputStream()
        var v = n
        while (v > 0) {
            tmp.write(v and 0xff)
            v = v ushr 8
        }
        val be = tmp.toByteArray().reversedArray()
        return byteArrayOf((0x80 or be.size).toByte()) + be
    }

    internal fun derTlv(tag: ByteArray, value: ByteArray): ByteArray =
        tag + derLenBytes(value.size) + value

    internal fun derCtxTag(num: Int): ByteArray {
        if (num < 0x1f) return byteArrayOf((0xa0 or num).toByte())
        val digits = ArrayList<Int>()
        var v = num
        while (v > 0) {
            digits.add(v and 0x7f)
            v = v ushr 7
        }
        digits.reverse()
        val out = ByteArray(1 + digits.size)
        out[0] = 0xbf.toByte()
        for (i in digits.indices) {
            out[i + 1] = (if (i == digits.lastIndex) digits[i] else (digits[i] or 0x80)).toByte()
        }
        return out
    }

    private fun derUintBytes(value: Int): ByteArray {
        if (value == 0) return byteArrayOf(0)
        val tmp = ByteArrayOutputStream()
        var v = value
        while (v > 0) {
            tmp.write(v and 0xff)
            v = v ushr 8
        }
        val be = tmp.toByteArray().reversedArray()
        return if ((be[0].toInt() and 0x80) != 0) byteArrayOf(0) + be else be
    }

    internal fun derInt(value: Int): ByteArray = derTlv(byteArrayOf(0x02), derUintBytes(value))

    internal fun derOctets(bytes: ByteArray): ByteArray = derTlv(byteArrayOf(0x04), bytes)

    internal fun derExplicitInt(tagNum: Int, value: Int): ByteArray =
        derTlv(derCtxTag(tagNum), derInt(value))

    internal fun derExplicitSetOfInt(tagNum: Int, vararg values: Int): ByteArray {
        val body = ByteArrayOutputStream()
        for (v in values.sorted()) body.write(derInt(v))
        return derTlv(derCtxTag(tagNum), derTlv(byteArrayOf(0x31), body.toByteArray()))
    }

    internal fun derExplicitNull(tagNum: Int): ByteArray =
        derTlv(derCtxTag(tagNum), byteArrayOf(0x05, 0x00))

    /**
     * Builds an AOSP-compliant DER SecureKeyWrapper (exact CTS ImportWrappedKeyTest layout)
     * wrapping a random 256-bit AES-GCM key under the given RSA-2048 OAEP-SHA256/MGF1-SHA1 wrapping key.
     */
    private fun buildAospWrappedAesKeyDer(wrappingPubKey: PublicKey, rng: SecureRandom): ByteArray {
        val rawAesKey = ByteArray(32).also { rng.nextBytes(it) }
        val transportKey = ByteArray(32).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }

        // KeyDescription ::= SEQUENCE { keyFormat INTEGER(3=RAW), keyParams AuthorizationList }
        // AuthorizationList tags in strict ascending order: 1, 2, 3, 4, 6, 8, 503
        val authBody = ByteArrayOutputStream().apply {
            write(derExplicitSetOfInt(1, 0, 1))   // PURPOSE = { ENCRYPT(0), DECRYPT(1) }
            write(derExplicitInt(2, 32))          // ALGORITHM = AES(32)
            write(derExplicitInt(3, 256))         // KEY_SIZE = 256
            write(derExplicitSetOfInt(4, 32))     // BLOCK_MODE = { GCM(32) }
            write(derExplicitSetOfInt(6, 1))      // PADDING = { NONE(1) }
            write(derExplicitInt(8, 128))         // MIN_MAC_LENGTH = 128
            write(derExplicitNull(503))           // NO_AUTH_REQUIRED = NULL
        }.toByteArray()
        val authSeq = derTlv(byteArrayOf(0x30), authBody)
        val keyDesc = derTlv(byteArrayOf(0x30), derInt(3 /* RAW */) + authSeq)

        // Encrypt transportKey with RSA/ECB/OAEPWithSHA-256AndMGF1Padding (AOSP standard wrapping spec)
        val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
        val rsa = Cipher.getInstance("RSA/ECB/OAEPPadding").apply {
            init(Cipher.ENCRYPT_MODE, wrappingPubKey, oaepSpec)
        }
        val encTransportKey = rsa.doFinal(transportKey)

        // Encrypt rawAesKey with AES-256-GCM using keyDesc as AAD
        val gcm = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(transportKey, "AES"), GCMParameterSpec(128, iv))
            updateAAD(keyDesc)
        }
        val ctWithTag = gcm.doFinal(rawAesKey)
        val encKey = ctWithTag.copyOfRange(0, ctWithTag.size - 16)
        val gcmTag = ctWithTag.copyOfRange(ctWithTag.size - 16, ctWithTag.size)

        // SecureKeyWrapper ::= SEQUENCE { version(0), encTransportKey, iv, keyDesc, encKey, tag }
        val wrapperBody = ByteArrayOutputStream().apply {
            write(derInt(0))
            write(derOctets(encTransportKey))
            write(derOctets(iv))
            write(keyDesc)
            write(derOctets(encKey))
            write(derOctets(gcmTag))
        }.toByteArray()
        return derTlv(byteArrayOf(0x30), wrapperBody)
    }

    private fun extractThrowableChainSummary(t: Throwable): String {
        val sb = StringBuilder()
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 5) {
            if (depth > 0) sb.append(" <- ")
            sb.append(cur.javaClass.simpleName)
            val m = cur.message?.replace('\n', ' ')?.take(120)
            if (!m.isNullOrBlank()) sb.append("(").append(m).append(")")
            cur = cur.cause
            depth++
        }
        return sb.toString()
    }

    private fun isInvalidKeyBlobError(errSummary: String): Boolean {
        return errSummary.contains("INVALID_KEY_BLOB", ignoreCase = true) ||
            errSummary.contains("-33") ||
            errSummary.contains("Invalid key blob", ignoreCase = true)
    }

    private fun runProbeA10CharAndWrapDiff(
        context: Context,
        sharedKs: KeyStore?,
        primaryEc: ProbeAttempt? = null,
        sharedAttestAlias: String? = null,
        a6DirectUse1Kd: ParsedKeyDescription? = null,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val ks = sharedKs ?: runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }.getOrNull()
            ?: return HoneyBadgerFinding(
                id = "att_vts_char_wrap_diff",
                domain = "attestation",
                title = "密钥特征闭环与包装导入差分",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AndroidKeyStore 不可用",
                evidence = "",
                code = "A10",
                phase = 4,
                durationUs = (System.nanoTime() - t0) / 1000L,
            )

        val rng = SecureRandom()
        val aliases = listOf(
            "hb_a10_ec", "hb_a10_aes", "hb_a10_ak",
            "hb_a10_wrap_ctrl", "hb_a10_wrap_exp", "hb_a10_imp_ctrl", "hb_a10_imp_exp",
            "hb_a10_u1_direct", "hb_a10_u1_ak",
        )
        fun cleanup() {
            aliases.forEach { a -> runCatching { if (ks.containsAlias(a)) ks.deleteEntry(a) } }
        }
        cleanup()

        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()

        // H1 + H1b telemetry
        var h1Avail = false
        var h1bAvail = false
        val h1Mismatches = mutableListOf<String>()
        val h1bMismatches = mutableListOf<String>()
        var ecCharsJson = JSONObject()
        var aesCharsJson = JSONObject()
        var ecCertLevels = JSONObject()

        // H3a telemetry
        val hasAppAttestKey = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY)
        var akOk = false
        var h3aAvail = false
        var h3aCtrlOk = false
        var h3aExpOk = false
        var h3aCtrlErr = ""
        var h3aExpErr = ""

        // H4a telemetry
        var h4aAvail = false
        var h4aDirectTee = -1
        var h4aDirectSw = -1
        var h4aAkTee = -1
        var h4aAkSw = -1

        try {
            // -----------------------------------------------------------------
            // 1. [H1 + H1b] Attested EC cert hwEnforced vs Keystore2 getKeyEntry TEE chars,
            //    and EC TEE chars vs AES TEE chars (same boot & security level)
            //    Reuses primary hb_tee_ec_1 cert + captured chars when available (saves 1 full direct keygen!)
            // -----------------------------------------------------------------
            runCatching {
                val hw: ParsedAuthList?
                val ecRaw: String
                if (primaryEc != null && primaryEc.ok && primaryEc.keystoreCharsJson.isNotEmpty()) {
                    hw = primaryEc.keyDesc?.teeEnforced
                    ecRaw = primaryEc.keystoreCharsJson
                } else {
                    val ch = ByteArray(24).also { rng.nextBytes(it) }
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpg.initialize(
                        KeyGenParameterSpec.Builder("hb_a10_ec", KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(ch)
                            .build(),
                    )
                    kpg.generateKeyPair()
                    val cert = ks.getCertificateChain("hb_a10_ec")?.firstOrNull() as? X509Certificate
                    val kd = cert?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                    hw = kd?.teeEnforced
                    ecRaw = runCatching { ProbeBridge.nativeGetKeystoreKeyChars("hb_a10_ec") }.getOrDefault("{}")
                }
                if (hw != null) {
                    ecCertLevels = JSONObject().apply {
                        put("osVer", hw.osVersion ?: -1)
                        put("osPl", hw.osPatchLevel ?: -1)
                        put("vendorPl", hw.vendorPatchLevel ?: -1)
                        put("bootPl", hw.bootPatchLevel ?: -1)
                    }
                }
                ecCharsJson = runCatching { JSONObject(ecRaw) }.getOrElse { JSONObject() }

                val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                kg.init(
                    KeyGenParameterSpec.Builder(
                        "hb_a10_aes",
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    )
                        .setKeySize(128)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build(),
                )
                kg.generateKey()
                val aesRaw = runCatching { ProbeBridge.nativeGetKeystoreKeyChars("hb_a10_aes") }.getOrDefault("{}")
                aesCharsJson = runCatching { JSONObject(aesRaw) }.getOrElse { JSONObject() }

                val ecTee = ecCharsJson.optJSONObject("tee")
                val aesTee = aesCharsJson.optJSONObject("tee")
                val fields = listOf(
                    Triple("osVer", 705, hw?.osVersion),
                    Triple("osPl", 706, hw?.osPatchLevel),
                    Triple("vendorPl", 718, hw?.vendorPatchLevel),
                    Triple("bootPl", 719, hw?.bootPatchLevel),
                )

                if (hw != null && ecCharsJson.optBoolean("avail", false) && ecTee != null) {
                    var compared = 0
                    for ((k, tagNum, certVal) in fields) {
                        val charVal = ecTee.optInt(k, -1)
                        if (certVal != null && certVal > 0 && charVal > 0) {
                            compared++
                            if (certVal != charVal) {
                                h1Mismatches += "tag$tagNum(cert=$certVal!=chars=$charVal)"
                            }
                        }
                    }
                    h1Avail = compared > 0
                    if (h1Mismatches.isNotEmpty()) {
                        hard += "证明证书与密钥特征不一致 [H1]: ${h1Mismatches.joinToString(", ")}"
                    }
                }

                if (ecCharsJson.optBoolean("avail", false) && aesCharsJson.optBoolean("avail", false) &&
                    ecTee != null && aesTee != null
                ) {
                    var compared = 0
                    for ((k, tagNum, _) in fields) {
                        val ecVal = ecTee.optInt(k, -1)
                        val aesVal = aesTee.optInt(k, -1)
                        if (ecVal > 0 && aesVal > 0) {
                            compared++
                            if (ecVal != aesVal) {
                                h1bMismatches += "tag$tagNum(ec=$ecVal!=aes=$aesVal)"
                            }
                        }
                    }
                    h1bAvail = compared > 0
                    if (h1bMismatches.isNotEmpty()) {
                        hard += "同级非对称与对称密钥特征分裂 [H1b]: ${h1bMismatches.joinToString(", ")}"
                    }
                }
            }

            // -----------------------------------------------------------------
            // 2. [H3a + H4a] App-Attest-Key Differential (API 31+ & FEATURE_KEYSTORE_APP_ATTEST_KEY)
            //    Reuses Phase 2A/A1 shared PURPOSE_ATTEST_KEY and A6 direct maxUsage=1 key!
            // -----------------------------------------------------------------
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && hasAppAttestKey) {
                val effectiveAkAlias = if (sharedAttestAlias != null && ks.containsAlias(sharedAttestAlias)) {
                    akOk = true
                    sharedAttestAlias
                } else {
                    runCatching {
                        val chAk = ByteArray(24).also { rng.nextBytes(it) }
                        val kpgAk = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        kpgAk.initialize(
                            KeyGenParameterSpec.Builder("hb_a10_ak", KeyProperties.PURPOSE_ATTEST_KEY)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setAttestationChallenge(chAk)
                                .build(),
                        )
                        kpgAk.generateKeyPair()
                        akOk = ks.containsAlias("hb_a10_ak")
                    }
                    "hb_a10_ak"
                }

                if (akOk) {
                    // [H3a] importWrappedKey differential: normal RSA WRAP_KEY vs attest-key-attested RSA WRAP_KEY
                    runCatching {
                        val kpgWrap = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
                        // Control: NO setAttestKeyAlias & NO attestation challenge -> stays on real HW in patch mode
                        kpgWrap.initialize(
                            KeyGenParameterSpec.Builder("hb_a10_wrap_ctrl", KeyProperties.PURPOSE_WRAP_KEY)
                                .setKeySize(2048)
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                                .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                                .build(),
                        )
                        val ctrlPub = kpgWrap.generateKeyPair().public

                        // Experiment: attested by app-owned attest key -> routed through software TA if simulated
                        val chExp = ByteArray(24).also { rng.nextBytes(it) }
                        kpgWrap.initialize(
                            KeyGenParameterSpec.Builder("hb_a10_wrap_exp", KeyProperties.PURPOSE_WRAP_KEY)
                                .setKeySize(2048)
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                                .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                                .setAttestKeyAlias(effectiveAkAlias)
                                .setAttestationChallenge(chExp)
                                .build(),
                        )
                        val expPub = kpgWrap.generateKeyPair().public

                        val wrapSpecCtrl = KeyGenParameterSpec.Builder("hb_a10_wrap_ctrl", KeyProperties.PURPOSE_WRAP_KEY)
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                            .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                            .build()
                        val wrapSpecExp = KeyGenParameterSpec.Builder("hb_a10_wrap_exp", KeyProperties.PURPOSE_WRAP_KEY)
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                            .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                            .build()

                        val derCtrl = buildAospWrappedAesKeyDer(ctrlPub, rng)
                        try {
                            ks.setEntry(
                                "hb_a10_imp_ctrl",
                                WrappedKeyEntry(derCtrl, "hb_a10_wrap_ctrl", "RSA/ECB/OAEPPadding", wrapSpecCtrl),
                                null,
                            )
                            h3aCtrlOk = ks.containsAlias("hb_a10_imp_ctrl")
                        } catch (t: Throwable) {
                            h3aCtrlErr = extractThrowableChainSummary(t)
                        }

                        val derExp = buildAospWrappedAesKeyDer(expPub, rng)
                        try {
                            ks.setEntry(
                                "hb_a10_imp_exp",
                                WrappedKeyEntry(derExp, "hb_a10_wrap_exp", "RSA/ECB/OAEPPadding", wrapSpecExp),
                                null,
                            )
                            h3aExpOk = ks.containsAlias("hb_a10_imp_exp")
                        } catch (t: Throwable) {
                            h3aExpErr = extractThrowableChainSummary(t)
                        }

                        when {
                            h3aCtrlOk && h3aExpOk -> h3aAvail = true
                            h3aCtrlOk && !h3aExpOk -> {
                                h3aAvail = true
                                hard += "包装密钥导入路径差分异常 [H3a]: 对照包装密钥导入成功，经自建证明密钥签发的包装密钥导入失败 ($h3aExpErr)"
                            }
                            !h3aCtrlOk && !h3aExpOk &&
                                isInvalidKeyBlobError(h3aCtrlErr) && isInvalidKeyBlobError(h3aExpErr) -> {
                                h3aAvail = true
                                soft += "包装密钥导入双路径均返回 INVALID_KEY_BLOB (-33) [H3a]: 疑似包装密钥在软件层生成而导入转发硬件"
                            }
                            else -> h3aAvail = false // OEM unsupported / non-blob error -> graceful skip (0 FP)
                        }
                    }

                    // [H4a] setMaxUsageCount(1) TEE enforcement differential: direct vs attest-key-attested
                    runCatching {
                        val kpgU1 = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        val kd1 = a6DirectUse1Kd ?: run {
                            val ch1 = ByteArray(16).also { rng.nextBytes(it) }
                            kpgU1.initialize(
                                KeyGenParameterSpec.Builder("hb_a10_u1_direct", KeyProperties.PURPOSE_SIGN)
                                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                    .setDigests(KeyProperties.DIGEST_SHA256)
                                    .setAttestationChallenge(ch1)
                                    .setMaxUsageCount(1)
                                    .build(),
                            )
                            kpgU1.generateKeyPair()
                            (ks.getCertificateChain("hb_a10_u1_direct")?.firstOrNull() as? X509Certificate)
                                ?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }
                        }

                        val ch2 = ByteArray(16).also { rng.nextBytes(it) }
                        kpgU1.initialize(
                            KeyGenParameterSpec.Builder("hb_a10_u1_ak", KeyProperties.PURPOSE_SIGN)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .setAttestationChallenge(ch2)
                                .setAttestKeyAlias(effectiveAkAlias)
                                .setMaxUsageCount(1)
                                .build(),
                        )
                        kpgU1.generateKeyPair()
                        val kd2 = (ks.getCertificateChain("hb_a10_u1_ak")?.firstOrNull() as? X509Certificate)
                            ?.getExtensionValue(ATTESTATION_OID)?.let { parseKeyDescriptionFromExtension(it) }

                        if (kd1 != null && kd2 != null) {
                            h4aAvail = true
                            h4aDirectTee = kd1.teeEnforced.usageCountLimit ?: -1
                            h4aDirectSw = kd1.swEnforced.usageCountLimit ?: -1
                            h4aAkTee = kd2.teeEnforced.usageCountLimit ?: -1
                            h4aAkSw = kd2.swEnforced.usageCountLimit ?: -1
                            val directInTee = (h4aDirectTee == 1)
                            val akInTee = (h4aAkTee == 1)
                            if (directInTee != akInTee) {
                                hard += "单次使用计数执行级别差分 [H4a]: direct(tee=$h4aDirectTee,sw=$h4aDirectSw) != attestKey(tee=$h4aAkTee,sw=$h4aAkSw)"
                            }
                        }
                    }
                }
            }
        } finally {
            cleanup()
        }

        val dur = (System.nanoTime() - t0) / 1000L
        val raw = JSONObject().apply {
            put("h1Avail", h1Avail)
            put("h1bAvail", h1bAvail)
            put("h1Mismatches", h1Mismatches.joinToString("; "))
            put("h1bMismatches", h1bMismatches.joinToString("; "))
            put("ecCertLevels", ecCertLevels)
            put("ecKeyChars", ecCharsJson)
            put("aesKeyChars", aesCharsJson)
            put("hasAppAttestKey", hasAppAttestKey)
            put("akOk", akOk)
            put("h3aAvail", h3aAvail)
            put("h3aCtrlOk", h3aCtrlOk)
            put("h3aExpOk", h3aExpOk)
            put("h3aCtrlErr", h3aCtrlErr)
            put("h3aExpErr", h3aExpErr)
            put("h4aAvail", h4aAvail)
            put("h4aDirectTee", h4aDirectTee)
            put("h4aDirectSw", h4aDirectSw)
            put("h4aAkTee", h4aAkTee)
            put("h4aAkSw", h4aAkSw)
        }.toString()

        val ecTee = ecCharsJson.optJSONObject("tee")
        val aesTee = aesCharsJson.optJSONObject("tee")
        val ev = "H1(avail=$h1Avail,mis=${h1Mismatches.size},cert=${ecCertLevels.optInt("vendorPl",-1)}/${ecCertLevels.optInt("bootPl",-1)},chr=${ecTee?.optInt("vendorPl",-1)}/${ecTee?.optInt("bootPl",-1)}) | " +
            "H1b(avail=$h1bAvail,mis=${h1bMismatches.size},aes=${aesTee?.optInt("vendorPl",-1)}/${aesTee?.optInt("bootPl",-1)}) | " +
            "H3a(avail=$h3aAvail,ctrl=$h3aCtrlOk,exp=$h3aExpOk) | " +
            "H4a(avail=$h4aAvail,dir=$h4aDirectTee/$h4aDirectSw,ak=$h4aAkTee/$h4aAkSw)"

        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_vts_char_wrap_diff",
                domain = "attestation",
                title = "密钥特征闭环与包装导入差分",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hard.joinToString(" | "),
                evidence = ev,
                code = "A10",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            soft.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_vts_char_wrap_diff",
                domain = "attestation",
                title = "密钥特征闭环与包装导入差分",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = soft.joinToString(" | "),
                evidence = ev,
                code = "A10",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            !h1Avail && !h1bAvail && !h3aAvail && !h4aAvail -> HoneyBadgerFinding(
                id = "att_vts_char_wrap_diff",
                domain = "attestation",
                title = "密钥特征闭环与包装导入差分",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "当前设备密钥库接口或特性受限，跳过特征闭环与包装导入差分校验",
                evidence = ev,
                code = "A10",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "att_vts_char_wrap_diff",
                domain = "attestation",
                title = "密钥特征闭环与包装导入差分",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "证明证书与密钥特征、跨算法级别、包装密钥导入及单次计数路径均一致",
                evidence = ev,
                code = "A10",
                phase = 4,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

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

    // =========================================================================
    // [A8] RKP ProvisioningInfo (OID .30) + Google Official CRL + API 36 MODULE_HASH + eGreen/fOrange
    // =========================================================================
    private data class A8Result(
        val finding: HoneyBadgerFinding,
        val bootStateClass: String,
        val rkpVbState: String,
        val rkpAttestedEntity: String,
        val crlStatus: String,
    )

    private fun evaluateA8RkpCrlAndBootClass(
        context: Context,
        primary: ProbeAttempt,
        teeEc1: ProbeAttempt,
        teeRsa: ProbeAttempt,
        sbAttempt: ProbeAttempt,
        kd: ParsedKeyDescription?,
        rot: ParsedRootOfTrust?,
        rootClass: String,
        teeKmVer: Int,
        vintfRkpTee: Boolean,
        propVbState: String,
        propFlashLocked: String,
        propVbDevState: String,
        priorFindings: List<HoneyBadgerFinding>,
    ): A8Result {
        val t0 = System.nanoTime()
        val hardIssues = mutableListOf<String>()
        val softIssues = mutableListOf<String>()

        val isOfficialGoogleHw = rootClass == "Google Official Hardware Root"
        val isUnpinnedOemRoot = rootClass.startsWith("UNPINNED_OEM_ROOT")
        val isPinnedOemHwRoot = rootClass.startsWith("OEM_HARDWARE_ROOT") || rootClass.startsWith("OEM_NON_GMS_ROOT")

        // 1. Parse RKP ProvisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30) on TEE & StrongBox chains
        val teeRkp = findRkpProvisioningInfo(teeEc1.chain) ?: findRkpProvisioningInfo(primary.chain)
        val sbRkp = findRkpProvisioningInfo(sbAttempt.chain)
        val activeRkp = teeRkp ?: sbRkp
        var rkpVbMismatch = false

        fun auditRkpChain(label: String, attempt: ProbeAttempt, rkp: RkpProvisioningInfo?) {
            if (!attempt.ok || rkp == null) return
            val leafKd = attempt.keyDesc
            val leafSec = leafKd?.attestationSecurityLevel ?: -1
            val leafRot = leafKd?.teeEnforced?.rootOfTrust ?: leafKd?.swEnforced?.rootOfTrust
            if (rkp.nonCanonicalDer) {
                hardIssues += "$label RKP ProvisioningInfo outer ASN.1 DER non-canonical"
            }
            if (rkp.isLostDevice == true) {
                hardIssues += "$label RKP ProvisioningInfo reports is_lost_device=true"
            }
            if (rkp.attestedEntity.equals("TEE", true) && leafSec == 2) {
                hardIssues += "$label RKP ProvisioningInfo entity=TEE contradicts leaf STRONGBOX (cross-level reuse!)"
            }
            if (rkp.attestedEntity.equals("STRONG_BOX", true) && leafSec == 1) {
                hardIssues += "$label RKP ProvisioningInfo entity=STRONG_BOX contradicts leaf TEE (cross-level reuse!)"
            }
            if (rkp.vbState.isNotEmpty() && leafRot != null) {
                val expectedState = when (rkp.vbState.lowercase()) {
                    "green" -> 0
                    "yellow" -> 1
                    "orange" -> 2
                    "red" -> 3
                    else -> -1
                }
                if (expectedState >= 0 && leafRot.verifiedBootState != expectedState) {
                    rkpVbMismatch = true
                    hardIssues += "$label RKP Google-signed vb_state='${rkp.vbState}' contradicts leaf RootOfTrust=${bootStateName(leafRot.verifiedBootState)} (eGreen/fOrange patch!)"
                }
            }
        }
        auditRkpChain("TEE", teeEc1, teeRkp)
        auditRkpChain("SB", sbAttempt, sbRkp)

        // 2. Google Official CRL (assets/attestation_status_snapshot.json) & Certificate Validity Window
        var crlEntriesCount = 0
        val crlHits = mutableListOf<String>()
        var crlHardHit = false
        var crlSoftHit = false
        val expiryIssues = mutableListOf<String>()
        var legacyRootExempt = false

        // Always load and check Google CRL (never skip CRL for unpinned OEM roots!)
        val crlMap = loadCrlMap(context)
        if (crlMap != null) crlEntriesCount = crlMap.size

        val nowMs = System.currentTimeMillis()
        val chainsToAudit = listOf("TEE_EC" to teeEc1.chain, "TEE_RSA" to teeRsa.chain, "SB" to sbAttempt.chain)
        for ((tag, ch) in chainsToAudit) {
            if (ch.isEmpty()) continue
            val chainRoot = ch.last()
            val chainRootSha = sha256Hex(chainRoot.encoded)
            val isLegacyFactoryRoot = chainRootSha == LEGACY_RSA_ROOT_SHA256 ||
                chainRoot.subjectX500Principal.name.contains("f92009e853b6b045", ignoreCase = true)

            for (i in ch.indices) {
                val cert = ch[i]
                // CRL lookup using all canonical hex & decimal representations (process-cached map!)
                if (crlMap != null) {
                    val serial = cert.serialNumber
                    val hexNoZero = serial.toString(16).lowercase(Locale.US)
                    val hitPair = matchCrlEntry(crlMap, serial)
                    if (hitPair != null) {
                        val (st, rsn) = hitPair
                        val entryDesc = "$tag[$i]($hexNoZero)=$st:$rsn"
                        if (entryDesc !in crlHits) crlHits += entryDesc
                        if (st.equals("REVOKED", true) &&
                            (rsn.equals("KEY_COMPROMISE", true) || rsn.equals("CA_COMPROMISE", true))
                        ) {
                            crlHardHit = true
                            hardIssues += "Google CRL hit: $entryDesc (leaked/compromised keybox!)"
                        } else {
                            crlSoftHit = true
                            softIssues += "Google CRL notice: $entryDesc"
                        }
                    }
                }

                // Certificate expiry rules (honoring Google policy for legacy f92009e853b6b045 factory certs & capped leaves)
                val isLeaf = (i == 0)
                val spanDays = TimeUnit.MILLISECONDS.toDays(cert.notAfter.time - cert.notBefore.time)
                val isRkpCert = cert.getExtensionValue(PROVISIONING_INFO_OID) != null || (!isLeaf && spanDays in 1L..180L)
                val expired = nowMs > cert.notAfter.time + 86_400_000L
                val notYetValid = cert.notBefore.time > 86_400_000L && nowMs < cert.notBefore.time - 86_400_000L
                if (expired || notYetValid) {
                    val leafCappedByLegacyRoot = isLeaf && isLegacyFactoryRoot && !isRkpCert &&
                        abs(cert.notAfter.time - chainRoot.notAfter.time) <= 86_400_000L
                    if ((!isLeaf && isLegacyFactoryRoot && !isRkpCert) || leafCappedByLegacyRoot) {
                        legacyRootExempt = true
                    } else if (isLeaf || isRkpCert) {
                        val msg = "$tag[$i] ${if (expired) "expired" else "notYetValid"}"
                        if (msg !in expiryIssues) expiryIssues += msg
                        softIssues += "Cert validity anomaly: $msg"
                    }
                }
            }
        }

        // [OMK-6] Static local_rkp keybox cross-check: expired short-lived RKP batch cert on device with no VINTF RKP HAL
        val localRkpMismatch = activeRkp != null && !vintfRkpTee && expiryIssues.any { it.contains("expired") }
        if (localRkpMismatch) {
            softIssues += "Static local_rkp mismatch: expired RKP batch cert (${expiryIssues.joinToString(", ")}) without VINTF IRemotelyProvisionedComponent HAL"
        }

        // 3. [A8+] API 36+ KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH) SHA-256 + DER SET OF + APEX Closure
        val certModHashHex = kd?.teeEnforced?.moduleHashHex?.ifEmpty { kd.swEnforced.moduleHashHex }.orEmpty()
        var suppModHashStatus = when {
            Build.VERSION.SDK_INT < 36 -> "SKIP_API_LT_36"
            teeKmVer < 400 -> "SKIP_KM_LT_400"
            certModHashHex.length != 64 -> "SKIP_NO_TAG724"
            else -> "UNAVAILABLE"
        }
        var suppModHashMatch: Boolean? = null
        var suppModHashCalcHex = ""
        var suppModDerValid: Boolean? = null
        var suppModCount = 0
        var suppModSetCanonical: Boolean? = null
        var apexXmlChecked = 0
        var apexVerMismatches = 0
        if (Build.VERSION.SDK_INT >= 36 && teeKmVer >= 400 && certModHashHex.length == 64) {
            val suppBytes = fetchApi36SupplementaryModuleHash(context)
            if (suppBytes == null) {
                suppModHashStatus = "UNAVAILABLE"
            } else {
                suppModHashCalcHex = sha256Hex(suppBytes)
                val parsedMods = parseApi36ModulesDer(suppBytes)
                suppModDerValid = parsedMods.outerValid
                suppModCount = parsedMods.modules.size
                suppModSetCanonical = parsedMods.setCanonicalOrder
                val matched = suppModHashCalcHex.equals(certModHashHex, ignoreCase = true)
                suppModHashMatch = matched
                suppModHashStatus = if (matched) "MATCH" else "MISMATCH"
                if (!matched) {
                    hardIssues += "API 36 KeyStoreManager MODULE_HASH SHA-256 (${suppModHashCalcHex.take(12)}) != cert Tag 724 (${certModHashHex.take(12)})!"
                } else if (parsedMods.outerValid && parsedMods.modules.isNotEmpty()) {
                    // Cross-check active APEX versions against DER Modules (exact module name intersection only -> 0% FP!)
                    val activeApex = parseActiveApexVersions()
                    for ((modName, modVer) in parsedMods.modules) {
                        val xmlVer = activeApex[modName] ?: continue
                        apexXmlChecked++
                        if (xmlVer != modVer) {
                            apexVerMismatches++
                            if (hardIssues.size < 4) {
                                hardIssues += "A8+ API 36 MODULE_HASH APEX version split on $modName: DER=$modVer != apex-info-list.xml=$xmlVer"
                            }
                        }
                    }
                }
            }
        }

        // 5. Compute Definitive 6-State Boot/Attestation Classification (NATIVE_GREEN / eGreen / fOrange / ...)
        val priorAttHardBreak = priorFindings.any {
            it.domain == "attestation" && it.tier == 1 && it.verdict == "DETECTED"
        }
        val anyHardBreak = priorAttHardBreak || hardIssues.isNotEmpty()
        val bootStateClass = classifyBootState(
            rot = rot,
            isOfficialGoogleHw = isOfficialGoogleHw,
            isOemHwRoot = isPinnedOemHwRoot,
            crlHardHit = crlHardHit,
            rkpVbMismatch = rkpVbMismatch,
            propVbState = propVbState,
            propFlashLocked = propFlashLocked,
            propVbDevState = propVbDevState,
            anyHardBreak = anyHardBreak,
            isUnpinnedOemRoot = isUnpinnedOemRoot,
        )

        val crlStatusStr = when {
            crlHardHit -> "REVOKED_COMPROMISED (${crlHits.size})"
            crlSoftHit -> "NOTICE (${crlHits.size})"
            isPinnedOemHwRoot -> "EXEMPT_OEM_ROOT"
            crlEntriesCount > 0 -> "CLEAN ($crlEntriesCount entries)"
            else -> "UNAVAILABLE"
        }

        val rawA8 = JSONObject().apply {
            put("bootStateClass", bootStateClass)
            put("rkpPresent", activeRkp != null)
            put("rkpAttestedEntity", activeRkp?.attestedEntity ?: "")
            put("rkpVbState", activeRkp?.vbState ?: "")
            put("rkpCertsIssued", activeRkp?.certsIssued ?: -1L)
            put("rkpSysPatchLevel", activeRkp?.sysPatchLevel ?: -1L)
            put("rkpIsLostDevice", activeRkp?.isLostDevice ?: false)
            put("sbRkpEntity", sbRkp?.attestedEntity ?: "")
            put("sbRkpVbState", sbRkp?.vbState ?: "")
            put("crlEntriesLoaded", crlEntriesCount)
            put("crlStatus", crlStatusStr)
            put("crlHits", crlHits.joinToString("; "))
            put("legacyRootExpiryExempt", legacyRootExempt)
            put("certExpiryIssues", expiryIssues.joinToString("; "))
            put("vintfRkpTee", vintfRkpTee)
            put("localRkpMismatch", localRkpMismatch)
            put("api36SuppModHashStatus", suppModHashStatus)
            put("api36SuppModHashMatch", suppModHashMatch?.toString() ?: "n/a")
            put("api36SuppModHashCalcPrefix", suppModHashCalcHex.take(16))
            put("api36SuppModDerValid", suppModDerValid?.toString() ?: "n/a")
            put("api36SuppModCount", suppModCount)
            put("api36SuppModSetCanonical", suppModSetCanonical?.toString() ?: "n/a")
            put("api36ApexXmlChecked", apexXmlChecked)
            put("api36ApexVerMismatches", apexVerMismatches)
            put("priorAttHardBreak", priorAttHardBreak)
            put("noteGblMode1", "Hardware GBL Mode 1 fake-lock yields native-grade chain; cross-check Domain B/C/D")
        }.toString()

        val ev = "bootClass=$bootStateClass rkp(ent=${activeRkp?.attestedEntity ?: "-"},vb=${activeRkp?.vbState ?: "-"},cnt=${activeRkp?.certsIssued ?: -1}) " +
            "crl=$crlStatusStr api36ModHash=$suppModHashStatus(mods=$suppModCount,apexChk=$apexXmlChecked,mis=$apexVerMismatches)" +
            (if (hardIssues.isNotEmpty()) " | HARD=${hardIssues.joinToString("; ")}" else "") +
            (if (softIssues.isNotEmpty()) " | SOFT=${softIssues.joinToString("; ")}" else "")

        val dur = (System.nanoTime() - t0) / 1000L
        val finding = when {
            hardIssues.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hardIssues.first(),
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )

            softIssues.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 2,
                score = 30,
                verdict = "SUSPICIOUS",
                summary = softIssues.first(),
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )

            !primary.ok || primary.chain.isEmpty() || rot == null -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = if (priorAttHardBreak) {
                    "证明证书链或 RootOfTrust 不可用 (bootClass=$bootStateClass)，无法完成 RKP/CRL 与启动态判别（但域 A 其他探针触发硬性破绽）"
                } else {
                    "证明证书链或 RootOfTrust 不可用（未预置或纯 RKP 离线待联网），跳过 RKP/CRL 与启动态判别"
                },
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )

            priorAttHardBreak -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "RKP/CRL ($crlEntriesCount 条) 与 MODULE_HASH ($suppModHashStatus) 本项未见异常，但因域 A 其他探针触发硬性破绽，综合归类为 $bootStateClass",
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )

            isUnpinnedOemRoot -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "证书链归类为 $bootStateClass（OEM 硬件根尚未锚定）；Google CRL ($crlEntriesCount 条) 与 RKP/API 36 MODULE_HASH ($suppModHashStatus) 校验通过",
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )

            else -> HoneyBadgerFinding(
                id = "att_rkp_crl_egreen",
                domain = "attestation",
                title = "远程配置、证书吊销与启动态判别",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "证书链判别为 $bootStateClass；RKP ProvisioningInfo、Google CRL ($crlEntriesCount 条) 与 API 36 MODULE_HASH ($suppModHashStatus) 校验通过",
                evidence = ev,
                code = "A8",
                phase = 2,
                durationUs = dur,
                rawEvidence = rawA8,
            )
        }

        return A8Result(
            finding = finding,
            bootStateClass = bootStateClass,
            rkpVbState = activeRkp?.vbState.orEmpty(),
            rkpAttestedEntity = activeRkp?.attestedEntity.orEmpty(),
            crlStatus = crlStatusStr,
        )
    }

    internal data class ParsedApi36Modules(
        val outerValid: Boolean,
        val setCanonicalOrder: Boolean,
        val modules: List<Pair<String, Long>>,
    )

    internal fun parseApi36ModulesDer(buf: ByteArray): ParsedApi36Modules {
        val outer = readDerTlv(buf, 0, buf.size) ?: return ParsedApi36Modules(false, false, emptyList())
        if (outer.tagClass != 0 || (outer.tagNumber != 16 && outer.tagNumber != 17) || outer.nextOffset != buf.size) {
            return ParsedApi36Modules(false, false, emptyList())
        }
        val mods = mutableListOf<Pair<String, Long>>()
        var setCanonical = true
        var prevRaw: ByteArray? = null
        var p = outer.valueStart
        val end = outer.valueStart + outer.valueLen
        while (p < end) {
            val item = readDerTlv(buf, p, end) ?: return ParsedApi36Modules(false, false, mods)
            if (outer.tagNumber == 17) {
                val curRaw = buf.copyOfRange(p, item.nextOffset)
                val pr = prevRaw
                if (pr != null && compareUnsignedLex(pr, curRaw) > 0) setCanonical = false
                prevRaw = curRaw
            }
            if (item.tagClass == 0 && item.tagNumber == 16) {
                val nameTlv = readDerTlv(buf, item.valueStart, item.valueStart + item.valueLen)
                val verTlv = nameTlv?.let { readDerTlv(buf, it.nextOffset, item.valueStart + item.valueLen) }
                if (nameTlv != null && verTlv != null && nameTlv.valueLen > 0) {
                    val nm = String(buf, nameTlv.valueStart, nameTlv.valueLen, Charsets.UTF_8)
                    val ver = readDerInt(buf, verTlv)
                    mods += nm to ver
                }
            }
            p = item.nextOffset
        }
        return ParsedApi36Modules(true, setCanonical, mods)
    }

    private fun compareUnsignedLex(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

    private fun loadCrlMap(context: Context): Map<String, Pair<String, String>>? {
        cachedCrlMap?.let { return it }
        return runCatching {
            val root = context.assets.open("attestation_status_snapshot.json")
                .bufferedReader(Charsets.UTF_8)
                .use { JSONObject(it.readText()) }
            val entries = root.optJSONObject("entries") ?: return@runCatching null
            val map = HashMap<String, Pair<String, String>>(entries.length() * 2)
            val keys = entries.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val o = entries.optJSONObject(k) ?: continue
                map[k.lowercase(Locale.US)] = o.optString("status", "REVOKED") to o.optString("reason", "UNKNOWN")
            }
            cachedCrlMap = map
            map
        }.getOrNull()
    }

    private fun fetchApi36SupplementaryModuleHash(context: Context): ByteArray? {
        val candidateClasses = listOf(
            "android.security.KeyStoreManager",
            "android.security.keystore.KeyStoreManager",
        )
        val moduleHashTag = -1879047468 // KM_TAG_MODULE_HASH = (9 << 28) | 724
        for (clsName in candidateClasses) {
            val bytes = runCatching {
                val cls = Class.forName(clsName)
                val mgr = runCatching { context.getSystemService(cls) }.getOrNull()
                    ?: runCatching { cls.getMethod("getInstance").invoke(null) }.getOrNull()
                    ?: return@runCatching null
                val tag = runCatching { cls.getField("MODULE_HASH").getInt(null) }.getOrDefault(moduleHashTag)
                val m = cls.getMethod("getSupplementaryAttestationInfo", Int::class.javaPrimitiveType)
                m.invoke(mgr, tag) as? ByteArray
            }.getOrNull()
            if (bytes != null && bytes.isNotEmpty()) return bytes
        }
        return null
    }

    private fun findRkpProvisioningInfo(chain: List<X509Certificate>): RkpProvisioningInfo? {
        for (i in 1 until chain.size) {
            val parsed = parseRkpProvisioningInfo(chain[i], i)
            if (parsed != null) return parsed
        }
        return null
    }

    private fun parseRkpProvisioningInfo(cert: X509Certificate, certIndex: Int): RkpProvisioningInfo? {
        val raw = cert.getExtensionValue(PROVISIONING_INFO_OID) ?: return null
        val outer = readDerTlv(raw, 0, raw.size) ?: return null
        if (outer.tagClass != 0 || outer.tagNumber != 4 || outer.valueLen <= 0) return null
        val cbor = raw.copyOfRange(outer.valueStart, outer.valueStart + outer.valueLen)
        return decodeProvisioningInfoCbor(cbor, certIndex, outer.nonCanonicalLength)
    }

    // Minimal zero-dependency RFC 8949 CBOR Map decoder for RKP ProvisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30)
    internal fun decodeProvisioningInfoCbor(
        buf: ByteArray,
        certIndex: Int,
        nonCanonicalDer: Boolean,
    ): RkpProvisioningInfo? {
        if (buf.isEmpty()) return null
        var pos = 0

        fun readUint(addl: Int): Long? {
            if (addl < 24) return addl.toLong()
            val nBytes = when (addl) {
                24 -> 1
                25 -> 2
                26 -> 4
                27 -> 8
                else -> return null
            }
            if (pos + nBytes > buf.size) return null
            var v = 0L
            for (i in 0 until nBytes) {
                v = (v shl 8) or (buf[pos++].toInt() and 0xFF).toLong()
            }
            return v
        }

        fun skipItem(depth: Int = 0): Boolean {
            if (depth > 12 || pos >= buf.size) return false
            val b = buf[pos++].toInt() and 0xFF
            val major = b ushr 5
            val addl = b and 0x1F
            return when (major) {
                0, 1 -> readUint(addl) != null
                2, 3 -> {
                    if (addl == 31) {
                        while (pos < buf.size && (buf[pos].toInt() and 0xFF) != 0xFF) {
                            if (!skipItem(depth + 1)) return false
                        }
                        if (pos >= buf.size) return false
                        pos++
                        true
                    } else {
                        val lenL = readUint(addl) ?: return false
                        if (lenL < 0L || lenL > (buf.size - pos).toLong()) return false
                        pos += lenL.toInt()
                        true
                    }
                }
                4 -> {
                    if (addl == 31) {
                        while (pos < buf.size && (buf[pos].toInt() and 0xFF) != 0xFF) {
                            if (!skipItem(depth + 1)) return false
                        }
                        if (pos >= buf.size) return false
                        pos++
                        true
                    } else {
                        val cntL = readUint(addl) ?: return false
                        if (cntL < 0L || cntL > 256L) return false
                        repeat(cntL.toInt()) { if (!skipItem(depth + 1)) return false }
                        true
                    }
                }
                5 -> {
                    if (addl == 31) {
                        while (pos < buf.size && (buf[pos].toInt() and 0xFF) != 0xFF) {
                            if (!skipItem(depth + 1) || !skipItem(depth + 1)) return false
                        }
                        if (pos >= buf.size) return false
                        pos++
                        true
                    } else {
                        val cntL = readUint(addl) ?: return false
                        if (cntL < 0L || cntL > 256L) return false
                        repeat(cntL.toInt()) { if (!skipItem(depth + 1) || !skipItem(depth + 1)) return false }
                        true
                    }
                }
                6 -> readUint(addl) != null && skipItem(depth + 1)
                7 -> when {
                    addl < 24 -> true
                    addl == 24 -> { if (buf.size - pos < 1) false else { pos += 1; true } }
                    addl == 25 -> { if (buf.size - pos < 2) false else { pos += 2; true } }
                    addl == 26 -> { if (buf.size - pos < 4) false else { pos += 4; true } }
                    addl == 27 -> { if (buf.size - pos < 8) false else { pos += 8; true } }
                    else -> false
                }
                else -> false
            }
        }

        fun readIntVal(): Long? {
            if (pos >= buf.size) return null
            val saved = pos
            val b = buf[pos++].toInt() and 0xFF
            val major = b ushr 5
            val addl = b and 0x1F
            val res = when (major) {
                0 -> readUint(addl)
                1 -> readUint(addl)?.let { -1L - it }
                else -> null
            }
            if (res == null) pos = saved
            return res
        }

        fun readTextVal(): String? {
            if (pos >= buf.size) return null
            val saved = pos
            val b = buf[pos++].toInt() and 0xFF
            if ((b ushr 5) != 3) { pos = saved; return null }
            val lenL = readUint(b and 0x1F)
            if (lenL == null || lenL < 0L || lenL > (buf.size - pos).toLong()) {
                pos = saved
                return null
            }
            val len = lenL.toInt()
            val s = String(buf, pos, len, Charsets.UTF_8)
            pos += len
            return s
        }

        fun readBoolVal(): Boolean? {
            if (pos >= buf.size) return null
            val saved = pos
            val b = buf[pos++].toInt() and 0xFF
            return when (b) {
                0xF4 -> false
                0xF5 -> true
                else -> { pos = saved; null }
            }
        }

        val head = buf[pos++].toInt() and 0xFF
        if ((head ushr 5) != 5) return null
        val addl = head and 0x1F
        val indef = (addl == 31)
        val countL = if (indef) Long.MAX_VALUE else (readUint(addl) ?: return null)
        if (!indef && (countL < 0L || countL > 256L)) return null
        val count = if (indef) Int.MAX_VALUE else countL.toInt()

        var certsIssued: Long? = null
        var attestedEntity = ""
        var isLost: Boolean? = null
        var sysPatch: Long? = null
        var vbState = ""

        var idx = 0
        while (idx < count && pos < buf.size) {
            if (indef && (buf[pos].toInt() and 0xFF) == 0xFF) {
                pos++
                break
            }
            val key = readIntVal()
            if (key == null) {
                if (!skipItem() || !skipItem()) break
            } else {
                when (key) {
                    1L -> certsIssued = readIntVal() ?: run { skipItem(); null }
                    4L -> attestedEntity = readTextVal() ?: run { skipItem(); "" }
                    6L -> isLost = readBoolVal() ?: run { skipItem(); null }
                    7L -> sysPatch = readIntVal() ?: run { skipItem(); null }
                    8L -> vbState = readTextVal() ?: run { skipItem(); "" }
                    else -> if (!skipItem()) break
                }
            }
            idx++
        }

        return RkpProvisioningInfo(
            certsIssued = certsIssued,
            attestedEntity = attestedEntity,
            isLostDevice = isLost,
            sysPatchLevel = sysPatch,
            vbState = vbState,
            certIndex = certIndex,
            nonCanonicalDer = nonCanonicalDer,
        )
    }

    internal fun shannonEntropyBits(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in bytes) counts[b.toInt() and 0xFF]++
        val n = bytes.size.toDouble()
        var h = 0.0
        for (c in counts) {
            if (c > 0) {
                val p = c / n
                h -= p * (ln(p) / ln(2.0))
            }
        }
        return h
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    private fun ByteArray.toHex(): String = joinToString("") { String.format(Locale.US, "%02x", it) }
}
