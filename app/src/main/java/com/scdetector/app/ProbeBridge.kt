package com.scdetector.app

import org.json.JSONObject
import java.util.Locale

/**
 * Abstract gateway over native JNI probe entrypoints, enabling JVM unit tests and fakes
 * without loading `libhbprobe.so`.
 */
interface NativeProbeGateway {
    fun runHoneyBadger(): String
    fun runScanEx(probeCsv: String, phaseMask: Int, flags: Int): String
    fun listProbes(): String
    fun runProbeB2(libA: String, libB: String): String
    fun runAppZygoteProbe(): String
    fun runIsolatedViewProbe(): String
    fun runMainRoScopeFp(): String
    fun runKeystoreBinderProbe(): String
    fun runOmkBinderOracle(runQtiSlots: Boolean): String
    fun getKeystoreKeyChars(alias: String): String
    fun getPriorityUser(uid: Int): Int
    fun getSystemProperty(key: String): String
    fun getSoterServiceProps(): String
}

object ProbeBridge : NativeProbeGateway {
    const val OPT_RAW_EVIDENCE = 1 shl 0
    const val OPT_NO_POLLUTE = 1 shl 1

    init {
        System.loadLibrary("hbprobe")
    }

    external fun nativeRunHoneyBadger(): String

    external fun nativeRunScanEx(probeCsv: String, phaseMask: Int, flags: Int): String

    external fun nativeListProbes(): String

    external fun nativeRunProbeB2(libA: String, libB: String): String

    external fun nativeRunAppZygoteProbe(): String

    external fun nativeRunIsolatedViewProbe(): String

    external fun nativeRunMainRoScopeFp(): String

    external fun nativeRunKeystoreBinderProbe(): String

    external fun nativeRunOmkBinderOracle(runQtiSlots: Boolean): String

    external fun nativeGetKeystoreKeyChars(alias: String): String

    external fun nativeGetPriorityUser(uid: Int): Int

    external fun nativeGetSystemProperty(key: String): String

    external fun nativeGetSoterServiceProps(): String

    override fun runHoneyBadger(): String = nativeRunHoneyBadger()

    override fun runScanEx(probeCsv: String, phaseMask: Int, flags: Int): String =
        nativeRunScanEx(probeCsv, phaseMask, flags)

    override fun listProbes(): String = nativeListProbes()

    override fun runProbeB2(libA: String, libB: String): String = nativeRunProbeB2(libA, libB)

    override fun runAppZygoteProbe(): String = nativeRunAppZygoteProbe()

    override fun runIsolatedViewProbe(): String = nativeRunIsolatedViewProbe()

    override fun runMainRoScopeFp(): String = nativeRunMainRoScopeFp()

    override fun runKeystoreBinderProbe(): String = nativeRunKeystoreBinderProbe()

    override fun runOmkBinderOracle(runQtiSlots: Boolean): String = nativeRunOmkBinderOracle(runQtiSlots)

    override fun getKeystoreKeyChars(alias: String): String = nativeGetKeystoreKeyChars(alias)

    override fun getPriorityUser(uid: Int): Int = nativeGetPriorityUser(uid)

    override fun getSystemProperty(key: String): String = nativeGetSystemProperty(key)

    override fun getSoterServiceProps(): String = nativeGetSoterServiceProps()
}

data class ProbeExecutionPlan(
    val probeCsv: String,
    val phaseMask: Int,
    val flags: Int,
    val probeTokens: Set<String>,
    val isBatch2Single: Boolean,
    val isAttSingle: Boolean,
    val isSoterSingle: Boolean,
    val isHmaSingle: Boolean,
    val isArtSingle: Boolean,
    val isSingleNative: Boolean,
    val shouldRunNative: Boolean,
    val shouldRunAttestation: Boolean,
    val attestationOnlyCodes: Set<String>?,
    val shouldRunSoter: Boolean,
    val shouldRunArt: Boolean,
    val shouldRunHma: Boolean,
    val hmaOnlyCodes: Set<String>?,
    val shouldRunB2: Boolean,
    val shouldRunD1D2: Boolean,
    val shouldRunB15: Boolean,
    val shouldRunB16: Boolean,
    val shouldRunB17: Boolean = false,
    val shouldRunB18: Boolean = false,
    val isFullScan: Boolean = probeTokens.isEmpty() && phaseMask == 0,
    val nativeProbeCsv: String = probeCsv,
)

data class SoterCorroborationSignals(
    val c3SoterDirAnom: Boolean,
    val c5SoterMountAnom: Boolean,
    val d2ExactSoterSplit: Boolean,
    val d2GenericAppDirSplit: Boolean = false,
    val piSoterInstalled: Boolean,
) {
    /** Backwards-compatible union indicating any D2 SOTER-related scope split. */
    val d2SoterScopeSplit: Boolean get() = d2ExactSoterSplit || d2GenericAppDirSplit
}

/**
 * Pure, JVM-testable orchestration planner for probe CSV validation, phase-mask sanitization,
 * cross-subdomain routing, and cross-probe SOTER corroboration extraction (zero Android dependencies).
 */
object ProbePipelinePlanner {

    val safeProbeRegex: Regex = Regex("^[A-Za-z0-9_,]{1,64}$")

    private val ATT_CODES = setOf("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10")
    private val SOTER_CODES = setOf("A11")
    private val HMA_CODES = setOf("B6", "B6A", "B7", "B8")
    private val ART_CODES = setOf("B8A")
    private val BATCH2_CODES = setOf("B2", "B9", "B13", "B15", "B16", "B17", "B18", "D1", "D2")
    // "B6" is dual-engine (Native ksu_priority_inline + HMA hma_prio_anchors), so exclude it from JAVA_ONLY_CODES!
    private val JAVA_ONLY_CODES = ATT_CODES + SOTER_CODES + setOf("B6A", "B7", "B8") + ART_CODES + BATCH2_CODES

    fun sanitizeProbeCsv(rawProbeCsv: String): String {
        val trimmed = rawProbeCsv.trim()
        return trimmed.takeIf { it.isEmpty() || safeProbeRegex.matches(it) } ?: ""
    }

    fun sanitizePhaseMask(phaseMask: Int): Int =
        if (phaseMask in 0..63) phaseMask else 0

    fun plan(
        rawProbeCsv: String = "",
        phaseMask: Int = 0,
        includeRaw: Boolean = true,
    ): ProbeExecutionPlan {
        val probeCsv = sanitizeProbeCsv(rawProbeCsv)
        val validPhaseMask = sanitizePhaseMask(phaseMask)
        val flags = if (includeRaw) ProbeBridge.OPT_RAW_EVIDENCE else 0
        val rawTokens = probeCsv.split(',').filter { it.isNotEmpty() }
        val probeTokens = rawTokens.map { it.uppercase(Locale.US) }.toSet()

        val attTokens = probeTokens.intersect(ATT_CODES)
        val soterTokens = probeTokens.intersect(SOTER_CODES)
        val hmaTokens = probeTokens.intersect(HMA_CODES)
        val artTokens = probeTokens.intersect(ART_CODES)
        val batch2Tokens = probeTokens.intersect(BATCH2_CODES)
        val nativeTokens = probeTokens - JAVA_ONLY_CODES
        val nativeProbeCsv = rawTokens
            .filter { it.uppercase(Locale.US) !in JAVA_ONLY_CODES }
            .joinToString(",")

        val isFullScan = probeTokens.isEmpty() && validPhaseMask == 0
        val isBatch2Single = probeTokens.isNotEmpty() && probeTokens.all { it in BATCH2_CODES }
        val isAttSingle = probeTokens.isNotEmpty() && probeTokens.all { it in ATT_CODES }
        val isSoterSingle = probeTokens.isNotEmpty() && probeTokens.all { it in SOTER_CODES }
        val isHmaSingle = probeTokens.isNotEmpty() && probeTokens.all { it in HMA_CODES } && nativeTokens.isEmpty()
        val isArtSingle = probeTokens.isNotEmpty() && probeTokens.all { it in ART_CODES }
        val isSingleNative = !isFullScan &&
            (nativeTokens.isNotEmpty() || validPhaseMask != 0) &&
            attTokens.isEmpty() && soterTokens.isEmpty() && hmaTokens.isEmpty() &&
            artTokens.isEmpty() && batch2Tokens.isEmpty()

        val shouldRunNative = isFullScan || nativeTokens.isNotEmpty() || validPhaseMask != 0
        val shouldRunAttestation = isFullScan || attTokens.isNotEmpty()
        val shouldRunSoter = isFullScan || soterTokens.isNotEmpty()
        val shouldRunArt = isFullScan || artTokens.isNotEmpty() || "B8" in hmaTokens
        val shouldRunHma = isFullScan || hmaTokens.isNotEmpty()
        val shouldRunB2 = isFullScan || "B2" in batch2Tokens
        val shouldRunD1D2 = isFullScan || (
            "D1" in batch2Tokens || "D2" in batch2Tokens ||
                "B9" in batch2Tokens || "B13" in batch2Tokens
            )
        val shouldRunB15 = isFullScan || "B15" in batch2Tokens
        val shouldRunB16 = isFullScan || "B16" in batch2Tokens
        val shouldRunB17 = isFullScan || "B17" in batch2Tokens
        val shouldRunB18 = isFullScan || "B18" in batch2Tokens

        return ProbeExecutionPlan(
            probeCsv = probeCsv,
            phaseMask = validPhaseMask,
            flags = flags,
            probeTokens = probeTokens,
            isBatch2Single = isBatch2Single,
            isAttSingle = isAttSingle,
            isSoterSingle = isSoterSingle,
            isHmaSingle = isHmaSingle,
            isArtSingle = isArtSingle,
            isSingleNative = isSingleNative,
            shouldRunNative = shouldRunNative,
            shouldRunAttestation = shouldRunAttestation,
            attestationOnlyCodes = if (isFullScan || attTokens.isEmpty()) null else attTokens,
            shouldRunSoter = shouldRunSoter,
            shouldRunArt = shouldRunArt,
            shouldRunHma = shouldRunHma,
            hmaOnlyCodes = if (isFullScan || hmaTokens.isEmpty()) null else hmaTokens,
            shouldRunB2 = shouldRunB2,
            shouldRunD1D2 = shouldRunD1D2,
            shouldRunB15 = shouldRunB15,
            shouldRunB16 = shouldRunB16,
            shouldRunB17 = shouldRunB17,
            shouldRunB18 = shouldRunB18,
            isFullScan = isFullScan,
            nativeProbeCsv = nativeProbeCsv,
        )
    }

    fun extractSoterSignals(
        natObj: JSONObject?,
        batch2Findings: List<HoneyBadgerFinding>,
        piSoterInstalled: Boolean,
    ): SoterCorroborationSignals {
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
        var d2ExactSoterSplit = false
        var d2GenericAppDirSplit = false
        for (f in batch2Findings) {
            if (f.code != "D2" || f.verdict != "DETECTED") continue
            val rawD2 = f.rawEvidence?.let { runCatching { JSONObject(it) }.getOrNull() }
            val hasExactInEv = f.evidence.contains("SoterService", ignoreCase = true) ||
                f.evidence.contains("soterserver", ignoreCase = true)
            val hasGenericInEv = !hasExactInEv && (
                f.evidence.contains("/system_ext/app", ignoreCase = true) ||
                    f.evidence.contains("/product/app", ignoreCase = true)
                )
            if (rawD2?.optBoolean("soterExactScopeSplit", false) == true || hasExactInEv) {
                d2ExactSoterSplit = true
            }
            if (rawD2?.optBoolean("soterGenericAppDirSplit", false) == true || hasGenericInEv) {
                d2GenericAppDirSplit = true
            }
            // Legacy rawEvidence with only soterScopeSplit=true (without exact/generic split fields):
            // treat as generic unless evidence explicitly names SoterService/soterserver.
            if (rawD2 != null &&
                !rawD2.has("soterExactScopeSplit") &&
                !rawD2.has("soterGenericAppDirSplit") &&
                rawD2.optBoolean("soterScopeSplit", false)
            ) {
                if (hasExactInEv) d2ExactSoterSplit = true else d2GenericAppDirSplit = true
            }
        }
        return SoterCorroborationSignals(
            c3SoterDirAnom = c3SoterDirAnom,
            c5SoterMountAnom = c5SoterMountAnom,
            d2ExactSoterSplit = d2ExactSoterSplit,
            d2GenericAppDirSplit = d2GenericAppDirSplit,
            piSoterInstalled = piSoterInstalled,
        )
    }
}
