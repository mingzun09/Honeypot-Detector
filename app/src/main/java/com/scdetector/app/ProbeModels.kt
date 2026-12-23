package com.scdetector.app

import org.json.JSONArray
import org.json.JSONObject

data class HoneyBadgerFinding(
    val id: String,
    val domain: String,      // "attestation", "zygisk_elf", "zygisk_mem", "zygisk_art", "ksu_vfs", "ksu_abi"
    val title: String,
    val tier: Int,           // 1 = hard invariant break, 2 = heuristic signal
    val score: Int,          // 0..100
    val verdict: String,     // CLEAN / SUSPICIOUS / DETECTED / UNAVAILABLE
    val summary: String,
    val evidence: String,
    val code: String = "",
    val phase: Int = 0,
    val isolation: String = "in_proc",
    val durationUs: Long = 0L,
    val rawEvidence: String? = null,
)

data class DomainSummary(
    val key: String,
    val title: String,
    val verdict: String,
    val tier1Hits: Int,
    val score: Int,
    val summary: String,
)

data class AttestationTelemetry(
    val teeEcOk: Boolean,
    val teeRsaOk: Boolean,
    val strongBoxSupported: Boolean,
    val strongBoxOk: Boolean,
    val rootClassification: String,
    val chainLength: Int,
    val attestationVersion: Int,
    val keyMintVersion: Int,
    val attestationSecLevel: String,
    val keyMintSecLevel: String,
    val deviceLocked: Boolean?,
    val verifiedBootState: String,
    val verifiedBootKeyHex: String,
    val verifiedBootHashHex: String,
    val propVbmetaDigest: String,
    val propVbmetaPubKeyDigest: String,
    val osVersion: Int?,
    val osPatchLevel: Int?,
    val bootPatchLevel: Int?,
    val vendorPatchLevel: Int?,
    val hasModuleHash: Boolean,
    val derOrderValid: Boolean,
    val bootStateClass: String = "UNKNOWN",
    val rkpVbState: String = "",
    val rkpAttestedEntity: String = "",
    val crlStatus: String = "CLEAN",
)

data class UnifiedHoneyBadgerReport(
    val timestampUtc: String,
    val pid: Int,
    val ppid: Int,
    val uid: Int,
    val seccompMode: Int,
    val seccompFilters: Int,
    val tracerPid: Int,
    val selinuxCtx: String,
    val unameRelease: String,
    val mountinfoLines: Int,
    val roFilesScanned: Int,
    val erofsRedirectHits: Int,
    val hiddenMountHits: Int,
    val prioSysVisible: Int,
    val prioAppVisible: Int,
    val elfLibsChecked: Int,
    val attestationTelemetry: AttestationTelemetry,
    val domains: List<DomainSummary>,
    val findings: List<HoneyBadgerFinding>,
    val overallVerdict: String,
    val totalTier1Hits: Int,
    val totalScore: Int,
    val overallSummary: String,
    val rawJson: String,
) {
    companion object {
        fun combine(
            nativeJson: String,
            attestationTelemetry: AttestationTelemetry,
            attestationFindings: List<HoneyBadgerFinding>,
            artFindings: List<HoneyBadgerFinding>,
            timestampUtc: String,
            extraFindings: List<HoneyBadgerFinding> = emptyList(),
        ): UnifiedHoneyBadgerReport {
            val nat = runCatching { JSONObject(nativeJson) }.getOrElse {
                JSONObject().put("error", "Invalid native JSON: ${it.message}")
            }
            val natErr = nat.optString("error", "").takeIf { nat.has("error") && !nat.isNull("error") }
            val proc = nat.optJSONObject("process") ?: JSONObject()
            val met = nat.optJSONObject("metrics") ?: JSONObject()
            val natFindingsArr = nat.optJSONArray("findings") ?: JSONArray()

            val nativeFindings = buildList {
                if (!natErr.isNullOrBlank()) {
                    add(
                        HoneyBadgerFinding(
                            id = "native_engine_error",
                            domain = "ksu_abi",
                            title = "Native C 探针引擎运行状态",
                            tier = 1,
                            score = 0,
                            verdict = "UNAVAILABLE",
                            summary = "Native 引擎返回错误: $natErr",
                            evidence = nativeJson.take(300),
                            code = "ERR",
                            phase = 0,
                        ),
                    )
                }
                for (i in 0 until natFindingsArr.length()) {
                    val f = natFindingsArr.getJSONObject(i)
                    val rawObj = f.optJSONObject("rawEvidence")
                    add(
                        HoneyBadgerFinding(
                            id = f.optString("id"),
                            domain = f.optString("domain"),
                            title = f.optString("title"),
                            tier = f.optInt("tier", 2),
                            score = f.optInt("score", 0),
                            verdict = f.optString("verdict", "CLEAN"),
                            summary = f.optString("summary"),
                            evidence = f.optString("evidence"),
                            code = f.optString("code"),
                            phase = f.optInt("phase", 0),
                            isolation = f.optString("isolation", "in_proc"),
                            durationUs = f.optLong("durationUs", 0L),
                            rawEvidence = rawObj?.toString(),
                        ),
                    )
                }
            }

            val combinedNativeAndExtra = nativeFindings + extraFindings
            val allFindings = attestationFindings +
                combinedNativeAndExtra.filter { it.domain.startsWith("zygisk_") } +
                artFindings +
                combinedNativeAndExtra.filter { it.domain.startsWith("ksu_") }

            fun rollup(key: String, title: String, list: List<HoneyBadgerFinding>): DomainSummary {
                val t1 = list.count { it.tier == 1 && it.verdict == "DETECTED" }
                val score = list.filter { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
                    .sumOf { it.score }.coerceAtMost(100)
                val verdict = when {
                    t1 > 0 || score >= 50 -> "DETECTED"
                    score >= 15 -> "SUSPICIOUS"
                    list.isEmpty() || list.all { it.verdict == "UNAVAILABLE" } -> "UNAVAILABLE"
                    else -> "CLEAN"
                }
                val detNames = list.filter { it.verdict == "DETECTED" }.map { it.id }
                val suspNames = list.filter { it.verdict == "SUSPICIOUS" }.map { it.id }
                val summary = when (verdict) {
                    "DETECTED" -> "Anomaly detected (T1=$t1, Score=$score/100): ${detNames.ifEmpty { suspNames }.joinToString(", ")}"
                    "SUSPICIOUS" -> "Heuristic anomaly (Score=$score/100): ${suspNames.joinToString(", ")}"
                    "UNAVAILABLE" -> "Unavailable in current environment"
                    else -> "All ${list.size} invariant checks passed"
                }
                return DomainSummary(key, title, verdict, t1, score, summary)
            }

            val attDomain = rollup("attestation", "Attestation / TEE (TS · Teesim · OMK)", attestationFindings)
            val zygDomain = rollup(
                "zygisk",
                "Zygisk / ART (ReZygisk · LSPosed)",
                combinedNativeAndExtra.filter { it.domain.startsWith("zygisk_") } + artFindings,
            )
            val ksuDomain = rollup(
                "ksu",
                "KSU / Kernel VFS (SukiSU · NoMount)",
                combinedNativeAndExtra.filter { it.domain.startsWith("ksu_") },
            )

            val domains = listOf(attDomain, zygDomain, ksuDomain)
            val totalT1 = domains.sumOf { it.tier1Hits }
            val totalScore = domains.sumOf { it.score }.coerceAtMost(100)
            val allUnavailable = allFindings.isEmpty() || allFindings.all { it.verdict == "UNAVAILABLE" }
            val overallVerdict = when {
                totalT1 > 0 || totalScore >= 50 -> "DETECTED"
                totalScore >= 15 -> "SUSPICIOUS"
                allUnavailable || !natErr.isNullOrBlank() && totalT1 == 0 && totalScore == 0 && nativeFindings.size <= 1 -> "UNAVAILABLE"
                else -> "CLEAN"
            }
            val overallSummary = when (overallVerdict) {
                "DETECTED" -> "ANOMALY DETECTED | T1=$totalT1 Score=$totalScore/100 | " +
                    "TEE=${attDomain.verdict} Zygisk=${zygDomain.verdict} KSU=${ksuDomain.verdict}"
                "SUSPICIOUS" -> "SUSPICIOUS | Score=$totalScore/100 | " +
                    "TEE=${attDomain.verdict} Zygisk=${zygDomain.verdict} KSU=${ksuDomain.verdict}"
                "UNAVAILABLE" -> "UNAVAILABLE | Native/probe telemetry incomplete (${natErr ?: "all probes unavailable"})"
                else -> "CLEAN | All Attestation/TEE, Zygisk/ART & KSU/VFS honeypot probes passed"
            }

            val unifiedJson = JSONObject().apply {
                put("timestampUtc", timestampUtc)
                put("process", proc)
                put("nativeMetrics", met)
                put(
                    "attestationTelemetry",
                    JSONObject().apply {
                        put("teeEcOk", attestationTelemetry.teeEcOk)
                        put("teeRsaOk", attestationTelemetry.teeRsaOk)
                        put("strongBoxSupported", attestationTelemetry.strongBoxSupported)
                        put("strongBoxOk", attestationTelemetry.strongBoxOk)
                        put("rootClassification", attestationTelemetry.rootClassification)
                        put("chainLength", attestationTelemetry.chainLength)
                        put("attestationVersion", attestationTelemetry.attestationVersion)
                        put("keyMintVersion", attestationTelemetry.keyMintVersion)
                        put("attestationSecLevel", attestationTelemetry.attestationSecLevel)
                        put("keyMintSecLevel", attestationTelemetry.keyMintSecLevel)
                        put("deviceLocked", attestationTelemetry.deviceLocked)
                        put("verifiedBootState", attestationTelemetry.verifiedBootState)
                        put("verifiedBootKeyHex", attestationTelemetry.verifiedBootKeyHex)
                        put("verifiedBootHashHex", attestationTelemetry.verifiedBootHashHex)
                        put("propVbmetaDigest", attestationTelemetry.propVbmetaDigest)
                        put("propVbmetaPubKeyDigest", attestationTelemetry.propVbmetaPubKeyDigest)
                        put("osVersion", attestationTelemetry.osVersion)
                        put("osPatchLevel", attestationTelemetry.osPatchLevel)
                        put("bootPatchLevel", attestationTelemetry.bootPatchLevel)
                        put("vendorPatchLevel", attestationTelemetry.vendorPatchLevel)
                        put("hasModuleHash", attestationTelemetry.hasModuleHash)
                        put("derOrderValid", attestationTelemetry.derOrderValid)
                        put("bootStateClass", attestationTelemetry.bootStateClass)
                        put("rkpVbState", attestationTelemetry.rkpVbState)
                        put("rkpAttestedEntity", attestationTelemetry.rkpAttestedEntity)
                        put("crlStatus", attestationTelemetry.crlStatus)
                    },
                )
                put(
                    "domains",
                    JSONArray().apply {
                        domains.forEach { d ->
                            put(
                                JSONObject().apply {
                                    put("key", d.key)
                                    put("title", d.title)
                                    put("verdict", d.verdict)
                                    put("tier1Hits", d.tier1Hits)
                                    put("score", d.score)
                                    put("summary", d.summary)
                                },
                            )
                        }
                    },
                )
                put(
                    "findings",
                    JSONArray().apply {
                        allFindings.forEach { f ->
                            put(
                                JSONObject().apply {
                                    if (f.code.isNotEmpty()) put("code", f.code)
                                    put("id", f.id)
                                    put("domain", f.domain)
                                    put("title", f.title)
                                    put("tier", f.tier)
                                    put("score", f.score)
                                    put("phase", f.phase)
                                    put("isolation", f.isolation)
                                    if (f.durationUs > 0L) put("durationUs", f.durationUs)
                                    put("verdict", f.verdict)
                                    put("summary", f.summary)
                                    put("evidence", f.evidence)
                                    if (!f.rawEvidence.isNullOrEmpty()) {
                                        runCatching { put("rawEvidence", JSONObject(f.rawEvidence)) }
                                    }
                                },
                            )
                        }
                    },
                )
                put(
                    "overall",
                    JSONObject().apply {
                        put("verdict", overallVerdict)
                        put("tier1Hits", totalT1)
                        put("score", totalScore)
                        put("summary", overallSummary)
                    },
                )
            }.toString(2)

            return UnifiedHoneyBadgerReport(
                timestampUtc = timestampUtc,
                pid = proc.optInt("pid"),
                ppid = proc.optInt("ppid"),
                uid = proc.optInt("uid"),
                seccompMode = proc.optInt("seccompMode", -1),
                seccompFilters = proc.optInt("seccompFilters", -1),
                tracerPid = proc.optInt("tracerPid", 0),
                selinuxCtx = proc.optString("selinuxCtx"),
                unameRelease = proc.optString("unameRelease"),
                mountinfoLines = met.optInt("mountinfoLines"),
                roFilesScanned = met.optInt("roFilesScanned"),
                erofsRedirectHits = met.optInt("erofsRedirectHits"),
                hiddenMountHits = met.optInt("hiddenMountHits"),
                prioSysVisible = met.optInt("prioSysVisible"),
                prioAppVisible = met.optInt("prioAppVisible"),
                elfLibsChecked = met.optInt("elfLibsChecked"),
                attestationTelemetry = attestationTelemetry,
                domains = domains,
                findings = allFindings,
                overallVerdict = overallVerdict,
                totalTier1Hits = totalT1,
                totalScore = totalScore,
                overallSummary = overallSummary,
                rawJson = unifiedJson,
            )
        }
    }
}
