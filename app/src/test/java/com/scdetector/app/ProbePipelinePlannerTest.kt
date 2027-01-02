package com.scdetector.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbePipelinePlannerTest {

    @Test
    fun sanitizeProbeCsv_acceptsValidAndRejectsUnsafeInputs() {
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv(""))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("   "))
        assertEquals("A1", ProbePipelinePlanner.sanitizeProbeCsv("A1"))
        assertEquals("a1,A2,b16", ProbePipelinePlanner.sanitizeProbeCsv("  a1,A2,b16  "))
        assertEquals("C1_test,D2", ProbePipelinePlanner.sanitizeProbeCsv("C1_test,D2"))

        // Boundary: exactly 64 chars allowed, 65 chars rejected
        val len64 = "A".repeat(64)
        val len65 = "A".repeat(65)
        assertEquals(len64, ProbePipelinePlanner.sanitizeProbeCsv(len64))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv(len65))

        // Injection / whitespace-inside / punctuation rejected
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("A1;rm -rf /"))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("A1, A2"))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("../etc/passwd"))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("A1\nA2"))
        assertEquals("", ProbePipelinePlanner.sanitizeProbeCsv("A1\"B2"))
    }

    @Test
    fun sanitizePhaseMask_clampsOutOfRangeToZero() {
        assertEquals(0, ProbePipelinePlanner.sanitizePhaseMask(0))
        assertEquals(1, ProbePipelinePlanner.sanitizePhaseMask(1))
        assertEquals(63, ProbePipelinePlanner.sanitizePhaseMask(63))

        assertEquals(0, ProbePipelinePlanner.sanitizePhaseMask(-1))
        assertEquals(0, ProbePipelinePlanner.sanitizePhaseMask(64))
        assertEquals(0, ProbePipelinePlanner.sanitizePhaseMask(Int.MIN_VALUE))
        assertEquals(0, ProbePipelinePlanner.sanitizePhaseMask(Int.MAX_VALUE))
    }

    @Test
    fun plan_fullScanRunsEveryDomain() {
        val plan = ProbePipelinePlanner.plan(rawProbeCsv = "", phaseMask = 0, includeRaw = true)
        assertEquals(ProbeBridge.OPT_RAW_EVIDENCE, plan.flags)
        assertFalse(plan.isSingleNative)
        assertFalse(plan.isAttSingle)
        assertFalse(plan.isSoterSingle)
        assertFalse(plan.isHmaSingle)
        assertFalse(plan.isArtSingle)
        assertFalse(plan.isBatch2Single)

        assertTrue(plan.shouldRunNative)
        assertTrue(plan.shouldRunAttestation)
        assertNull(plan.attestationOnlyCodes)
        assertTrue(plan.shouldRunSoter)
        assertTrue(plan.shouldRunArt)
        assertTrue(plan.shouldRunHma)
        assertNull(plan.hmaOnlyCodes)
        assertTrue(plan.shouldRunB2)
        assertTrue(plan.shouldRunD1D2)
        assertTrue(plan.shouldRunB15)
        assertTrue(plan.shouldRunB16)
        assertTrue(plan.shouldRunB17)
        assertTrue(plan.shouldRunB18)

        val noRaw = ProbePipelinePlanner.plan(includeRaw = false)
        assertEquals(0, noRaw.flags)
    }

    @Test
    fun plan_routesSingleDomainsAccurately() {
        // Attestation subset
        val attPlan = ProbePipelinePlanner.plan("a1,a7,a8")
        assertTrue(attPlan.isAttSingle)
        assertTrue(attPlan.shouldRunAttestation)
        assertEquals(setOf("A1", "A7", "A8"), attPlan.attestationOnlyCodes)
        assertFalse(attPlan.shouldRunNative)
        assertFalse(attPlan.shouldRunSoter)
        assertFalse(attPlan.shouldRunArt)
        assertFalse(attPlan.shouldRunHma)
        assertFalse(attPlan.shouldRunB2)
        assertFalse(attPlan.shouldRunD1D2)
        assertFalse(attPlan.shouldRunB15)
        assertFalse(attPlan.shouldRunB16)
        assertFalse(attPlan.shouldRunB17)
        assertFalse(attPlan.shouldRunB18)

        // SOTER only (A11)
        val soterPlan = ProbePipelinePlanner.plan("A11")
        assertTrue(soterPlan.isSoterSingle)
        assertTrue(soterPlan.shouldRunSoter)
        assertFalse(soterPlan.shouldRunNative)
        assertFalse(soterPlan.shouldRunAttestation)

        // HMA B7 only -> ART not run
        val hmaB7 = ProbePipelinePlanner.plan("B7")
        assertTrue(hmaB7.isHmaSingle)
        assertTrue(hmaB7.shouldRunHma)
        assertEquals(setOf("B7"), hmaB7.hmaOnlyCodes)
        assertFalse(hmaB7.shouldRunArt)
        assertFalse(hmaB7.shouldRunNative)

        // HMA B8 -> also runs ART
        val hmaB8 = ProbePipelinePlanner.plan("B8")
        assertTrue(hmaB8.isHmaSingle)
        assertTrue(hmaB8.shouldRunHma)
        assertTrue(hmaB8.shouldRunArt)
        assertFalse(hmaB8.shouldRunNative)

        // ART B8A only
        val artPlan = ProbePipelinePlanner.plan("B8A")
        assertTrue(artPlan.isArtSingle)
        assertTrue(artPlan.shouldRunArt)
        assertFalse(artPlan.shouldRunHma)
        assertFalse(artPlan.shouldRunNative)

        // Batch2 individual routing
        val b2Plan = ProbePipelinePlanner.plan("B2")
        assertTrue(b2Plan.isBatch2Single)
        assertTrue(b2Plan.shouldRunB2)
        assertFalse(b2Plan.shouldRunD1D2)
        assertFalse(b2Plan.shouldRunB15)
        assertFalse(b2Plan.shouldRunB16)
        assertFalse(b2Plan.shouldRunNative)

        val d2Plan = ProbePipelinePlanner.plan("D2,B16")
        assertTrue(d2Plan.isBatch2Single)
        assertFalse(d2Plan.shouldRunB2)
        assertTrue(d2Plan.shouldRunD1D2)
        assertFalse(d2Plan.shouldRunB15)
        assertTrue(d2Plan.shouldRunB16)

        val b15Plan = ProbePipelinePlanner.plan("B15")
        assertTrue(b15Plan.isBatch2Single)
        assertTrue(b15Plan.shouldRunB15)
        assertFalse(b15Plan.shouldRunD1D2)
        assertFalse(b15Plan.shouldRunB17)

        val b17Plan = ProbePipelinePlanner.plan("B17")
        assertTrue(b17Plan.isBatch2Single)
        assertTrue(b17Plan.shouldRunB17)
        assertFalse(b17Plan.shouldRunB16)
        assertFalse(b17Plan.shouldRunB18)
        assertFalse(b17Plan.shouldRunNative)

        val b18Plan = ProbePipelinePlanner.plan("B18")
        assertTrue(b18Plan.isBatch2Single)
        assertTrue(b18Plan.shouldRunB18)
        assertFalse(b18Plan.shouldRunB16)
        assertFalse(b18Plan.shouldRunB17)
        assertFalse(b18Plan.shouldRunNative)

        // Single native probe & phase mask
        val natProbe = ProbePipelinePlanner.plan("C1,C3")
        assertTrue(natProbe.isSingleNative)
        assertTrue(natProbe.shouldRunNative)
        assertFalse(natProbe.shouldRunAttestation)
        assertFalse(natProbe.shouldRunSoter)
        assertFalse(natProbe.shouldRunB16)

        val phaseOnly = ProbePipelinePlanner.plan(rawProbeCsv = "", phaseMask = 4)
        assertTrue(phaseOnly.isSingleNative)
        assertTrue(phaseOnly.shouldRunNative)
        assertFalse(phaseOnly.shouldRunAttestation)

        // Commas-only CSV falls back cleanly to full scan
        val commasOnly = ProbePipelinePlanner.plan(",,,", phaseMask = 0)
        assertFalse(commasOnly.isSingleNative)
        assertTrue(commasOnly.shouldRunNative)
        assertTrue(commasOnly.shouldRunAttestation)
    }

    @Test
    fun extractSoterSignals_parsesC3C5D2AndB16Accurately() {
        val natObj = JSONObject().put(
            "findings",
            JSONArray()
                .put(
                    JSONObject()
                        .put("code", "C3")
                        .put("rawEvidence", JSONObject().put("soterAppDirAnom", true)),
                )
                .put(
                    JSONObject()
                        .put("code", "C5")
                        .put("rawEvidence", JSONObject().put("soterMountAnom", true)),
                ),
        )
        val d2Detected = HoneyBadgerFinding(
            id = "ksu_cross_process_diff",
            domain = "ksu_vfs",
            title = "D2",
            tier = 1,
            score = 60,
            verdict = "DETECTED",
            summary = "split",
            evidence = "file /system_ext/app/SoterService/SoterService.apk existence split",
            code = "D2",
            rawEvidence = JSONObject()
                .put("soterExactScopeSplit", true)
                .put("soterGenericAppDirSplit", false)
                .put("soterScopeSplit", true)
                .toString(),
        )
        val signals = ProbePipelinePlanner.extractSoterSignals(
            natObj = natObj,
            batch2Findings = listOf(d2Detected),
            piSoterInstalled = true,
        )
        assertTrue(signals.c3SoterDirAnom)
        assertTrue(signals.c5SoterMountAnom)
        assertTrue(signals.d2ExactSoterSplit)
        assertFalse(signals.d2GenericAppDirSplit)
        assertTrue(signals.d2SoterScopeSplit)
        assertTrue(signals.piSoterInstalled)

        // Generic /product/app split ONLY -> sets d2GenericAppDirSplit, NOT d2ExactSoterSplit!
        val d2GenericOnly = d2Detected.copy(
            evidence = "dir /product/app view split (cnt=10/11)",
            rawEvidence = JSONObject()
                .put("soterExactScopeSplit", false)
                .put("soterGenericAppDirSplit", true)
                .put("soterScopeSplit", true)
                .toString(),
        )
        val genSignals = ProbePipelinePlanner.extractSoterSignals(
            natObj = null,
            batch2Findings = listOf(d2GenericOnly),
            piSoterInstalled = false,
        )
        assertFalse(genSignals.d2ExactSoterSplit)
        assertTrue(genSignals.d2GenericAppDirSplit)
        assertTrue(genSignals.d2SoterScopeSplit)

        // Clean D2 must NOT set d2ExactSoterSplit or d2GenericAppDirSplit even if evidence mentions SoterService
        val d2Clean = d2Detected.copy(
            verdict = "CLEAN",
            score = 0,
            evidence = "checked SoterService cleanly",
            rawEvidence = JSONObject()
                .put("soterExactScopeSplit", false)
                .put("soterGenericAppDirSplit", false)
                .put("soterScopeSplit", false)
                .toString(),
        )
        val cleanSignals = ProbePipelinePlanner.extractSoterSignals(
            natObj = null,
            batch2Findings = listOf(d2Clean),
            piSoterInstalled = false,
        )
        assertFalse(cleanSignals.c3SoterDirAnom)
        assertFalse(cleanSignals.c5SoterMountAnom)
        assertFalse(cleanSignals.d2ExactSoterSplit)
        assertFalse(cleanSignals.d2GenericAppDirSplit)
        assertFalse(cleanSignals.d2SoterScopeSplit)
        assertFalse(cleanSignals.piSoterInstalled)
    }

    @Test
    fun extractSoterSignals_integratesWithPixelNonSoterGuardAndDirectBypass() {
        val natC3Only = JSONObject().put(
            "findings",
            JSONArray().put(
                JSONObject()
                    .put("code", "C3")
                    .put("rawEvidence", JSONObject().put("soterAppDirAnom", true)),
            ),
        )
        val pixelSignals = ProbePipelinePlanner.extractSoterSignals(
            natObj = natC3Only,
            batch2Findings = emptyList(),
            piSoterInstalled = false,
        )
        assertTrue(pixelSignals.c3SoterDirAnom)

        val lockedAttTel = AttestationTelemetry(
            teeEcOk = true, teeRsaOk = true, strongBoxSupported = true, strongBoxOk = true,
            rootClassification = "Google Official Hardware Root", chainLength = 4,
            attestationVersion = 300, keyMintVersion = 300,
            attestationSecLevel = "TEE", keyMintSecLevel = "TEE",
            deviceLocked = true, verifiedBootState = "VERIFIED",
            verifiedBootKeyHex = "", verifiedBootHashHex = "",
            propVbmetaDigest = "", propVbmetaPubKeyDigest = "",
            osVersion = 160000, osPatchLevel = 202604, bootPatchLevel = 20260405, vendorPatchLevel = 20260405,
            hasModuleHash = true, derOrderValid = true, bootStateClass = "NATIVE_GREEN",
        )
        val pixelA11 = HoneyBadgerFinding(
            id = "att_soter_protocol_audit",
            domain = "attestation",
            title = "A11",
            tier = 1,
            score = 0,
            verdict = "UNAVAILABLE",
            summary = "unsupported",
            evidence = "status=UNSUPPORTED",
            code = "A11",
            rawEvidence = JSONObject().put("soterStatus", "UNSUPPORTED").put("vintfSoterHal", "").toString(),
        )

        // Pixel has no SOTER service evidence -> C3 alone must NOT falsely escalate A11!
        val afterPixel = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = pixelA11,
            attTel = lockedAttTel,
            c3SoterDirAnom = pixelSignals.c3SoterDirAnom,
            c5SoterMountAnom = pixelSignals.c5SoterMountAnom,
            d2ExactSoterSplit = pixelSignals.d2ExactSoterSplit,
            piSoterInstalled = pixelSignals.piSoterInstalled,
            d2GenericAppDirSplit = pixelSignals.d2GenericAppDirSplit,
        )
        assertEquals("UNAVAILABLE", afterPixel.verdict)

        // Pixel with generic D2 /product/app split (no exact SoterService path, no SOTER evidence) -> MUST NOT escalate!
        val d2GenericFinding = HoneyBadgerFinding(
            id = "ksu_cross_process_diff",
            domain = "ksu_vfs",
            title = "D2",
            tier = 1,
            score = 60,
            verdict = "DETECTED",
            summary = "split",
            evidence = "KSM-T6 main vs iso dir /product/app view split",
            code = "D2",
            rawEvidence = JSONObject()
                .put("soterExactScopeSplit", false)
                .put("soterGenericAppDirSplit", true)
                .toString(),
        )
        val genericD2Signals = ProbePipelinePlanner.extractSoterSignals(
            natObj = null,
            batch2Findings = listOf(d2GenericFinding),
            piSoterInstalled = false,
        )
        assertFalse(genericD2Signals.d2ExactSoterSplit)
        assertTrue(genericD2Signals.d2GenericAppDirSplit)
        val afterPixelGenericD2 = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = pixelA11,
            attTel = lockedAttTel,
            c3SoterDirAnom = genericD2Signals.c3SoterDirAnom,
            c5SoterMountAnom = genericD2Signals.c5SoterMountAnom,
            d2ExactSoterSplit = genericD2Signals.d2ExactSoterSplit,
            piSoterInstalled = genericD2Signals.piSoterInstalled,
            d2GenericAppDirSplit = genericD2Signals.d2GenericAppDirSplit,
        )
        assertEquals("UNAVAILABLE", afterPixelGenericD2.verdict)

        // When B16 confirms SoterService is installed -> MUST escalate to Tier-1 DETECTED!
        val piSignals = ProbePipelinePlanner.extractSoterSignals(natC3Only, emptyList(), piSoterInstalled = true)
        val afterPi = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = pixelA11,
            attTel = lockedAttTel,
            c3SoterDirAnom = piSignals.c3SoterDirAnom,
            c5SoterMountAnom = piSignals.c5SoterMountAnom,
            d2ExactSoterSplit = piSignals.d2ExactSoterSplit,
            piSoterInstalled = piSignals.piSoterInstalled,
            d2GenericAppDirSplit = piSignals.d2GenericAppDirSplit,
        )
        assertEquals("DETECTED", afterPi.verdict)
        assertEquals(70, afterPi.score)
    }

    @Test
    fun k13_planSupportsCrossSubdomainProbeCsvAndDualEngineB6() {
        // Cross-subdomain: A1 (Attestation) + A11 (SOTER)
        val a1A11 = ProbePipelinePlanner.plan("A1,A11")
        assertFalse(a1A11.isFullScan)
        assertFalse(a1A11.shouldRunNative)
        assertTrue(a1A11.shouldRunAttestation)
        assertEquals(setOf("A1"), a1A11.attestationOnlyCodes)
        assertTrue(a1A11.shouldRunSoter)
        assertFalse(a1A11.shouldRunHma)
        assertFalse(a1A11.shouldRunArt)
        assertFalse(a1A11.shouldRunB2)
        assertFalse(a1A11.shouldRunD1D2)
        assertFalse(a1A11.shouldRunB15)
        assertFalse(a1A11.shouldRunB16)

        // Cross-subdomain: A2 (Attestation) + B7 (HMA)
        val a2B7 = ProbePipelinePlanner.plan("A2,B7")
        assertFalse(a2B7.isFullScan)
        assertFalse(a2B7.shouldRunNative)
        assertTrue(a2B7.shouldRunAttestation)
        assertEquals(setOf("A2"), a2B7.attestationOnlyCodes)
        assertTrue(a2B7.shouldRunHma)
        assertEquals(setOf("B7"), a2B7.hmaOnlyCodes)
        assertFalse(a2B7.shouldRunSoter)
        assertFalse(a2B7.shouldRunArt)

        // Cross-subdomain: B2 (Batch2) + C1 (Native)
        val b2C1 = ProbePipelinePlanner.plan("B2,C1")
        assertFalse(b2C1.isFullScan)
        assertTrue(b2C1.shouldRunB2)
        assertTrue(b2C1.shouldRunNative)
        assertEquals("C1", b2C1.nativeProbeCsv)
        assertFalse(b2C1.shouldRunAttestation)
        assertFalse(b2C1.shouldRunHma)
        assertFalse(b2C1.shouldRunD1D2)

        // Dual-engine B6: runs BOTH Native B6 (ksu_priority_inline) AND HMA B6 (hma_prio_anchors)
        val b6 = ProbePipelinePlanner.plan("B6")
        assertFalse(b6.isFullScan)
        assertTrue(b6.shouldRunNative)
        assertEquals("B6", b6.nativeProbeCsv)
        assertTrue(b6.shouldRunHma)
        assertEquals(setOf("B6"), b6.hmaOnlyCodes)
        assertFalse(b6.shouldRunAttestation)
        assertFalse(b6.shouldRunSoter)
        assertFalse(b6.shouldRunArt)
        assertFalse(b6.shouldRunB2)
    }

    @Test
    fun k13_plannerDrivesNativeProbeGatewayAndUnifiedReportEndToEnd() {
        val calls = mutableListOf<String>()
        val gateway = object : NativeProbeGateway {
            override fun runHoneyBadger(): String {
                calls += "runHoneyBadger"
                return JSONObject()
                    .put("process", JSONObject().put("pid", 1234).put("uid", 10123))
                    .put("metrics", JSONObject().put("mountinfoLines", 90))
                    .put(
                        "findings",
                        JSONArray().put(
                            JSONObject()
                                .put("id", "ksu_erofs_statx")
                                .put("domain", "ksu_vfs")
                                .put("title", "C1")
                                .put("tier", 1)
                                .put("score", 0)
                                .put("verdict", "CLEAN")
                                .put("summary", "ok")
                                .put("evidence", "ok")
                                .put("code", "C1"),
                        ),
                    )
                    .toString()
            }

            override fun runScanEx(probeCsv: String, phaseMask: Int, flags: Int): String {
                calls += "runScanEx($probeCsv,$phaseMask,$flags)"
                return JSONObject()
                    .put("process", JSONObject().put("pid", 1234).put("uid", 10123))
                    .put("metrics", JSONObject())
                    .put(
                        "findings",
                        JSONArray().put(
                            JSONObject()
                                .put("id", "native_filtered_$probeCsv")
                                .put("domain", "ksu_vfs")
                                .put("title", probeCsv)
                                .put("tier", 1)
                                .put("score", 0)
                                .put("verdict", "CLEAN")
                                .put("summary", "ok")
                                .put("evidence", "ok")
                                .put("code", probeCsv),
                        ),
                    )
                    .toString()
            }

            override fun listProbes() = "[]"
            override fun runProbeB2(libA: String, libB: String) = "{}"
            override fun runAppZygoteProbe() = "{}"
            override fun runIsolatedViewProbe() = "{}"
            override fun runMainRoScopeFp() = "{}"
            override fun runKeystoreBinderProbe() = "{}"
            override fun runOmkBinderOracle(runQtiSlots: Boolean) = "{}"
            override fun getKeystoreKeyChars(alias: String) = "{}"
            override fun getPriorityUser(uid: Int) = 0
            override fun getSystemProperty(key: String) = ""
            override fun getSoterServiceProps() = "{}"
        }

        fun dispatchNative(plan: ProbeExecutionPlan): String = when {
            !plan.shouldRunNative -> "{\"process\":{},\"metrics\":{},\"findings\":[]}"
            !plan.isFullScan -> gateway.runScanEx(plan.nativeProbeCsv, plan.phaseMask, plan.flags)
            else -> gateway.runHoneyBadger()
        }

        // 1. Cross-subdomain B2,C1 -> invokes runScanEx with ONLY "C1" (not "B2,C1" and not runHoneyBadger!)
        val planB2C1 = ProbePipelinePlanner.plan("B2,C1")
        val jsonB2C1 = dispatchNative(planB2C1)
        assertEquals(listOf("runScanEx(C1,0,${ProbeBridge.OPT_RAW_EVIDENCE})"), calls)

        // 2. Java-only A1,A11 -> makes ZERO native gateway calls
        val planA1A11 = ProbePipelinePlanner.plan("A1,A11")
        dispatchNative(planA1A11)
        assertEquals(1, calls.size)

        // 3. Dual-engine B6 -> invokes runScanEx("B6", ...)
        val planB6 = ProbePipelinePlanner.plan("B6")
        dispatchNative(planB6)
        assertEquals("runScanEx(B6,0,${ProbeBridge.OPT_RAW_EVIDENCE})", calls.last())

        // 4. Full scan -> invokes runHoneyBadger()
        val planFull = ProbePipelinePlanner.plan("")
        val jsonFull = dispatchNative(planFull)
        assertEquals("runHoneyBadger", calls.last())

        // 5. Verify combined report integrates filtered native output cleanly
        val tel = AttestationTelemetry(
            teeEcOk = false, teeRsaOk = false, strongBoxSupported = false, strongBoxOk = false,
            rootClassification = "SKIPPED", chainLength = 0, attestationVersion = 0, keyMintVersion = 0,
            attestationSecLevel = "-", keyMintSecLevel = "-", deviceLocked = null, verifiedBootState = "-",
            verifiedBootKeyHex = "", verifiedBootHashHex = "", propVbmetaDigest = "", propVbmetaPubKeyDigest = "",
            osVersion = null, osPatchLevel = null, bootPatchLevel = null, vendorPatchLevel = null,
            hasModuleHash = false, derOrderValid = true,
        )
        val combined = UnifiedHoneyBadgerReport.combine(
            nativeJson = jsonB2C1,
            attestationTelemetry = tel,
            attestationFindings = emptyList(),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        assertEquals("CLEAN", combined.overallVerdict)
        assertTrue(combined.findings.any { it.id == "native_filtered_C1" })
        assertTrue(JSONObject(jsonFull).getJSONObject("metrics").getInt("mountinfoLines") == 90)
    }
}
