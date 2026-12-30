package com.scdetector.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

class SoterAndB16LogicTest {

    @Test
    fun soterPssVerifySha256_recoversExactSaltLenAndRejectsTampering() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()
        val pub = kp.public as RSAPublicKey
        val msg = "{\"cpu_id\":\"090000005171734c42866bea148b21f5\",\"uid\":10123,\"counter\":1}".toByteArray()

        for (expectedSaltLen in listOf(20, 32)) {
            val signer = Signature.getInstance("RSASSA-PSS")
            signer.setParameter(PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, expectedSaltLen, 1))
            signer.initSign(kp.private)
            signer.update(msg)
            val sig = signer.sign()

            val recovered = SoterProtocolProbes.pssVerifySha256(pub.modulus, pub.publicExponent, msg, sig)
            assertEquals("Expected exact PSS saltLen=$expectedSaltLen", expectedSaltLen, recovered)

            // Flip 1 bit in signature -> must fail (-1)
            val badSig = sig.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte() }
            assertEquals(-1, SoterProtocolProbes.pssVerifySha256(pub.modulus, pub.publicExponent, msg, badSig))

            // Flip 1 byte in message -> must fail (-1)
            val badMsg = msg.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
            assertEquals(-1, SoterProtocolProbes.pssVerifySha256(pub.modulus, pub.publicExponent, badMsg, sig))
        }

        // All-zero signature & empty signature -> must fail (-1)
        assertEquals(-1, SoterProtocolProbes.pssVerifySha256(pub.modulus, pub.publicExponent, msg, ByteArray(256)))
        assertEquals(-1, SoterProtocolProbes.pssVerifySha256(pub.modulus, pub.publicExponent, msg, ByteArray(0)))
    }

    @Test
    fun soterDeviceIdNormalization_handlesBinary16BAndAsciiHex33BAndMalformed() {
        // 16B raw binary (Qualcomm QSEE)
        val raw16 = byteArrayOf(
            0x09, 0x00, 0x00, 0x00, 0x51, 0x71, 0x73, 0x4C,
            0x42, 0x86.toByte(), 0x6B, 0xEA.toByte(), 0x14, 0x8B.toByte(), 0x21, 0xF5.toByte(),
        )
        assertEquals(
            "090000005171734c42866bea148b21f5",
            SoterProtocolProbes.decodeDeviceIdNormalized(raw16),
        )

        // 33B ASCII hex + trailing NUL (Trustonic Kinibi / MediaTek)
        val ascii33 = "090000005171734C42866BEA148B21F5\u0000".toByteArray(Charsets.US_ASCII)
        assertEquals(33, ascii33.size)
        val norm33 = SoterProtocolProbes.decodeDeviceIdNormalized(ascii33)
        assertEquals("090000005171734c42866bea148b21f5", norm33)

        // Match against cpu_id with and without 0x prefix
        val rawHex33 = ascii33.joinToString("") { "%02x".format(it) }
        assertTrue(SoterProtocolProbes.deviceIdMatchesCpuId(rawHex33, norm33, "090000005171734c42866bea148b21f5"))
        assertTrue(SoterProtocolProbes.deviceIdMatchesCpuId(rawHex33, norm33, "0x090000005171734C42866BEA148B21F5"))
        assertFalse(SoterProtocolProbes.deviceIdMatchesCpuId(rawHex33, norm33, "deadbeefdeadbeefdeadbeefdeadbeef"))

        // Malformed / non-hex / empty
        assertEquals("", SoterProtocolProbes.decodeDeviceIdNormalized(ByteArray(0)))
        val nonHexAscii = "NOT_A_HEX_STRING!!\u0000".toByteArray(Charsets.US_ASCII)
        assertEquals(
            nonHexAscii.joinToString("") { "%02x".format(it) },
            SoterProtocolProbes.decodeDeviceIdNormalized(nonHexAscii),
        )
    }

    @Test
    fun soterBlobSplitAndVintfHalFamilyMatching_includingSamsungTeegis() {
        val jsonPart = "{\"uid\":10001}".toByteArray()
        val sigPart = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val len = jsonPart.size
        val blob = byteArrayOf(
            (len and 0xFF).toByte(),
            ((len ushr 8) and 0xFF).toByte(),
            ((len ushr 16) and 0xFF).toByte(),
            ((len ushr 24) and 0xFF).toByte(),
        ) + jsonPart + sigPart
        val split = SoterProtocolProbes.splitSoterBlob(blob)
        assertNotNull(split)
        assertArrayEquals(jsonPart, split!!.first)
        assertArrayEquals(sigPart, split.second)
        assertNull(SoterProtocolProbes.splitSoterBlob(byteArrayOf(1, 2, 3)))

        // Samsung TEEgris VINTF match
        val samsungXml = """
            <manifest version="1.0" type="device">
                <hal format="aidl">
                    <name>vendor.samsung.hardware.security.soter</name>
                </hal>
            </manifest>
        """.trimIndent()
        assertEquals("samsung", SoterProtocolProbes.matchVintfSoterHalFamilies(listOf(samsungXml)))

        // Commented-out HAL must be ignored
        val commentedXml = "<!-- vendor.qti.hardware.soter -->"
        assertEquals("", SoterProtocolProbes.matchVintfSoterHalFamilies(listOf(commentedXml)))
    }

    @Test
    fun soterJointCorroboration_guardsNonSoterPixelAndEscalatesGenuineEvidence() {
        val lockedGreen = AttestationTelemetry(
            teeEcOk = true, teeRsaOk = true, strongBoxSupported = true, strongBoxOk = true,
            rootClassification = "Google Official Hardware Root", chainLength = 4,
            attestationVersion = 400, keyMintVersion = 400,
            attestationSecLevel = "TEE", keyMintSecLevel = "TEE",
            deviceLocked = true, verifiedBootState = "VERIFIED",
            verifiedBootKeyHex = "", verifiedBootHashHex = "",
            propVbmetaDigest = "", propVbmetaPubKeyDigest = "",
            osVersion = 160000, osPatchLevel = 202604, bootPatchLevel = 20260405, vendorPatchLevel = 20260405,
            hasModuleHash = true, derOrderValid = true, bootStateClass = "NATIVE_GREEN",
        )

        fun makeA11(raw: JSONObject, verdict: String = "UNAVAILABLE") = HoneyBadgerFinding(
            id = "att_soter_protocol_audit",
            domain = "attestation",
            title = "A11",
            tier = 1,
            score = 0,
            verdict = verdict,
            summary = "orig",
            evidence = "ev",
            code = "A11",
            rawEvidence = raw.toString(),
        )

        // 1. Pixel (no VINTF / no HAL / no APK) + C3 & C5 & generic D2 /product/app anomalies -> MUST NOT escalate!
        val pixelBase = makeA11(JSONObject().put("soterStatus", "UNSUPPORTED").put("vintfSoterHal", ""))
        val pixelOut = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = pixelBase,
            attTel = lockedGreen,
            c3SoterDirAnom = true,
            c5SoterMountAnom = true,
            d2ExactSoterSplit = false,
            piSoterInstalled = false,
            d2GenericAppDirSplit = true,
        )
        assertEquals("UNAVAILABLE", pixelOut.verdict)
        assertEquals("UNSUPPORTED", JSONObject(pixelOut.rawEvidence!!).getString("soterStatus"))
        assertFalse(JSONObject(pixelOut.rawEvidence!!).getBoolean("jointSoterServiceEvidence"))

        // 2. CN/Samsung SOTER device (vintfSoterHal="samsung") + C3 -> MUST escalate to DETECTED!
        val cnWithVintf = makeA11(JSONObject().put("soterStatus", "UNSUPPORTED").put("vintfSoterHal", "samsung"))
        val cnOut = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = cnWithVintf,
            attTel = lockedGreen,
            c3SoterDirAnom = true,
            c5SoterMountAnom = false,
            d2ExactSoterSplit = false,
            piSoterInstalled = false,
        )
        assertEquals("DETECTED", cnOut.verdict)
        assertEquals(70, cnOut.score)
        assertEquals("FROZEN_OR_HIDDEN", JSONObject(cnOut.rawEvidence!!).getString("soterStatus"))
        assertTrue(JSONObject(cnOut.rawEvidence!!).getBoolean("jointKeyMintVsSoterSplit"))

        // 2b. CN/Samsung SOTER device (vintfSoterHal="samsung") + generic D2 /system_ext/app split -> MUST escalate!
        val cnGenericD2Out = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = cnWithVintf,
            attTel = lockedGreen,
            c3SoterDirAnom = false,
            c5SoterMountAnom = false,
            d2ExactSoterSplit = false,
            piSoterInstalled = false,
            d2GenericAppDirSplit = true,
        )
        assertEquals("DETECTED", cnGenericD2Out.verdict)

        // 3. CN SOTER device with VINTF clue ONLY (no C3/C5/D2/B16 anomaly) -> stays UNAVAILABLE!
        val cnNoAnom = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = cnWithVintf,
            attTel = lockedGreen,
            c3SoterDirAnom = false,
            c5SoterMountAnom = false,
            d2ExactSoterSplit = false,
            piSoterInstalled = false,
        )
        assertEquals("UNAVAILABLE", cnNoAnom.verdict)

        // 4. Exact D2 SoterService scope split alone -> MUST escalate!
        val d2Out = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = pixelBase,
            attTel = lockedGreen,
            c3SoterDirAnom = false,
            c5SoterMountAnom = false,
            d2ExactSoterSplit = true,
            piSoterInstalled = false,
        )
        assertEquals("DETECTED", d2Out.verdict)

        // 5. HAL service prop clue + C5 mount anom -> MUST escalate!
        val halPropBase = makeA11(
            JSONObject()
                .put("soterStatus", "UNSUPPORTED")
                .put("halServices", JSONArray().put(JSONObject().put("name", "init.svc.vendor.soter"))),
        )
        val halOut = SoterProtocolProbes.applyJointCorroboration(
            soterFinding = halPropBase,
            attTel = lockedGreen,
            c3SoterDirAnom = false,
            c5SoterMountAnom = true,
            d2ExactSoterSplit = false,
            piSoterInstalled = false,
        )
        assertEquals("DETECTED", halOut.verdict)
    }

    @Test
    fun b16NearMissNameAndStaleDebugPackageDowngradeMatrix() {
        // nearMissName invariants
        val targets = listOf(
            "me.weishu.kernelsu",
            "com.topjohnwu.magisk",
            "org.lsposed.manager",
            "com.example.appz",
            "com.example.appv",
            "com.example.app9",
            "com.example.app0",
            "com.example.app_",
        )
        for (pkg in targets) {
            val nm = PackageInstallerSideChannelProbe.nearMissName(pkg)
            assertNotEquals("nearMissName must differ from target", pkg, nm)
            assertEquals("nearMissName preserves length", pkg.length, nm.length)
            assertEquals(pkg.dropLast(1), nm.dropLast(1))
        }
        assertEquals("com.scdetector.absent.x", PackageInstallerSideChannelProbe.nearMissName(""))

        // P1-13 Case 1: Channel 1 calibrated & confirms KernelSU NOT installed, ONLY ColorOS debug_package has it
        // -> downgraded from Tier-1 to Tier-2 (staleDebugT1Hits)!
        val staleOnly = PackageInstallerSideChannelProbe.mergeChannelHits(
            piCalibrated = true,
            piT1Hits = emptyList(),
            piT2Hits = emptyList(),
            piConfirmedAbsent = setOf("me.weishu.kernelsu"),
            debugT1Hits = listOf("me.weishu.kernelsu"),
            debugT2Hits = emptyList(),
        )
        assertTrue(staleOnly.tier1Hits.isEmpty())
        assertEquals(listOf("me.weishu.kernelsu"), staleOnly.tier2Hits)
        assertEquals(listOf("me.weishu.kernelsu"), staleOnly.staleDebugT1Hits)

        // P1-13 Case 2: Channel 1 confirms installed + Channel 2 has it -> stays Tier-1!
        val bothConfirm = PackageInstallerSideChannelProbe.mergeChannelHits(
            piCalibrated = true,
            piT1Hits = listOf("me.weishu.kernelsu"),
            piT2Hits = emptyList(),
            piConfirmedAbsent = emptySet(),
            debugT1Hits = listOf("me.weishu.kernelsu"),
            debugT2Hits = emptyList(),
        )
        assertEquals(listOf("me.weishu.kernelsu"), bothConfirm.tier1Hits)
        assertTrue(bothConfirm.tier2Hits.isEmpty())
        assertTrue(bothConfirm.staleDebugT1Hits.isEmpty())

        // P1-13 Case 3: Channel 1 uncalibrated/unavailable + Channel 2 has it -> preserves Tier-1!
        val uncalibrated = PackageInstallerSideChannelProbe.mergeChannelHits(
            piCalibrated = false,
            piT1Hits = emptyList(),
            piT2Hits = emptyList(),
            piConfirmedAbsent = emptySet(),
            debugT1Hits = listOf("me.weishu.kernelsu"),
            debugT2Hits = emptyList(),
        )
        assertEquals(listOf("me.weishu.kernelsu"), uncalibrated.tier1Hits)
        assertTrue(uncalibrated.staleDebugT1Hits.isEmpty())

        // P1-13 / K-14 Case 4: Active Magisk (Ch1) + stale KernelSU (Ch2 T1, Ch1 absent) +
        // active LSPatch (Ch1 T2) + stale LSPosed companion (Ch2 T2, Ch1 absent)
        val mixed = PackageInstallerSideChannelProbe.mergeChannelHits(
            piCalibrated = true,
            piT1Hits = listOf("com.topjohnwu.magisk"),
            piT2Hits = listOf("org.lsposed.lspatch"),
            piConfirmedAbsent = setOf("me.weishu.kernelsu", "cn.myflv.noactive"),
            debugT1Hits = listOf("me.weishu.kernelsu"),
            debugT2Hits = listOf("org.lsposed.lspatch", "cn.myflv.noactive"),
        )
        assertEquals(listOf("com.topjohnwu.magisk"), mixed.tier1Hits)
        assertEquals(listOf("org.lsposed.lspatch", "cn.myflv.noactive", "me.weishu.kernelsu"), mixed.tier2Hits)
        assertEquals(listOf("me.weishu.kernelsu"), mixed.staleDebugT1Hits)
        assertEquals(listOf("cn.myflv.noactive"), mixed.staleDebugT2Hits)

        // K-14: prioritizeTargets places debug_package T1/T2 hits at the front before remaining targets
        val ordered = PackageInstallerSideChannelProbe.prioritizeTargets(
            debugT1Hits = listOf("com.chelpus.lackypatch"),
            debugT2Hits = listOf("io.github.a13e300.fusefixer"),
        )
        assertEquals("com.chelpus.lackypatch", ordered[0])
        assertEquals("io.github.a13e300.fusefixer", ordered[1])
        assertEquals(ordered.size, ordered.distinct().size)
    }

    @Test
    fun b7AdbSplitAndB15EarlyIoVerdictLogic() {
        // P0-7: Emulator detection & API 36 / 37 gating
        assertTrue(HmaRemoteHoneyBadger.isQemuEmulator("1", ""))
        assertTrue(HmaRemoteHoneyBadger.isQemuEmulator("", "1"))
        assertFalse(HmaRemoteHoneyBadger.isQemuEmulator("0", ""))

        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.SKIP_EMULATOR,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 35, isEmulator = true, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = false, devSettingsEnabled = 1,
            ),
        )
        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.SKIP_API37,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 37, isEmulator = false, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = true, devSettingsEnabled = 1,
            ),
        )
        // API 36: requires BOTH usbAdb && devSettingsEnabled == 1 for Tier-1
        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.API36_TELEMETRY_ONLY,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 36, isEmulator = false, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = false, devSettingsEnabled = 1,
            ),
        )
        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.API36_TELEMETRY_ONLY,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 36, isEmulator = false, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = true, devSettingsEnabled = 0,
            ),
        )
        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.TIER1_DETECTED,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 36, isEmulator = false, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = true, devSettingsEnabled = 1,
            ),
        )
        // API 35 physical device still escalates directly
        assertEquals(
            HmaRemoteHoneyBadger.B7AdbSplitAction.TIER1_DETECTED,
            HmaRemoteHoneyBadger.evaluateB7AdbSplit(
                sdkInt = 35, isEmulator = false, adbEnabled = 0, adbWifi = 0,
                initSvcAdbd = "running", usbAdb = false, devSettingsEnabled = 0,
            ),
        )

        // P1-11: B15 nameLenMismatch emits UNAVAILABLE unless Scheme B/C triggered SUSPICIOUS
        assertEquals(
            "UNAVAILABLE",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = true, isoOk = true, ioctlAvail = true,
                nameLenMismatch = true, hasSuspiciousReason = false,
            ),
        )
        assertEquals(
            "SUSPICIOUS",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = true, isoOk = true, ioctlAvail = true,
                nameLenMismatch = true, hasSuspiciousReason = true,
            ),
        )
        assertEquals(
            "CLEAN",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = true, isoOk = true, ioctlAvail = true,
                nameLenMismatch = false, hasSuspiciousReason = false,
            ),
        )
        assertEquals(
            "UNAVAILABLE",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = false, isoOk = false, ioctlAvail = false,
                nameLenMismatch = false, hasSuspiciousReason = false,
            ),
        )
        // K-07: Scheme A/B incomplete even when Scheme C ioctl succeeded -> MUST return UNAVAILABLE (not CLEAN!)
        assertEquals(
            "UNAVAILABLE",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = false, isoOk = false, ioctlAvail = true,
                nameLenMismatch = false, hasSuspiciousReason = false,
            ),
        )
        assertEquals(
            "UNAVAILABLE",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = true, isoOk = false, ioctlAvail = true,
                nameLenMismatch = false, hasSuspiciousReason = false,
            ),
        )
        assertEquals(
            "UNAVAILABLE",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = true, isoOk = true, ioctlAvail = true,
                nameLenMismatch = false, hasSuspiciousReason = false,
                normNameLen = 0,
            ),
        )
        // Scheme C detection still surfaces as SUSPICIOUS even if Scheme A/B failed
        assertEquals(
            "SUSPICIOUS",
            EarlyIoProbeRunner.resolveEarlyIoVerdict(
                normOk = false, isoOk = false, ioctlAvail = true,
                nameLenMismatch = false, hasSuspiciousReason = true,
            ),
        )
    }

    @Test
    fun b16DeepLinkStructuralAudit_detectsForkedAndRepackedManagersWithZeroFp() {
        // 1. Forked & repacked manager (e.g. renamed package with dual ksu:// schemes + libksud 1980 ZIP epoch + native triad)
        val forkedRepacked = PackageInstallerSideChannelProbe.DeepLinkInspection(
            pkg = "org.example.custommgr",
            hasActionScheme = true,
            hasWebUiScheme = true,
            hasMagicaPreload = false,
            hasMagicaService = false,
            hasMagicaBootReceiver = true,
            autoLateLoadEnabled = true,
            hasLibKsud = true,
            hasLibAdbRoot = true,
            hasLibKernelsu = true,
            repackTimestampSplit = true,
        )
        assertEquals(3, forkedRepacked.nativeLibCount)
        assertTrue(forkedRepacked.isTier1Confirmed)
        assertTrue(PackageInstallerSideChannelProbe.isRepack1980Epoch(315532800000L, 347158860000L))
        // UTC+8 1980-01-01 00:00 (315504000000L) vs UTC+8 1981-01-01 01:01 (347130060000L)
        assertTrue(PackageInstallerSideChannelProbe.isRepack1980Epoch(315504000000L, 347130060000L))
        assertFalse(PackageInstallerSideChannelProbe.isRepack1980Epoch(347130060000L, 347130060000L))

        // 2. Renamed manager with preload + dual scheme even when APK is unreadable
        val preloadOnly = PackageInstallerSideChannelProbe.DeepLinkInspection(
            pkg = "com.renamed.mgr",
            hasActionScheme = true,
            hasWebUiScheme = true,
            hasMagicaPreload = true,
            hasMagicaService = true,
            hasMagicaBootReceiver = false,
            autoLateLoadEnabled = false,
            hasLibKsud = false,
            hasLibAdbRoot = false,
            hasLibKernelsu = false,
            repackTimestampSplit = false,
        )
        assertTrue(preloadOnly.isTier1Confirmed)

        // 3. Benign app that coincidentally registers a single scheme without preload/native libs -> 0% FP!
        val benignCoincidence = PackageInstallerSideChannelProbe.DeepLinkInspection(
            pkg = "com.benign.viewer",
            hasActionScheme = true,
            hasWebUiScheme = false,
            hasMagicaPreload = false,
            hasMagicaService = false,
            hasMagicaBootReceiver = false,
            autoLateLoadEnabled = false,
            hasLibKsud = false,
            hasLibAdbRoot = false,
            hasLibKernelsu = false,
            repackTimestampSplit = false,
        )
        assertFalse(benignCoincidence.isTier1Confirmed)

        // 4. Merging Channel 3 deep-link hit into B16 elevates to Tier-1 even when Channel 1/2 had no hit
        val merged = PackageInstallerSideChannelProbe.mergeChannelHits(
            piCalibrated = true,
            piT1Hits = emptyList(),
            piT2Hits = emptyList(),
            piConfirmedAbsent = setOf("me.weishu.kernelsu"),
            debugT1Hits = emptyList(),
            debugT2Hits = emptyList(),
            deepLinkT1Hits = listOf("org.example.custommgr"),
        )
        assertEquals(listOf("org.example.custommgr"), merged.tier1Hits)
        assertTrue(merged.tier2Hits.isEmpty())
    }

    @Test
    fun rkpdSlowFallbackBypassGate() {
        assertFalse(KeyAttestationHoneyBadger.shouldUseRkpdBypassAttestKey(teeEc1GenMs = 45L, sharedAttestReady = true))
        assertFalse(KeyAttestationHoneyBadger.shouldUseRkpdBypassAttestKey(teeEc1GenMs = 1499L, sharedAttestReady = true))
        assertTrue(KeyAttestationHoneyBadger.shouldUseRkpdBypassAttestKey(teeEc1GenMs = 1500L, sharedAttestReady = true))
        assertTrue(KeyAttestationHoneyBadger.shouldUseRkpdBypassAttestKey(teeEc1GenMs = 6550L, sharedAttestReady = true))
        assertFalse(KeyAttestationHoneyBadger.shouldUseRkpdBypassAttestKey(teeEc1GenMs = 6550L, sharedAttestReady = false))
    }
}
