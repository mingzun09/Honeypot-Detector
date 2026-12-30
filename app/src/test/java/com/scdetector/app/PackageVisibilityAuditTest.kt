package com.scdetector.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageVisibilityAuditTest {

    @Test
    fun medianAndMad_andAbbaStats_rejectSpikesAndCatchConsistentShift() {
        assertEquals(3.0, PackageVisibilityAuditProbe.median(listOf(5.0, 1.0, 3.0)), 1e-6)
        assertEquals(2.5, PackageVisibilityAuditProbe.median(listOf(4.0, 1.0, 3.0, 2.0)), 1e-6)
        assertEquals(1.0, PackageVisibilityAuditProbe.mad(listOf(10.0, 11.0, 12.0, 12.0, 13.0)), 1e-6)

        // 1. Clean baseline with 3 massive scheduling spikes -> MUST NOT hit (median & winRate reject spikes!)
        val cleanTarget = MutableList(48) { if (it % 2 == 0) 40.2 else 39.8 }
        val cleanControl = MutableList(48) { 40.0 }
        cleanTarget[5] = 850.0
        cleanTarget[17] = 1200.0
        cleanTarget[33] = 600.0
        val cleanStats = PackageVisibilityAuditProbe.evaluateAbbaStats(cleanTarget, cleanControl, noiseMadUs = 1.5)
        assertFalse("Clean baseline with 3 spikes must not trigger hit", PackageVisibilityAuditProbe.isAbbaPkgHit(cleanStats))

        // 2. Genuine +14us HMA hook shift across 48 ABBA pairs -> MUST hit!
        val hookTarget = List(48) { i -> 54.0 + (i % 3) * 0.5 }
        val hookControl = List(48) { i -> 40.0 + (i % 2) * 0.5 }
        val hookStats = PackageVisibilityAuditProbe.evaluateAbbaStats(hookTarget, hookControl, noiseMadUs = 2.0)
        assertTrue("Consistent +14us shift must pass ABBA pkg gate", PackageVisibilityAuditProbe.isAbbaPkgHit(hookStats))
        assertTrue(hookStats.winRate >= 0.95)
        assertTrue(hookStats.snr >= 6.0)
    }

    @Test
    fun detectUidRightTailOutliers_isImmuneToStockAppsFilterAndCatchesBimodalHook() {
        // 1. Stock Android 11+ device: 20 live 3rd-party UIDs ALL go through stock AppsFilter (~55us +- 2us)
        val stockMap = (10100 until 10120).associateWith { u -> 54.0 + (u % 5) * 0.8 }
        val (mLiveStock, madStock, stockOutliers) = PackageVisibilityAuditProbe.detectUidRightTailOutliers(stockMap)
        assertTrue(mLiveStock in 54.0..57.5)
        assertTrue(madStock <= 2.0)
        assertTrue("Stock unimodal AppsFilter cluster must yield 0 outliers", stockOutliers.isEmpty())

        // 2. HMA-OSS blacklist mode: 18 benign apps at ~55us, 2 hidden root apps at ~82us and ~91us
        val hmaMap = HashMap(stockMap).apply {
            put(10367, 82.5)
            put(10388, 91.0)
        }
        val (_, _, hmaOutliers) = PackageVisibilityAuditProbe.detectUidRightTailOutliers(hmaMap)
        assertEquals(listOf(10388, 10367), hmaOutliers.map { it.uid })
    }

    @Test
    fun extractDataAppTopDir_handlesAndroid9Through18AndSystemPaths() {
        assertEquals(
            "~~LXkAVJNP0JqigyMNAsa8EA==",
            PackageVisibilityAuditProbe.extractDataAppTopDir(
                "/data/app/~~LXkAVJNP0JqigyMNAsa8EA==/org.example.app-5WLOU==/base.apk",
            ),
        )
        assertEquals(
            "com.example.legacy-1",
            PackageVisibilityAuditProbe.extractDataAppTopDir("/data/app/com.example.legacy-1/base.apk"),
        )
        assertNull(PackageVisibilityAuditProbe.extractDataAppTopDir("/system/priv-app/Settings/Settings.apk"))
        assertNull(PackageVisibilityAuditProbe.extractDataAppTopDir(null))
    }

    @Test
    fun evaluateDataAppMetadata_zeroFpWithoutQueryAllAndCatchesImpossibleSpoofing() {
        // 1. Stock Android 11+ WITHOUT QUERY_ALL_PACKAGES: 150 installed apps in /data/app, only 4 visible -> CLEAN!
        val stockNoPerm = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
            statOk = true,
            statErrno = 0,
            nlink = 152L,
            sizeBytes = 12288L,
            blocks = 24L,
            visibleTopDirs = 4,
            selfInDataApp = true,
            hasQueryAllPackages = false,
        )
        assertTrue(stockNoPerm.hardViolations.isEmpty())
        assertEquals(0L, stockNoPerm.softExcessDirs)

        // 2. Broken VFS spoof setting st_nlink=2 while own app resides in /data/app -> Tier-1 hard violation!
        val spoofLow = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
            statOk = true,
            statErrno = 0,
            nlink = 2L,
            sizeBytes = 4096L,
            blocks = 8L,
            visibleTopDirs = 3,
            selfInDataApp = true,
            hasQueryAllPackages = false,
        )
        assertTrue(spoofLow.hardViolations.size >= 2)

        // 3. Synthetic zero size with st_nlink=50 -> Tier-1 hard violation!
        val spoofZeroSize = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
            statOk = true,
            statErrno = 0,
            nlink = 50L,
            sizeBytes = 0L,
            blocks = 0L,
            visibleTopDirs = 2,
            selfInDataApp = true,
            hasQueryAllPackages = false,
        )
        assertEquals(2, spoofZeroSize.hardViolations.size)

        // 4. With QUERY_ALL_PACKAGES held: 120 real subdirs vs 100 visible (+20 excess >= 8) -> Tier-2 softExcessDirs!
        val withPermExcess = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
            statOk = true,
            statErrno = 0,
            nlink = 122L,
            sizeBytes = 12288L,
            blocks = 24L,
            visibleTopDirs = 100,
            selfInDataApp = true,
            hasQueryAllPackages = true,
        )
        assertTrue(withPermExcess.hardViolations.isEmpty())
        assertEquals(20L, withPermExcess.softExcessDirs)
    }

    @Test
    fun evaluateCorrelation_tiersStandaloneSignalsAndEscalatesJointHit() {
        val cleanDataApp = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
            statOk = true, statErrno = 0, nlink = 80L, sizeBytes = 8192L, blocks = 16L,
            visibleTopDirs = 3, selfInDataApp = true, hasQueryAllPackages = false,
        )
        val cleanExt = PackageVisibilityAuditProbe.ExtStorageAudit(
            dataRoot = "/storage/emulated/0/Android/data",
            dataCalibrated = true,
            dataCalReason = "ok",
            obbCalibrated = true,
            hits = emptyList(),
            hitDetails = emptyList(),
        )

        // 1. All clean -> CLEAN
        val allClean = PackageVisibilityAuditProbe.evaluateCorrelation(
            timingCalibrated = true,
            timingPkgHits = emptyList(),
            timingUidOutliers = emptyList(),
            dataApp = cleanDataApp,
            extStorage = cleanExt,
        )
        assertEquals("CLEAN", allClean.verdict)
        assertEquals(0, allClean.score)

        // 2. Standalone external storage residue -> Tier-2 SUSPICIOUS (+20, tolerates uninstall leftovers!)
        val extOnly = PackageVisibilityAuditProbe.evaluateCorrelation(
            timingCalibrated = true,
            timingPkgHits = emptyList(),
            timingUidOutliers = emptyList(),
            dataApp = cleanDataApp,
            extStorage = cleanExt.copy(hits = listOf("org.frknkrc44.hma_oss")),
        )
        assertEquals("SUSPICIOUS", extOnly.verdict)
        assertEquals(2, extOnly.tier)
        assertEquals(20, extOnly.score)

        // 3. Standalone Binder timing hit -> Tier-2 SUSPICIOUS (+25)
        val timingOnly = PackageVisibilityAuditProbe.evaluateCorrelation(
            timingCalibrated = true,
            timingPkgHits = listOf("org.frknkrc44.hma_oss"),
            timingUidOutliers = emptyList(),
            dataApp = cleanDataApp,
            extStorage = cleanExt,
        )
        assertEquals("SUSPICIOUS", timingOnly.verdict)
        assertEquals(2, timingOnly.tier)
        assertEquals(25, timingOnly.score)

        // 4. Joint corroboration (same pkg hit in Channel 1A AND Channel 3) -> Tier-1 DETECTED (+60)!
        val joint = PackageVisibilityAuditProbe.evaluateCorrelation(
            timingCalibrated = true,
            timingPkgHits = listOf("org.frknkrc44.hma_oss"),
            timingUidOutliers = listOf(10388),
            dataApp = cleanDataApp,
            extStorage = cleanExt.copy(hits = listOf("org.frknkrc44.hma_oss")),
        )
        assertEquals("DETECTED", joint.verdict)
        assertEquals(1, joint.tier)
        assertEquals(60, joint.score)
        assertEquals(listOf("org.frknkrc44.hma_oss"), joint.jointCorroboratedPkgs)

        // 5. All channels unavailable -> UNAVAILABLE
        val unavail = PackageVisibilityAuditProbe.evaluateCorrelation(
            timingCalibrated = false,
            timingPkgHits = emptyList(),
            timingUidOutliers = emptyList(),
            dataApp = PackageVisibilityAuditProbe.evaluateDataAppMetadata(
                statOk = false, statErrno = 13, nlink = -1, sizeBytes = -1, blocks = -1,
                visibleTopDirs = 0, selfInDataApp = true, hasQueryAllPackages = false,
            ),
            extStorage = cleanExt.copy(dataCalibrated = false, obbCalibrated = false),
        )
        assertEquals("UNAVAILABLE", unavail.verdict)
    }
}
