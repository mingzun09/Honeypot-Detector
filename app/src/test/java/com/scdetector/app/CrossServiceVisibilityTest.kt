package com.scdetector.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CrossServiceVisibilityTest {

    private val t1Set = PackageInstallerSideChannelProbe.TIER1_HIGH_RISK_PKGS.toSet()
    private val t2Set = PackageInstallerSideChannelProbe.TIER2_COMPANION_PKGS.toSet()

    @Test
    fun tokenizer_matchesExactPackagesAcrossDelimitersWithoutSubstringFp() {
        val raw = "com.android.systemui,org.lsposed.manager/org.lsposed.manager.ui.MainActivity:" +
            "\"me.weishu.kernelsu\";com.example.org.lsposed.manager.benign " +
            "me.weishu.kernelsu.fake|org.lsposed.lspatch"
        val (t1, t2) = CrossServiceVisibilityLogic.extractMatchingRiskPackages(raw, t1Set, t2Set)
        assertEquals(listOf("org.lsposed.manager", "me.weishu.kernelsu"), t1)
        assertEquals(listOf("org.lsposed.lspatch"), t2)

        val (empty1, empty2) = CrossServiceVisibilityLogic.extractMatchingRiskPackages(
            "com.tencent.mm,com.whatsapp,com.android.settings",
            t1Set,
            t2Set,
        )
        assertTrue(empty1.isEmpty())
        assertTrue(empty2.isEmpty())
    }

    @Test
    fun deviceIdleOrphanAppId_strictlyGatedOnQueryAllPackagesAndSingleProfile() {
        // Without QUERY_ALL_PACKAGES -> MUST NOT escalate (stock Android AppsFilter hides benign apps!)
        assertFalse(
            CrossServiceVisibilityLogic.shouldEscalateOrphanUserAppIds(
                orphanUserAppIds = listOf(10288, 10312),
                hasQueryAllPackages = false,
                hasSecondaryProfiles = false,
            ),
        )
        // With secondary/dual-app profile -> MUST NOT escalate (cross-profile appId leak!)
        assertFalse(
            CrossServiceVisibilityLogic.shouldEscalateOrphanUserAppIds(
                orphanUserAppIds = listOf(10288),
                hasQueryAllPackages = true,
                hasSecondaryProfiles = true,
            ),
        )
        // Only when QUERY_ALL_PACKAGES is held AND no secondary profile exists
        assertTrue(
            CrossServiceVisibilityLogic.shouldEscalateOrphanUserAppIds(
                orphanUserAppIds = listOf(10288),
                hasQueryAllPackages = true,
                hasSecondaryProfiles = false,
            ),
        )
    }

    @Test
    fun reconcile_downgradesUninstalledLedgerResidueAndPromotesCorroboratedHits() {
        // Ledger-only hit confirmed absent by B16 -> stays Tier-2 stale residue (never Tier-1!)
        val recStale = CrossServiceVisibilityLogic.reconcile(
            liveT1Hits = emptyList(),
            liveT2Hits = emptyList(),
            ledgerT1Hits = listOf("com.topjohnwu.magisk"),
            ledgerT2Hits = listOf("org.lsposed.lspatch"),
            b16PiCalibrated = true,
            b16PiConfirmedAbsent = setOf("com.topjohnwu.magisk", "org.lsposed.lspatch"),
        )
        assertTrue(recStale.liveT1.isEmpty())
        assertEquals(listOf("com.topjohnwu.magisk"), recStale.ledgerStaleT1)
        assertEquals(listOf("org.lsposed.lspatch"), recStale.ledgerStaleT2)

        val vStale = CrossServiceVisibilityLogic.evaluateVerdict(
            reconciled = recStale,
            deviceIdlePmsSplits = emptyList(),
            launcherNullAnomalies = emptyList(),
            escalatedOrphanUserAppIds = emptyList(),
            anyChannelActive = true,
        )
        assertEquals("SUSPICIOUS", vStale.verdict)
        assertEquals(2, vStale.tier)

        // Ledger hit corroborated by B16 live T1 -> promoted to Tier-1 DETECTED
        val recCorrob = CrossServiceVisibilityLogic.reconcile(
            liveT1Hits = emptyList(),
            liveT2Hits = emptyList(),
            ledgerT1Hits = listOf("me.weishu.kernelsu"),
            ledgerT2Hits = emptyList(),
            b16PiCalibrated = true,
            b16PiConfirmedAbsent = emptySet(),
            b16PiLiveT1Hits = setOf("me.weishu.kernelsu"),
        )
        assertEquals(listOf("me.weishu.kernelsu"), recCorrob.liveT1)
        val vCorrob = CrossServiceVisibilityLogic.evaluateVerdict(
            reconciled = recCorrob,
            deviceIdlePmsSplits = emptyList(),
            launcherNullAnomalies = emptyList(),
            escalatedOrphanUserAppIds = emptyList(),
            anyChannelActive = true,
        )
        assertEquals("DETECTED", vCorrob.verdict)
        assertEquals(1, vCorrob.tier)
        assertEquals(65, vCorrob.score)

        // Ledger hit corroborated by B17 Binder timing (even when HMA hides pkg from B16!) -> Tier-1 DETECTED
        val recB17 = CrossServiceVisibilityLogic.reconcile(
            liveT1Hits = emptyList(),
            liveT2Hits = emptyList(),
            ledgerT1Hits = listOf("org.frknkrc44.hma_oss", "org.rouyashiki.yukisu"),
            ledgerT2Hits = emptyList(),
            b16PiCalibrated = true,
            b16PiConfirmedAbsent = setOf("org.frknkrc44.hma_oss", "org.rouyashiki.yukisu"),
            b16PiLiveT1Hits = emptySet(),
            b17TimingPkgHits = setOf("org.frknkrc44.hma_oss", "org.rouyashiki.yukisu"),
        )
        assertEquals(listOf("org.frknkrc44.hma_oss", "org.rouyashiki.yukisu"), recB17.liveT1)
        assertTrue(recB17.ledgerStaleT1.isEmpty())
        val vB17 = CrossServiceVisibilityLogic.evaluateVerdict(
            reconciled = recB17,
            deviceIdlePmsSplits = emptyList(),
            launcherNullAnomalies = emptyList(),
            escalatedOrphanUserAppIds = emptyList(),
            anyChannelActive = true,
        )
        assertEquals("DETECTED", vB17.verdict)
        assertEquals(1, vB17.tier)
        assertEquals(65, vB17.score)
    }

    @Test
    fun evaluateVerdict_coversCleanUnavailableNullHookAndSplitBrain() {
        val emptyRec = CrossServiceVisibilityLogic.reconcile(
            emptyList(), emptyList(), emptyList(), emptyList(), false, emptySet(),
        )

        val unavailable = CrossServiceVisibilityLogic.evaluateVerdict(
            emptyRec, emptyList(), emptyList(), emptyList(), anyChannelActive = false,
        )
        assertEquals("UNAVAILABLE", unavailable.verdict)
        assertEquals(0, unavailable.score)

        val clean = CrossServiceVisibilityLogic.evaluateVerdict(
            emptyRec, emptyList(), emptyList(), emptyList(), anyChannelActive = true,
        )
        assertEquals("CLEAN", clean.verdict)
        assertEquals(0, clean.score)

        val nullHook = CrossServiceVisibilityLogic.evaluateVerdict(
            emptyRec, emptyList(), listOf("org.frknkrc44.hma_oss"), emptyList(), anyChannelActive = true,
        )
        assertEquals("SUSPICIOUS", nullHook.verdict)
        assertEquals(2, nullHook.tier)
        assertEquals(30, nullHook.score)

        val splitBrain = CrossServiceVisibilityLogic.evaluateVerdict(
            emptyRec, listOf("org.lsposed.manager"), emptyList(), emptyList(), anyChannelActive = true,
        )
        assertEquals("DETECTED", splitBrain.verdict)
        assertEquals(1, splitBrain.tier)
        assertEquals(65, splitBrain.score)
    }
}
