package com.scdetector.app

object ProbeBridge {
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
}
