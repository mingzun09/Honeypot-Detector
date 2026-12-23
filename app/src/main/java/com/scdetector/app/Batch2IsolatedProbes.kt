package com.scdetector.app

import android.app.Service
import android.app.ZygotePreload
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import androidx.annotation.RequiresApi
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

private const val TX_RUN_PROBE = IBinder.FIRST_CALL_TRANSACTION + 1

/**
 * Runs legitimately in u:r:app_zygote:s0 (UID 90xxx) BEFORE isolated services fork.
 * Executes D1 (selinuxfs context/access/status fake_status oracle) and captures the
 * app_zygote mountinfo hash, storing the JSON in CoW static memory inherited by
 * ProbeIsolatedService (u:r:isolated_app:s0, UID 99xxx).
 */
@RequiresApi(Build.VERSION_CODES.Q)
class HbZygotePreload : ZygotePreload {
    override fun doPreload(appInfo: ApplicationInfo) {
        val res = runCatching {
            ProbeBridge.nativeRunAppZygoteProbe()
        }.getOrElse { e ->
            JSONObject().apply {
                put("role", "app_zygote")
                put("error", e.message ?: e.javaClass.simpleName)
            }.toString()
        }
        cachedPreloadJson = res
    }

    companion object {
        @Volatile
        var cachedPreloadJson: String = ""
    }
}

/**
 * Runs inside u:r:isolated_app:s0 (UID 99xxx) forked from HbZygotePreload's app_zygote.
 * Returns BOTH app_zygote cached JSON and isolated_app live view JSON over Binder.
 */
class ProbeIsolatedService : Service() {
    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == TX_RUN_PROBE && reply != null) {
                val azJson = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    HbZygotePreload.cachedPreloadJson
                } else {
                    ""
                }
                val isoJson = runCatching {
                    ProbeBridge.nativeRunIsolatedViewProbe()
                }.getOrElse { e ->
                    JSONObject().put("error", e.message ?: e.javaClass.simpleName).toString()
                }
                reply.writeNoException()
                reply.writeString(azJson)
                reply.writeString(isoJson)
                return true
            }
            return super.onTransact(code, data, reply, flags)
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder
}

/**
 * Dedicated short-lived UI-less process (:probe_b2) with ZERO Compose/Skia/GPU/WebView.
 * Runs B2 (active dlopen of pure-C libhb_dummy_a/b.so for LinkerBlockAllocator LIFO hole
 * + clean UI-less anonymous VMA audit), then exits cleanly on unbind so every scan is fresh.
 */
class ProbeB2Service : Service() {
    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == TX_RUN_PROBE && reply != null) {
                val json = runCatching {
                    ProbeBridge.nativeRunProbeB2("libhb_dummy_a.so", "libhb_dummy_b.so")
                }.getOrElse { e ->
                    JSONObject().put("error", e.message ?: e.javaClass.simpleName).toString()
                }
                reply.writeNoException()
                reply.writeString(json)
                return true
            }
            return super.onTransact(code, data, reply, flags)
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onUnbind(intent: Intent?): Boolean {
        // Terminate short-lived :probe_b2 immediately so next scan gets an unpolluted LinkerBlockAllocator!
        Thread {
            runCatching { Thread.sleep(80) }
            Process.killProcess(Process.myPid())
        }.start()
        return false
    }
}

object Batch2IsolatedRunner {

    fun run(
        context: Context,
        mainMountinfoLines: Int,
        mainRoMountLines: Int,
        runB2: Boolean = true,
        runD1D2: Boolean = true,
    ): List<HoneyBadgerFinding> {
        val findings = mutableListOf<HoneyBadgerFinding>()
        if (runB2) {
            findings += runB2Probe(context)
        }
        if (runD1D2) {
            findings += runAppZygoteAndIsolatedProbes(context, mainMountinfoLines, mainRoMountLines)
        }
        return findings
    }

    private fun runB2Probe(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val rawRef = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    service?.transact(TX_RUN_PROBE, data, reply, 0)
                    reply.readException()
                    rawRef.set(reply.readString())
                } catch (t: Throwable) {
                    rawRef.set(JSONObject().put("error", t.message ?: t.javaClass.simpleName).toString())
                } finally {
                    data.recycle()
                    reply.recycle()
                    latch.countDown()
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }
        }

        val bound = runCatching {
            context.bindService(
                Intent(context, ProbeB2Service::class.java),
                conn,
                Context.BIND_AUTO_CREATE,
            )
        }.getOrDefault(false)

        if (bound) {
            latch.await(3, TimeUnit.SECONDS)
            runCatching { context.unbindService(conn) }
        }
        val durUs = (System.nanoTime() - t0) / 1000L
        val raw = rawRef.get()
        if (raw.isNullOrEmpty()) {
            return HoneyBadgerFinding(
                id = "zygisk_linker_lifo",
                domain = "zygisk_mem",
                title = "无 UI 隔离进程 LinkerBlockAllocator LIFO 空洞挑衅",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "未能绑定 :probe_b2 隔离进程（超时或受限）",
                evidence = "bound=$bound",
                code = "B2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
            )
        }

        val j = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
        if (j.has("error")) {
            return HoneyBadgerFinding(
                id = "zygisk_linker_lifo",
                domain = "zygisk_mem",
                title = "无 UI 隔离进程 LinkerBlockAllocator LIFO 空洞挑衅",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "执行异常: ${j.optString("error")}",
                evidence = raw.take(300),
                code = "B2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = raw,
            )
        }

        val lifoHit = j.optInt("lifoHoleHit", 0)
        val counterMis = j.optInt("counterMismatch", 0)
        val pureElf = j.optInt("pureAnonElf", 0)
        val pureExec = j.optInt("pureAnonExec", 0)
        val subs0 = j.optLong("subs0", 0L)
        val solistOk = j.optBoolean("solistVerified", false)
        val haOk = j.optBoolean("haOk", false)
        val hbOk = j.optBoolean("hbOk", false)
        val siA = j.optString("siA", "0x0")
        val siB = j.optString("siB", "0x0")
        val deltaAB = j.optLong("deltaAB", 0L)
        val pureEv = j.optString("pureEv", "")

        val ev = "pid=${j.optInt("pid")} dl=${j.optInt("dlCount0")}->${j.optInt("dlCount2")} " +
            "adds/subs=${j.optLong("adds0")}/$subs0 solist=$solistOk siA=$siA siB=$siB dAB=$deltaAB " +
            "pureAnon(elf=$pureElf,x=$pureExec)" + if (pureEv.isNotEmpty()) " | $pureEv" else ""

        return when {
            lifoHit > 0 || counterMis > 0 || pureElf > 0 || pureExec > 0 -> HoneyBadgerFinding(
                id = "zygisk_linker_lifo",
                domain = "zygisk_mem",
                title = "无 UI 隔离进程 LinkerBlockAllocator LIFO 空洞挑衅",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = "隔离进程检出异常: lifo_hole=$lifoHit counter_mis=$counterMis pure_anon(elf=$pureElf,x=$pureExec)",
                evidence = ev,
                code = "B2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "zygisk_linker_lifo",
                domain = "zygisk_mem",
                title = "无 UI 隔离进程 LinkerBlockAllocator LIFO 空洞挑衅",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "无 UI 隔离进程 LinkerBlockAllocator 与匿名可执行页纯净 (dlopen A=$haOk B=$hbOk, solist=$solistOk)",
                evidence = ev,
                code = "B2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = raw,
            )
        }
    }

    private fun runAppZygoteAndIsolatedProbes(
        context: Context,
        mainMountinfoLines: Int,
        mainRoMountLines: Int,
    ): List<HoneyBadgerFinding> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return listOf(
                HoneyBadgerFinding(
                    id = "ksu_appzygote_selinux",
                    domain = "ksu_abi",
                    title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                    tier = 1,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "API < 29 不支持 AppZygote",
                    evidence = "SDK_INT=${Build.VERSION.SDK_INT}",
                    code = "D1",
                    phase = 5,
                    isolation = "isolated_svc",
                ),
            )
        }

        val t0 = System.nanoTime()
        val azRef = AtomicReference<String?>(null)
        val isoRef = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)

        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    service?.transact(TX_RUN_PROBE, data, reply, 0)
                    reply.readException()
                    azRef.set(reply.readString())
                    isoRef.set(reply.readString())
                } catch (t: Throwable) {
                    azRef.set(JSONObject().put("error", t.message ?: t.javaClass.simpleName).toString())
                } finally {
                    data.recycle()
                    reply.recycle()
                    latch.countDown()
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }
        }

        val bound = runCatching {
            context.bindService(
                Intent(context, ProbeIsolatedService::class.java),
                conn,
                Context.BIND_AUTO_CREATE,
            )
        }.getOrDefault(false)

        if (bound) {
            latch.await(3, TimeUnit.SECONDS)
            runCatching { context.unbindService(conn) }
        }
        val durUs = (System.nanoTime() - t0) / 1000L

        val azRaw = azRef.get()
        val isoRaw = isoRef.get()
        if (azRaw.isNullOrEmpty() && isoRaw.isNullOrEmpty()) {
            return listOf(
                HoneyBadgerFinding(
                    id = "ksu_appzygote_selinux",
                    domain = "ksu_abi",
                    title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                    tier = 1,
                    score = 0,
                    verdict = "UNAVAILABLE",
                    summary = "AppZygote 隔离服务绑定超时或不可用",
                    evidence = "bound=$bound",
                    code = "D1",
                    phase = 5,
                    isolation = "isolated_svc",
                    durationUs = durUs,
                ),
            )
        }

        val az = runCatching { JSONObject(azRaw ?: "{}") }.getOrElse { JSONObject() }
        val iso = runCatching { JSONObject(isoRaw ?: "{}") }.getOrElse { JSONObject() }

        // Evaluate D1 (AppZygote selinuxfs compute_av bitmask oracle + fake_status penetration)
        // Stock user build plat_sepolicy.cil defines empty (type su) with allowed=0x4, flags=0;
        // ONLY flag when a root domain has permissive flag (flags & 1 != 0) or all-allow mask (0xffffffff)
        // or an injected non-stock domain (ksu/magisk) exists with elevated permissions!
        fun parseHex(s: String): Long = s.removePrefix("0x").toLongOrNull(16) ?: 0L
        val accSu = az.optJSONObject("accSu")
        val accKsu = az.optJSONObject("accKsu")
        val accMag = az.optJSONObject("accMagisk")
        val accBase = az.optJSONObject("accBase")

        val suAllow = parseHex(accSu?.optString("allow", "0x0") ?: "0x0")
        val suFlags = accSu?.optInt("flags", 0) ?: 0
        val ksuRc = accKsu?.optInt("rc", -1) ?: -1
        val ksuAllow = parseHex(accKsu?.optString("allow", "0x0") ?: "0x0")
        val ksuFlags = accKsu?.optInt("flags", 0) ?: 0
        val magRc = accMag?.optInt("rc", -1) ?: -1
        val magAllow = parseHex(accMag?.optString("allow", "0x0") ?: "0x0")
        val magFlags = accMag?.optInt("flags", 0) ?: 0
        val baseAllow = parseHex(accBase?.optString("allow", "0x0") ?: "0x0")

        val stOpenErr = az.optInt("statusOpenErr", 13)
        val fstatMis = az.optInt("fstatMismatch", 0)
        val fdlinkMis = az.optInt("fdlinkMismatch", 0)
        val rdOk = az.optInt("rdOk", 0)
        val rdSeq = az.optLong("rdSeq", 0L)
        val rdPl = az.optLong("rdPl", 0L)
        val mmOk = az.optInt("mmOk", 0)
        val mmSeq = az.optLong("mmSeq", 0L)
        val mmPl = az.optLong("mmPl", 0L)
        val mmOffErr = az.optInt("mmOffErr", 0)
        val mm2PgErr = az.optInt("mm2PgErr", 0)
        val mprotErr = az.optInt("mprotErr", 0)
        val vmFlagsOk = az.optInt("vmFlagsOk", -1)

        val d1Hits = mutableListOf<String>()
        // 1. DirtySepolicy compute_av bitmask check (0 FP on stock AOSP user build!)
        if ((suFlags and 1) != 0 || suAllow == 0xffffffffL || (baseAllow > 0L && suAllow > baseAllow && suAllow >= 0xffffL)) {
            d1Hits += "u:r:su:s0 granted privileged/permissive policy (allow=0x${suAllow.toString(16)} flags=$suFlags vs base=0x${baseAllow.toString(16)})"
        }
        if (ksuRc > 0 || (ksuFlags and 1) != 0 || ksuAllow > 0L) {
            d1Hits += "injected domain u:r:ksu:s0 active in sepolicy (rc=$ksuRc allow=0x${ksuAllow.toString(16)} flags=$ksuFlags)"
        }
        if (magRc > 0 || (magFlags and 1) != 0 || magAllow > 0L) {
            d1Hits += "injected domain u:r:magisk:s0 active in sepolicy (rc=$magRc allow=0x${magAllow.toString(16)} flags=$magFlags)"
        }
        // 2. fake_status ABI breaks (only when status was actually opened!)
        if (stOpenErr == 0) {
            if (fstatMis > 0 || fdlinkMis > 0) {
                d1Hits += "status fd wrapped (fstatMis=$fstatMis fdlinkMis=$fdlinkMis fdlink=${az.optString("fdlink")})"
            }
            if (rdOk == 1 && mmOk == 1 && (rdSeq != mmSeq || rdPl != mmPl)) {
                d1Hits += "status read(seq=$rdSeq,pl=$rdPl) != mmap(seq=$mmSeq,pl=$mmPl)"
            }
            // Native sel_mmap_status returns EIO(5) on non-zero offset & >1 page!
            if (mmOk == 1 && mmOffErr != 5) {
                d1Hits += "status mmap(offset=pg) err=$mmOffErr != native EIO(5) (fake_status!)"
            }
            if (mmOk == 1 && mm2PgErr != 5) {
                d1Hits += "status mmap(len=2*pg) err=$mm2PgErr != native EIO(5) (fake_status!)"
            }
            if (mmOk == 1 && vmFlagsOk == 0) {
                d1Hits += "status smaps VmFlags='${az.optString("vmFlags")}' deviates from native io/pf/de/dd/!mw"
            }
            if (mmOk == 1 && mprotErr == 0) {
                d1Hits += "status mprotect(RW) succeeded (missing !VM_MAYWRITE)"
            }
        }

        val azPlSusp = (stOpenErr == 0 && ((rdOk == 1 && rdPl > 2) || (mmOk == 1 && mmPl > 2)))
        val d1Ev = "az_uid=${az.optInt("uid")} ctx=${az.optString("selinuxCtx")} " +
            "av(su=0x${suAllow.toString(16)}/f$suFlags,ksu=rc$ksuRc/0x${ksuAllow.toString(16)}/f$ksuFlags," +
            "mag=rc$magRc,base=0x${baseAllow.toString(16)}) " +
            "status(open=$stOpenErr rd=$rdOk[$rdSeq/$rdPl] mm=$mmOk[$mmSeq/$mmPl] off=$mmOffErr 2pg=$mm2PgErr mprot=$mprotErr vf=${az.optString("vmFlags")})"

        val d1Finding = when {
            d1Hits.isNotEmpty() -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = d1Hits.first(),
                evidence = "${d1Hits.joinToString("; ")} | $d1Ev",
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )

            azPlSusp -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = "AppZygote 观测到 SELinux 运行期策略重载次数异常 (policyload=${maxOf(rdPl, mmPl)})",
                evidence = d1Ev,
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )

            az.has("error") -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AppZygote 探针受限: ${az.optString("error")}",
                evidence = d1Ev,
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )

            else -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "AppZygote (u:r:app_zygote) SELinux 策略与 fake_status 预言机",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "AppZygote SELinux 策略查询与 status ABI 未见异常",
                evidence = d1Ev,
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )
        }

        // Evaluate D2 (Cross-process 10xxx vs 90xxx app_zygote vs 99xxx isolated_app RO mount differential)
        val azRoLines = az.optInt("roMountLines", -1)
        val azRoHash = az.optString("roMountHash", "")
        val isoRoLines = iso.optInt("roMountLines", -1)
        val isoRoHash = iso.optString("roMountHash", "")
        val isoErofsAnom = iso.optInt("erofsAnom", 0)
        val azDbg = az.optInt("nonStdDebugfs", 0)
        val isoDbg = iso.optInt("nonStdDebugfs", 0)

        val d2Anoms = mutableListOf<String>()
        if (azRoHash.isNotEmpty() && isoRoHash.isNotEmpty() && azRoHash != isoRoHash) {
            d2Anoms += "RO mount hash split: app_zygote($azRoHash,$azRoLines) != isolated_app($isoRoHash,$isoRoLines)"
        }
        if (isoErofsAnom > 0) {
            d2Anoms += "isolated_app (uid=${iso.optInt("uid")}) exposed $isoErofsAnom EROFS statx anomaly(ies)"
        }

        val combinedD2Raw = JSONObject().apply {
            put("mainMountinfoLines", mainMountinfoLines)
            put("mainRoMountLines", mainRoMountLines)
            put("appZygote", az)
            put("isolatedApp", iso)
        }.toString()

        val d2Ev = "main_mi=$mainMountinfoLines | az(uid=${az.optInt("uid")},mi=${az.optInt("mountinfoLines")}," +
            "ro=$azRoLines,hash=$azRoHash,dbg=$azDbg) | iso(uid=${iso.optInt("uid")},mi=${iso.optInt("mountinfoLines")}," +
            "ro=$isoRoLines,hash=$isoRoHash,dbg=$isoDbg,erofsAnom=$isoErofsAnom)"

        val d2Finding = if (d2Anoms.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "ksu_cross_process_diff",
                domain = "ksu_vfs",
                title = "三进程视角差分 (主进程 10xxx ↔ AppZygote 90xxx ↔ Isolated 99xxx)",
                tier = 1,
                score = 60,
                verdict = "DETECTED",
                summary = d2Anoms.first(),
                evidence = d2Ev,
                code = "D2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = combinedD2Raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "ksu_cross_process_diff",
                domain = "ksu_vfs",
                title = "三进程视角差分 (主进程 10xxx ↔ AppZygote 90xxx ↔ Isolated 99xxx)",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "AppZygote (90xxx) 与 Isolated (99xxx) 只读分区挂载视图一致",
                evidence = d2Ev,
                code = "D2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = combinedD2Raw,
            )
        }

        return listOf(d1Finding, d2Finding)
    }
}
