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
import java.util.concurrent.atomic.AtomicInteger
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
            if (code == SoterProtocolProbes.TX_SOTER_ISO_DEVID && reply != null) {
                val target = data.readStrongBinder()
                val resJson = if (target != null) {
                    runCatching {
                        SoterProtocolProbes.queryDeviceIdFromCurrentProcess(target).toString()
                    }.getOrElse { e ->
                        JSONObject().put("ok", false).put("err", e.message ?: e.javaClass.simpleName).toString()
                    }
                } else {
                    JSONObject().put("ok", false).put("err", "null_target_binder").toString()
                }
                reply.writeNoException()
                reply.writeString(resJson)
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

    override fun onBind(intent: Intent?): IBinder {
        bindGeneration.incrementAndGet()
        activeBinds.incrementAndGet()
        return binder
    }

    override fun onRebind(intent: Intent?) {
        bindGeneration.incrementAndGet()
        activeBinds.incrementAndGet()
        super.onRebind(intent)
    }

    override fun onUnbind(intent: Intent?): Boolean {
        val genAtUnbind = bindGeneration.get()
        if (activeBinds.updateAndGet { maxOf(0, it - 1) } <= 0) {
            // Terminate short-lived :probe_b2 only when no client is bound and no newer bind generation occurred
            Thread {
                runCatching { Thread.sleep(150) }
                if (activeBinds.get() <= 0 && bindGeneration.get() == genAtUnbind) {
                    Process.killProcess(Process.myPid())
                }
            }.start()
        }
        return false
    }

    companion object {
        private val activeBinds = AtomicInteger(0)
        private val bindGeneration = AtomicInteger(0)
    }
}

object Batch2IsolatedRunner {

    fun run(
        context: Context,
        mainMountinfoLines: Int,
        mainRoMountLines: Int,
        mainRoMountHash: String = "",
        mainRoScopeJson: String = "{}",
        runB2: Boolean = true,
        runD1D2: Boolean = true,
    ): List<HoneyBadgerFinding> {
        val findings = mutableListOf<HoneyBadgerFinding>()
        if (runB2) {
            findings += runB2Probe(context)
        }
        if (runD1D2) {
            findings += runAppZygoteAndIsolatedProbes(
                context, mainMountinfoLines, mainRoMountLines, mainRoMountHash, mainRoScopeJson,
            )
        }
        return findings
    }

    private fun runB2Probe(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val binderRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                // Never transact on the Main thread! Hand the IBinder off to the caller's background worker.
                binderRef.set(service)
                latch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }

            override fun onBindingDied(name: ComponentName?) {
                latch.countDown()
            }

            override fun onNullBinding(name: ComponentName?) {
                latch.countDown()
            }
        }

        val bound = runCatching {
            appCtx.bindService(
                Intent(appCtx, ProbeB2Service::class.java),
                conn,
                Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT,
            )
        }.getOrDefault(false)

        var raw: String? = null
        try {
            if (bound && latch.await(5, TimeUnit.SECONDS)) {
                val service = binderRef.get()
                if (service != null) {
                    val data = Parcel.obtain()
                    val reply = Parcel.obtain()
                    try {
                        service.transact(TX_RUN_PROBE, data, reply, 0)
                        reply.readException()
                        raw = reply.readString()
                    } catch (t: Throwable) {
                        raw = JSONObject().put("error", t.message ?: t.javaClass.simpleName).toString()
                    } finally {
                        data.recycle()
                        reply.recycle()
                    }
                }
            }
        } finally {
            runCatching { appCtx.unbindService(conn) }
        }
        val durUs = (System.nanoTime() - t0) / 1000L
        if (raw.isNullOrEmpty()) {
            return HoneyBadgerFinding(
                id = "zygisk_linker_lifo",
                domain = "zygisk_mem",
                title = "隔离进程链接器槽位分配与匿名页校验",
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
                title = "隔离进程链接器槽位分配与匿名页校验",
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
                title = "隔离进程链接器槽位分配与匿名页校验",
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
                title = "隔离进程链接器槽位分配与匿名页校验",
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

    private fun unavailableIsolatedFindings(reason: String, evidence: String, durUs: Long = 0L): List<HoneyBadgerFinding> = listOf(
        HoneyBadgerFinding(
            id = "zn_lsp_sepolicy_oracle",
            domain = "zygisk_mem",
            title = "全局 SELinux 策略类型与越权规则审计",
            tier = 1,
            score = 0,
            verdict = "UNAVAILABLE",
            summary = reason,
            evidence = evidence,
            code = "B9",
            phase = 5,
            isolation = "isolated_svc",
            durationUs = durUs,
        ),
        HoneyBadgerFinding(
            id = "ksu_appzygote_selinux",
            domain = "ksu_abi",
            title = "隔离孵化器安全策略与状态页一致性",
            tier = 1,
            score = 0,
            verdict = "UNAVAILABLE",
            summary = reason,
            evidence = evidence,
            code = "D1",
            phase = 5,
            isolation = "isolated_svc",
            durationUs = durUs,
        ),
        HoneyBadgerFinding(
            id = "ksu_cross_process_diff",
            domain = "ksu_vfs",
            title = "多进程只读挂载与目录视野差分异常",
            tier = 1,
            score = 0,
            verdict = "UNAVAILABLE",
            summary = reason,
            evidence = evidence,
            code = "D2",
            phase = 5,
            isolation = "isolated_svc",
            durationUs = durUs,
        ),
        HoneyBadgerFinding(
            id = "tosya_kernel_hiding",
            domain = "ksu_abi",
            title = "隔离视角配置镜像与活体进程一致性",
            tier = 1,
            score = 0,
            verdict = "UNAVAILABLE",
            summary = reason,
            evidence = evidence,
            code = "B13",
            phase = 5,
            isolation = "isolated_svc",
            durationUs = durUs,
        ),
    )

    private fun runAppZygoteAndIsolatedProbes(
        context: Context,
        mainMountinfoLines: Int,
        mainRoMountLines: Int,
        mainRoMountHash: String,
        mainRoScopeJson: String,
    ): List<HoneyBadgerFinding> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return unavailableIsolatedFindings("API < 29 不支持 AppZygote", "SDK_INT=${Build.VERSION.SDK_INT}")
        }

        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val binderRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)

        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                // Never transact on the Main thread! Hand the IBinder off to the caller's background worker.
                binderRef.set(service)
                latch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }

            override fun onBindingDied(name: ComponentName?) {
                latch.countDown()
            }

            override fun onNullBinding(name: ComponentName?) {
                latch.countDown()
            }
        }

        val bound = runCatching {
            appCtx.bindService(
                Intent(appCtx, ProbeIsolatedService::class.java),
                conn,
                Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT,
            )
        }.getOrDefault(false)

        var azRaw: String? = null
        var isoRaw: String? = null
        try {
            if (bound && latch.await(5, TimeUnit.SECONDS)) {
                val service = binderRef.get()
                if (service != null) {
                    val data = Parcel.obtain()
                    val reply = Parcel.obtain()
                    try {
                        service.transact(TX_RUN_PROBE, data, reply, 0)
                        reply.readException()
                        azRaw = reply.readString()
                        isoRaw = reply.readString()
                    } catch (t: Throwable) {
                        azRaw = JSONObject().put("error", t.message ?: t.javaClass.simpleName).toString()
                    } finally {
                        data.recycle()
                        reply.recycle()
                    }
                }
            }
        } finally {
            runCatching { appCtx.unbindService(conn) }
        }
        val durUs = (System.nanoTime() - t0) / 1000L

        if (azRaw.isNullOrEmpty() && isoRaw.isNullOrEmpty()) {
            return unavailableIsolatedFindings("AppZygote 隔离服务绑定超时或不可用", "bound=$bound", durUs)
        }

        val az = runCatching { JSONObject(azRaw ?: "{}") }.getOrElse { JSONObject() }
        val iso = runCatching { JSONObject(isoRaw ?: "{}") }.getOrElse { JSONObject() }

        // Evaluate D1 (AppZygote selinuxfs compute_av + J2 5D cross-check + fake_status deep ABI)
        fun parseHex(s: String): Long = s.removePrefix("0x").toLongOrNull(16) ?: 0L
        val ctxOracle = az.optJSONObject("ctxOracle")
        val edges = az.optJSONObject("edges")
        val accSu = az.optJSONObject("accSu")
        val accKsu = az.optJSONObject("accKsu")
        val accMag = az.optJSONObject("accMagisk")
        val accBase = az.optJSONObject("accBase")

        val ctxCtrlOk = (ctxOracle?.optInt("posRc", -1) ?: -1) > 0 && (ctxOracle?.optInt("negRc", 0) ?: 0) < 0
        val ctxKsuRc = ctxOracle?.optInt("ksuRc", -1) ?: -1
        val ctxKsuFileRc = ctxOracle?.optInt("ksuFileRc", -1) ?: -1
        val ctxAdbrootRc = ctxOracle?.optInt("adbrootRc", -1) ?: -1
        val ctxMagRc = ctxOracle?.optInt("magiskRc", -1) ?: -1
        val ctxMagFileRc = ctxOracle?.optInt("magiskFileRc", -1) ?: -1
        val ctxUnshareLockRc = ctxOracle?.optInt("unshareLockRc", -1) ?: -1
        val ctxLsposedFileRc = ctxOracle?.optInt("lsposedFileRc", -1) ?: -1

        val suAllow = parseHex(accSu?.optString("allow", "0x0") ?: "0x0")
        val suFlags = accSu?.optInt("flags", 0) ?: 0
        val ksuRc = accKsu?.optInt("rc", -1) ?: -1
        val ksuAllow = parseHex(accKsu?.optString("allow", "0x0") ?: "0x0")
        val ksuFlags = accKsu?.optInt("flags", 0) ?: 0
        val magRc = accMag?.optInt("rc", -1) ?: -1
        val magAllow = parseHex(accMag?.optString("allow", "0x0") ?: "0x0")
        val magFlags = accMag?.optInt("flags", 0) ?: 0
        val baseAllow = parseHex(accBase?.optString("allow", "0x0") ?: "0x0")
        val avdSeqno = accBase?.optLong("seq", 0L) ?: 0L

        val enfFileErr = az.optInt("enfFileErr", -1)
        val enfFileVal = az.optInt("enfFileVal", -1)
        val stOpenErr = az.optInt("statusOpenErr", 13)
        val fstatMis = az.optInt("fstatMismatch", 0)
        val fdlinkMis = az.optInt("fdlinkMismatch", 0)
        val stMagicOk = az.optInt("stMagicOk", -1)
        val stSize = az.optLong("stSize", -1L)
        val stPreadOk = az.optInt("stPreadOk", -1)
        val rdOk = az.optInt("rdOk", 0)
        val rdSeq = az.optLong("rdSeq", 0L)
        val rdEnf = az.optLong("rdEnf", 1L)
        val rdPl = az.optLong("rdPl", 0L)
        val mmOk = az.optInt("mmOk", 0)
        val mmSeq = az.optLong("mmSeq", 0L)
        val mmEnf = az.optLong("mmEnf", 1L)
        val mmPl = az.optLong("mmPl", 0L)
        val mmOffErr = az.optInt("mmOffErr", 0)
        val mm2PgErr = az.optInt("mm2PgErr", 0)
        val mmRwErr = az.optInt("mmRwErr", 13)
        val mprotErr = az.optInt("mprotErr", 0)
        val vmFlagsOk = az.optInt("vmFlagsOk", -1)
        val unhookedSeOpenMask = az.optInt("unhookedSeOpenMask", 0)
        val unhookedSeHits = az.optInt("unhookedSeHits", 0)
        val unhookedSeEv = az.optString("unhookedSeEv", "")
        val sidtabEntries = az.optInt("sidtabEntries", -1)
        val nlSelinuxBindOk = az.optInt("nlSelinuxBindOk", 0)

        val d1Hits = mutableListOf<String>()
        if ((suFlags and 1) != 0 || suAllow == 0xffffffffL || (baseAllow > 0L && suAllow > baseAllow && suAllow >= 0xffffL)) {
            d1Hits += "u:r:su:s0 granted privileged/permissive policy (allow=0x${suAllow.toString(16)} flags=$suFlags vs base=0x${baseAllow.toString(16)})"
        }
        if (ksuRc > 0 || (ksuFlags and 1) != 0 || ksuAllow > 0L || (ctxCtrlOk && (ctxKsuRc > 0 || ctxKsuFileRc > 0))) {
            d1Hits += "non-stock privileged SELinux type active (accRc=$ksuRc ctxKsu=$ctxKsuRc ctxKsuFile=$ctxKsuFileRc)"
        }
        if (magRc > 0 || (magFlags and 1) != 0 || magAllow > 0L || (ctxCtrlOk && (ctxMagRc > 0 || ctxMagFileRc > 0))) {
            d1Hits += "injected Magisk sepolicy type active (accRc=$magRc ctxMag=$ctxMagRc ctxMagFile=$ctxMagFileRc)"
        }
        if (ctxCtrlOk && ctxAdbrootRc > 0) {
            d1Hits += "injected u:r:adbroot:s0 active in kernel sepolicy"
        }
        if (unhookedSeHits > 0) {
            d1Hits += if (unhookedSeEv.isNotEmpty()) unhookedSeEv else "secondary selinuxfs endpoint resolved privileged domain (hits=$unhookedSeHits)"
        }
        if (enfFileErr == 0 && enfFileVal == 0) {
            d1Hits += "AppZygote /sys/fs/selinux/enforce == 0 (SELinux Permissive!)"
        }
        if (stOpenErr == 0) {
            if (fstatMis > 0 || fdlinkMis > 0) {
                d1Hits += "status fd wrapped (fstatMis=$fstatMis fdlinkMis=$fdlinkMis fdlink=${az.optString("fdlink")})"
            }
            if (stMagicOk == 0) {
                d1Hits += "status fstatfs != SELINUX_MAGIC (0xf97cff8c) — memfd/tmpfs substitution!"
            }
            if (stSize > 0L) {
                d1Hits += "status fstat.st_size=$stSize != 0 (non-native selinuxfs node!)"
            }
            if (stPreadOk == 0) {
                d1Hits += "status pread64(offset=4) failed or ignored *ppos (fake_status read hook!)"
            }
            if (rdOk == 1 && mmOk == 1 && (rdSeq != mmSeq || rdPl != mmPl || rdEnf != mmEnf)) {
                d1Hits += "status read(seq=$rdSeq,enf=$rdEnf,pl=$rdPl) != mmap(seq=$mmSeq,enf=$mmEnf,pl=$mmPl)"
            }
            if (enfFileErr == 0 && enfFileVal >= 0 && ((rdOk == 1 && rdEnf != enfFileVal.toLong()) || (mmOk == 1 && mmEnf != enfFileVal.toLong()))) {
                d1Hits += "enforce($enfFileVal) contradicts status.enforcing(rd=$rdEnf,mm=$mmEnf) (selinux_hide split!)"
            }
            if (avdSeqno > 0L && rdOk == 1 && rdPl > 0L && avdSeqno != rdPl) {
                d1Hits += "J2 avd.seqno($avdSeqno) != status.policyload($rdPl) (selinux_hide fake_status split!)"
            }
            if (avdSeqno > 0L && mmOk == 1 && mmPl > 0L && avdSeqno != mmPl) {
                d1Hits += "J2 avd.seqno($avdSeqno) != mmap.policyload($mmPl) (selinux_hide fake_status split!)"
            }
            if (avdSeqno >= 4L && ((rdOk == 1 && rdPl == 0L) || (mmOk == 1 && mmPl == 0L))) {
                d1Hits += "silent kernel policydb reload desync: avd.seqno=$avdSeqno while status.policyload(rd=$rdPl,mm=$mmPl)==0"
            }
            if (mmOk == 1 && mmOffErr != 5) {
                d1Hits += "status mmap(offset=pg) err=$mmOffErr != native EIO(5) (fake_status!)"
            }
            if (mmOk == 1 && mm2PgErr != 5) {
                d1Hits += "status mmap(len=2*pg) err=$mm2PgErr != native EIO(5) (fake_status!)"
            }
            if (mmOk == 1 && mmRwErr == 0) {
                d1Hits += "status mmap(PROT_READ|PROT_WRITE) succeeded (fake_status!)"
            }
            if (mmOk == 1 && vmFlagsOk == 0) {
                d1Hits += "status smaps VmFlags='${az.optString("vmFlags")}' deviates from native io/pf/de/dd/!mw"
            }
            if (mmOk == 1 && mprotErr == 0) {
                d1Hits += "status mprotect(RW) succeeded (missing !VM_MAYWRITE)"
            }
        }

        val maxPl = maxOf(rdPl, mmPl, avdSeqno)
        val azPlSusp = (stOpenErr == 0 && maxPl > 2L)
        val d1Ev = "az_uid=${az.optInt("uid")} ctx=${az.optString("selinuxCtx")} " +
            "av(su=0x${suAllow.toString(16)}/f$suFlags,ksu=rc$ksuRc,mag=rc$magRc,seq=$avdSeqno) " +
            "enf=$enfFileVal status(open=$stOpenErr rd=$rdOk[$rdSeq/$rdPl] mm=$mmOk[$mmSeq/$mmPl] " +
            "magic=$stMagicOk sz=$stSize pread=$stPreadOk off=$mmOffErr 2pg=$mm2PgErr rw=$mmRwErr mprot=$mprotErr) " +
            "seEp=$unhookedSeOpenMask/$unhookedSeHits sidtab=$sidtabEntries nl=$nlSelinuxBindOk"

        val d1Finding = when {
            d1Hits.isNotEmpty() -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "隔离孵化器安全策略与状态页一致性",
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
                title = "隔离孵化器安全策略与状态页一致性",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = "AppZygote 观测到 SELinux 运行期策略重载次数异常 (policyload=$maxPl)",
                evidence = d1Ev,
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )

            az.has("error") || (!ctxCtrlOk && stOpenErr != 0 && (accBase?.optInt("rc", -1) ?: -1) <= 0) -> HoneyBadgerFinding(
                id = "ksu_appzygote_selinux",
                domain = "ksu_abi",
                title = "隔离孵化器安全策略与状态页一致性",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = if (az.has("error")) "AppZygote 探针受限: ${az.optString("error")}" else "AppZygote 无法访问 selinuxfs (openErr=$stOpenErr)",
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
                title = "隔离孵化器安全策略与状态页一致性",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "AppZygote SELinux 五维交叉、avd.seqno=$avdSeqno 与 status 深层 ABI 均正常",
                evidence = d1Ev,
                code = "D1",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = azRaw,
            )
        }

        // Evaluate B9 (ZN-1 + LSP-B2: AppZygote Dynamic SEPolicy & AOSP CTS neverallow Oracle)
        val ssExecmem = edges?.optInt("ssExecmem", 0) ?: 0
        val zygExecmem = edges?.optInt("zygExecmem", 0) ?: 0
        val zygChroot = edges?.optInt("zygChroot", 0) ?: 0
        val zygNsfsOr = edges?.optInt("zygNsfsOr", 0) ?: 0
        val ssApkExec = edges?.optInt("ssApkExec", 0) ?: 0
        val artdNosuid = edges?.optInt("artdNosuid", 0) ?: 0
        val instNosuid = edges?.optInt("instNosuid", 0) ?: 0

        val b9Hits = mutableListOf<String>()
        if (ctxCtrlOk && ctxUnshareLockRc > 0) {
            b9Hits += "ZN-1 exclusive SELinux type u:object_r:unshare_lock_file:s0 present in policydb!"
        }
        if (ctxCtrlOk && ctxLsposedFileRc > 0) {
            b9Hits += "non-stock SELinux file type u:object_r:lsposed_file:s0 present in policydb!"
        }
        if (ssApkExec == 1) {
            b9Hits += "LSP-B2 CTS neverallow violation: system_server -> apk_data_file:file execute allowed!"
        }
        if (ssExecmem == 1) {
            b9Hits += "ZN-1/LSP-B2 CTS neverallow violation: system_server -> self:process execmem allowed!"
        }
        // NOTE: Stock AOSP zygote.te legitimately allows `zygote self:process execmem` for ART JIT;
        // NEVER flag zygExecmem alone (confirmed zygExecmem=1 on clean unrooted Redmi K80 Ultra Android 17)!
        if (zygChroot == 1 && zygNsfsOr == 1) {
            b9Hits += "ZN-1 cleanns policy pair: zygote granted capability:sys_chroot + nsfs:file {open,read}!"
        }

        val b9Raw = JSONObject().apply {
            put("ctxCtrlOk", ctxCtrlOk)
            put("unshareLockRc", ctxUnshareLockRc)
            put("lsposedFileRc", ctxLsposedFileRc)
            put("ssExecmem", ssExecmem)
            put("zygExecmem", zygExecmem)
            put("zygChroot", zygChroot)
            put("zygNsfsOr", zygNsfsOr)
            put("ssApkExec", ssApkExec)
            put("artdNosuid", artdNosuid)
            put("instNosuid", instNosuid)
            if (az.has("cls")) put("cls", az.optJSONObject("cls"))
        }.toString()

        val b9Ev = "ctrl=$ctxCtrlOk ctx(unshare=$ctxUnshareLockRc,lsp=$ctxLsposedFileRc) " +
            "edges(ssExec=$ssExecmem,zygExec=$zygExecmem,zygChroot=$zygChroot,zygNsfs=$zygNsfsOr," +
            "ssApkExec=$ssApkExec,artdNosuid=$artdNosuid,instNosuid=$instNosuid)"

        val b9Finding = when {
            b9Hits.isNotEmpty() -> HoneyBadgerFinding(
                id = "zn_lsp_sepolicy_oracle",
                domain = "zygisk_mem",
                title = "全局 SELinux 策略类型与越权规则审计",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = b9Hits.first(),
                evidence = "${b9Hits.joinToString("; ")} | $b9Ev",
                code = "B9",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b9Raw,
            )

            az.has("error") || (!ctxCtrlOk && (accBase?.optInt("rc", -1) ?: -1) <= 0) -> HoneyBadgerFinding(
                id = "zn_lsp_sepolicy_oracle",
                domain = "zygisk_mem",
                title = "全局 SELinux 策略类型与越权规则审计",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AppZygote 无法访问 selinuxfs，跳过全局 SEPolicy 预言机",
                evidence = b9Ev,
                code = "B9",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b9Raw,
            )

            else -> HoneyBadgerFinding(
                id = "zn_lsp_sepolicy_oracle",
                domain = "zygisk_mem",
                title = "全局 SELinux 策略类型与越权规则审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "内核全局策略表无 unshare_lock_file / lsposed_file 及 CTS neverallow 越权边",
                evidence = b9Ev,
                code = "B9",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b9Raw,
            )
        }

        // Evaluate B13 (TSY-T1 Isolated Profile<->Data split + TSY-T2 AppZygote cgroup.events populated=1 <-> getpriority selective split)
        val cgSplit = az.optJSONObject("cgPrioSplit")
        val azCgAvail = cgSplit?.optBoolean("avail", false) ?: false
        val azCgBase = cgSplit?.optString("base", "") ?: ""
        val azCgSelfErr = cgSplit?.optInt("selfErr", 0) ?: 0
        val azCgActiveOther = cgSplit?.optInt("activeOther", 0) ?: 0
        val azCgPrioVisOther = cgSplit?.optInt("prioVisibleOther", 0) ?: 0
        val azCgSplitHits = cgSplit?.optInt("splitHits", 0) ?: 0
        val azCgSelective = cgSplit?.optBoolean("selective", false) ?: false
        val azCgGlobalBlanket = cgSplit?.optBoolean("globalBlanket", false) ?: false
        val azCgSplitList = cgSplit?.optString("splitList", "") ?: ""

        val profSplit = iso.optJSONObject("profileSplit")
        val isoProfAvail = profSplit?.optBoolean("avail", false) ?: false
        val isoProfTmpfs = profSplit?.optInt("curTmpfs", 0) ?: 0
        val isoProfChecked = profSplit?.optInt("checked", 0) ?: 0
        val isoProfPresent = profSplit?.optInt("profilePresent", 0) ?: 0
        val isoProfHits = profSplit?.optInt("splitHits", 0) ?: 0
        val isoProfPrioHidden = profSplit?.optInt("prioHiddenHits", 0) ?: 0
        val isoProfList = profSplit?.optString("hits", "") ?: ""

        val b13Anoms = mutableListOf<String>()
        if (isoProfHits > 0) {
            b13Anoms += "Profile↔Data mirror split: $isoProfHits pkg(s) exist in profiles/{cur,ref} yet -ENOENT in /data/user{,_de} ($isoProfList)"
        }
        // Strictly distinguish selective per-UID hiding (prioVisibleOther > 0) from blanket hiding (prioVisibleOther == 0, handled by B6)!
        if (azCgSelective) {
            b13Anoms += "Selective cgroup.events(populated=1)/getpriority split: $azCgSplitHits/$azCgActiveOther live UID(s) [$azCgSplitList] hidden while $azCgPrioVisOther sibling UID(s) remain visible"
        }

        val b13Raw = JSONObject().apply {
            if (profSplit != null) put("profileSplit", profSplit)
            if (cgSplit != null) put("cgPrioSplit", cgSplit)
        }.toString()

        val b13Ev = "TSY-T1(avail=$isoProfAvail,tmpfs=$isoProfTmpfs,present=$isoProfPresent/$isoProfChecked,hits=$isoProfHits,prioHid=$isoProfPrioHidden" +
            (if (isoProfList.isNotEmpty()) ",pkgs=[$isoProfList]" else "") + ") | " +
            "TSY-T2(avail=$azCgAvail,base=$azCgBase,selfErr=$azCgSelfErr,liveOther=$azCgActiveOther,prioVis=$azCgPrioVisOther,hits=$azCgSplitHits,sel=$azCgSelective,blanket=$azCgGlobalBlanket" +
            (if (azCgSplitList.isNotEmpty()) ",uids=[$azCgSplitList]" else "") + ")"

        val b13Finding = when {
            b13Anoms.isNotEmpty() -> HoneyBadgerFinding(
                id = "tosya_kernel_hiding",
                domain = "ksu_abi",
                title = "隔离视角配置镜像与活体进程一致性",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = b13Anoms.joinToString(" | "),
                evidence = b13Ev,
                code = "B13",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b13Raw,
            )

            !isoProfAvail && !azCgAvail -> HoneyBadgerFinding(
                id = "tosya_kernel_hiding",
                domain = "ksu_abi",
                title = "隔离视角配置镜像与活体进程一致性",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "隔离沙盒 Profile(tmpfs=$isoProfTmpfs) 与 AppZygote cgroup.events(errno=$azCgSelfErr) 均受限，跳过隔离视角一致性校验",
                evidence = b13Ev,
                code = "B13",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b13Raw,
            )

            azCgGlobalBlanket -> HoneyBadgerFinding(
                id = "tosya_kernel_hiding",
                domain = "ksu_abi",
                title = "隔离视角配置镜像与活体进程一致性",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "未见选择性单应用隐藏（检测到全局同级 UID 优先级阻断 $azCgSplitHits/$azCgActiveOther，已由 B6 负责检出）",
                evidence = b13Ev,
                code = "B13",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b13Raw,
            )

            else -> HoneyBadgerFinding(
                id = "tosya_kernel_hiding",
                domain = "ksu_abi",
                title = "隔离视角配置镜像与活体进程一致性",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "Profile↔Data 镜像 ($isoProfPresent 包) 与 AppZygote cgroup.events(populated=1)↔getpriority ($azCgActiveOther 活体 UID) 均一致",
                evidence = b13Ev,
                code = "B13",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = b13Raw,
            )
        }

        // Evaluate D2 (J4 + KSM-T6: Tri-process 10xxx <-> 90xxx app_zygote <-> 99xxx isolated_app closed loop)
        val azRoLines = az.optInt("roMountLines", -1)
        val azRoHash = az.optString("roMountHash", "")
        val azErofsAnom = az.optInt("erofsAnom", 0)
        val azRenameAnom = az.optInt("renameAnom", 0)
        val isoRoLines = iso.optInt("roMountLines", -1)
        val isoRoHash = iso.optString("roMountHash", "")
        val isoErofsAnom = iso.optInt("erofsAnom", 0)
        val isoRenameAnom = iso.optInt("renameAnom", 0)
        val azDbg = az.optInt("nonStdDebugfs", 0)
        val isoDbg = iso.optInt("nonStdDebugfs", 0)

        // KSM-T6: Cross-process RO dir/file fingerprint diff (strictly excluding -EACCES!)
        val mainRoScope = runCatching { JSONObject(mainRoScopeJson) }.getOrElse { JSONObject() }
        val azRoScope = az.optJSONObject("roScope")
        val isoRoScope = iso.optJSONObject("roScope")

        val d2Anoms = mutableListOf<String>()
        val mainHashOk = mainRoMountHash.isNotEmpty() && mainRoMountHash != "0x00000000"
        if (mainHashOk && azRoHash.isNotEmpty() && mainRoMountHash != azRoHash) {
            d2Anoms += "J4 RO mount hash split: main_app($mainRoMountHash,$mainRoMountLines) != app_zygote($azRoHash,$azRoLines)"
        }
        if (azRoHash.isNotEmpty() && isoRoHash.isNotEmpty() && azRoHash != isoRoHash) {
            d2Anoms += "RO mount hash split: app_zygote($azRoHash,$azRoLines) != isolated_app($isoRoHash,$isoRoLines)"
        }
        if (azErofsAnom > 0) {
            d2Anoms += "app_zygote (uid=${az.optInt("uid")}) exposed $azErofsAnom EROFS statx anomaly(ies)"
        }
        if (azRenameAnom > 0) {
            d2Anoms += "app_zygote (uid=${az.optInt("uid")}) exposed $azRenameAnom renameat2 -EXDEV anomaly(ies)"
        }
        if (isoErofsAnom > 0) {
            d2Anoms += "isolated_app (uid=${iso.optInt("uid")}) exposed $isoErofsAnom EROFS statx anomaly(ies)"
        }
        if (isoRenameAnom > 0) {
            d2Anoms += "isolated_app (uid=${iso.optInt("uid")}) exposed $isoRenameAnom renameat2 -EXDEV anomaly(ies)"
        }

        var roScopeDiffHits = 0
        var soterExactScopeSplit = false
        var soterGenericAppDirSplit = false
        fun recordSoterScopePath(p: String) {
            when {
                p.contains("SoterService", ignoreCase = true) || p.contains("soterserver", ignoreCase = true) -> {
                    soterExactScopeSplit = true
                }
                p == "/system_ext/app" || p == "/product/app" -> {
                    soterGenericAppDirSplit = true
                }
            }
        }

        fun diffRoScopes(lblA: String, a: JSONObject?, lblB: String, b: JSONObject?) {
            if (a == null || b == null) return
            val da = a.optJSONArray("dirs")
            val db = b.optJSONArray("dirs")
            if (da != null && db != null && da.length() == db.length()) {
                for (i in 0 until da.length()) {
                    val oa = da.optJSONObject(i) ?: continue
                    val ob = db.optJSONObject(i) ?: continue
                    val accA = oa.optInt("acc", 0)
                    val accB = ob.optInt("acc", 0)
                    if (accA == 0 || accB == 0) continue // Strictly skip -EACCES / declared mountpoints!
                    val p = oa.optString("p")
                    if (accA != accB) {
                        roScopeDiffHits++
                        recordSoterScopePath(p)
                        d2Anoms += "KSM-T6 $lblA vs $lblB dir $p existence split (acc=$accA/$accB)"
                    } else if (accA == 1 && oa.optInt("trunc", 0) == 0 && ob.optInt("trunc", 0) == 0) {
                        val cntA = oa.optInt("cnt", 0)
                        val cntB = ob.optInt("cnt", 0)
                        val hA = oa.optString("h")
                        val hB = ob.optString("h")
                        if (cntA != cntB || hA != hB) {
                            roScopeDiffHits++
                            recordSoterScopePath(p)
                            d2Anoms += "KSM-T6 $lblA vs $lblB dir $p view split (cnt=$cntA/$cntB h=$hA/$hB)"
                        }
                    }
                }
            }
            val fa = a.optJSONArray("files")
            val fb = b.optJSONArray("files")
            if (fa != null && fb != null && fa.length() == fb.length()) {
                for (i in 0 until fa.length()) {
                    val oa = fa.optJSONObject(i) ?: continue
                    val ob = fb.optJSONObject(i) ?: continue
                    val accA = oa.optInt("acc", 0)
                    val accB = ob.optInt("acc", 0)
                    if (accA == 0 || accB == 0) continue // Strictly skip -EACCES!
                    val p = oa.optString("p")
                    if (accA != accB) {
                        roScopeDiffHits++
                        recordSoterScopePath(p)
                        d2Anoms += "KSM-T6 $lblA vs $lblB file $p existence split (acc=$accA/$accB)"
                    } else if (accA == 1) {
                        val szA = oa.optLong("sz", 0L)
                        val szB = ob.optLong("sz", 0L)
                        val inoA = oa.optLong("ino", 0L)
                        val inoB = ob.optLong("ino", 0L)
                        val cokA = oa.optInt("cok", 0)
                        val cokB = ob.optInt("cok", 0)
                        val chA = oa.optString("ch")
                        val chB = ob.optString("ch")
                        if (szA != szB || inoA != inoB || (cokA == 1 && cokB == 1 && chA != chB)) {
                            roScopeDiffHits++
                            recordSoterScopePath(p)
                            d2Anoms += "KSM-T6 $lblA vs $lblB file $p split (sz=$szA/$szB ino=$inoA/$inoB ch=$chA/$chB)"
                        }
                    }
                }
            }
        }
        diffRoScopes("main", mainRoScope, "az", azRoScope)
        diffRoScopes("main", mainRoScope, "iso", isoRoScope)
        diffRoScopes("az", azRoScope, "iso", isoRoScope)

        val combinedD2Raw = JSONObject().apply {
            put("mainMountinfoLines", mainMountinfoLines)
            put("mainRoMountLines", mainRoMountLines)
            put("mainRoMountHash", mainRoMountHash)
            put("mainRoScope", mainRoScope)
            put("roScopeDiffHits", roScopeDiffHits)
            put("soterExactScopeSplit", soterExactScopeSplit)
            put("soterGenericAppDirSplit", soterGenericAppDirSplit)
            put("soterScopeSplit", soterExactScopeSplit || soterGenericAppDirSplit)
            put("appZygote", az)
            put("isolatedApp", iso)
        }.toString()

        val d2Ev = "main(mi=$mainMountinfoLines,ro=$mainRoMountLines,hash=$mainRoMountHash) | " +
            "az(uid=${az.optInt("uid")},mi=${az.optInt("mountinfoLines")},ro=$azRoLines,hash=$azRoHash,dbg=$azDbg,erofs=$azErofsAnom,ren=$azRenameAnom,cg=${if (azCgAvail) "$azCgActiveOther/$azCgSplitHits(vis=$azCgPrioVisOther)" else "n/a(e=$azCgSelfErr)"}) | " +
            "iso(uid=${iso.optInt("uid")},mi=${iso.optInt("mountinfoLines")},ro=$isoRoLines,hash=$isoRoHash,dbg=$isoDbg,erofs=$isoErofsAnom,ren=$isoRenameAnom) | roScopeDiff=$roScopeDiffHits" +
            (if (azCgSelective && azCgSplitList.isNotEmpty()) " | cgSplit=[$azCgSplitList]" else "") +
            (if (d2Anoms.isNotEmpty()) " | ${d2Anoms.joinToString("; ")}" else "")

        val d2Finding = when {
            d2Anoms.isNotEmpty() -> HoneyBadgerFinding(
                id = "ksu_cross_process_diff",
                domain = "ksu_vfs",
                title = "多进程只读挂载与目录视野差分异常",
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

            az.has("error") || iso.has("error") || (azRoHash.isEmpty() && isoRoHash.isEmpty()) -> HoneyBadgerFinding(
                id = "ksu_cross_process_diff",
                domain = "ksu_vfs",
                title = "多进程只读挂载与目录视野差分异常",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "AppZygote 或 Isolated 视图不可用，跳过三进程视角差分",
                evidence = d2Ev,
                code = "D2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = combinedD2Raw,
            )

            else -> HoneyBadgerFinding(
                id = "ksu_cross_process_diff",
                domain = "ksu_vfs",
                title = "多进程只读挂载与目录视野差分异常",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "主进程 (10xxx)、AppZygote (90xxx) 与 Isolated (99xxx) 三进程只读分区挂载视图与 EROFS/renameat2 完全一致",
                evidence = d2Ev,
                code = "D2",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = combinedD2Raw,
            )
        }

        return listOf(b9Finding, b13Finding, d1Finding, d2Finding)
    }
}
