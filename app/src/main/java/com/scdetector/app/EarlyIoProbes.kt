package com.scdetector.app

import android.app.AppComponentFactory
import android.app.Application
import android.app.Service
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
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

private const val TX_GET_EARLY_IO = IBinder.FIRST_CALL_TRANSACTION + 1

object EarlyIoBridge {
    @Volatile
    private var loaded: Boolean = false

    fun captureEarly() {
        if (loaded) return
        synchronized(this) {
            if (!loaded) {
                runCatching { System.loadLibrary("hb_io_early") }
                loaded = true
            }
        }
    }

    external fun nativeGetEarlyIoJson(): String

    external fun nativeRunBinderIoctlSelfCheck(): String
}

/**
 * Captures task_io_accounting at the EARLIEST possible framework callback
 * (instantiateClassLoader / instantiateApplication, BEFORE ContentProvider.onCreate,
 * Application.onCreate, Resources, or Service.onCreate) strictly for :probe_io_norm
 * and :probe_io_iso processes.
 */
class HbAppComponentFactory : AppComponentFactory() {
    private fun maybeCaptureEarlyIo() {
        val procName = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Application.getProcessName()
            } else {
                null
            }
        }.getOrNull().orEmpty().ifEmpty {
            runCatching { File("/proc/self/cmdline").readText().substringBefore('\u0000') }.getOrDefault("")
        }
        if (procName.contains(":io_n_") || procName.contains(":io_i")) {
            EarlyIoBridge.captureEarly()
        }
    }

    override fun instantiateClassLoader(cl: ClassLoader, aInfo: ApplicationInfo): ClassLoader {
        maybeCaptureEarlyIo()
        return super.instantiateClassLoader(cl, aInfo)
    }

    override fun instantiateApplication(cl: ClassLoader, className: String): Application {
        maybeCaptureEarlyIo()
        return super.instantiateApplication(cl, className)
    }
}

abstract class BaseEarlyIoService : Service() {

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == TX_GET_EARLY_IO && reply != null) {
                EarlyIoBridge.captureEarly()
                val json = runCatching { EarlyIoBridge.nativeGetEarlyIoJson() }
                    .getOrElse { e -> JSONObject().put("error", e.message ?: e.javaClass.simpleName).toString() }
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

/** Bare minimal non-UI normal process (46-char processName matched to IoI) forked from Main Zygote. */
class IoN : BaseEarlyIoService()

/** Bare minimal Main-Zygote isolatedProcess (46-char processName matched to IoN, useAppZygote=false). */
class IoI : BaseEarlyIoService()

/**
 * [B15] Early Process I/O Accounting & Channel Audit (Schemes A + B + C + D baseline collector).
 *  - Scheme A: AppComponentFactory earliest main-thread /proc/self/task/<pid>/io & non-storage IPC deltas
 *  - Scheme B: Exact kernel signal->ioac dead-thread ghost I/O conservation law (whole - live_sum)
 *  - Scheme C: In-process pure-ioctl Binder zero-delta self-calibration (0% OEM startup coupling)
 *  - Scheme D: Auxiliary unerasable counters (voluntary_ctxt_switches, minflt, maxFd / fdHoles)
 */
object EarlyIoProbeRunner {

    private fun bindAndRead(context: Context, serviceCls: Class<out Service>): String? {
        val appCtx = context.applicationContext
        val binderRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                binderRef.set(service)
                latch.countDown()
            }
            override fun onServiceDisconnected(name: ComponentName?) = latch.countDown()
            override fun onBindingDied(name: ComponentName?) = latch.countDown()
            override fun onNullBinding(name: ComponentName?) = latch.countDown()
        }

        val bound = runCatching {
            appCtx.bindService(
                Intent(appCtx, serviceCls),
                conn,
                Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT,
            )
        }.getOrDefault(false)

        var raw: String? = null
        try {
            if (bound && latch.await(5, TimeUnit.SECONDS)) {
                val svc = binderRef.get()
                if (svc != null) {
                    val data = Parcel.obtain()
                    val reply = Parcel.obtain()
                    try {
                        svc.transact(TX_GET_EARLY_IO, data, reply, 0)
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
        return raw
    }

    private data class PairSample(
        val norm: JSONObject,
        val iso: JSONObject,
        val normOk: Boolean,
        val isoOk: Boolean,
        val normPid: Int,
        val isoPid: Int,
        val normNameLen: Int,
        val isoNameLen: Int,
        val dSyscr: Long,
        val dSyscw: Long,
        val dIpcRchar: Long,
        val dIpcWchar: Long,
        val dWriteBytes: Long,
        val avgBytesPerExtraW: Double,
        val dVolCtx: Long,
        val dMinflt: Long,
        val normGhostSyscr: Long,
        val normGhostSyscw: Long,
        val isoGhostSyscr: Long,
        val isoGhostSyscw: Long,
        val shortWriteHandshakeHit: Boolean,
        val ghostThreadWriteHit: Boolean,
    )

    private fun collectPairSample(context: Context): PairSample {
        val normRaw = bindAndRead(context, IoN::class.java)
        val isoRaw = bindAndRead(context, IoI::class.java)
        val norm = runCatching { JSONObject(normRaw ?: "{}") }.getOrElse { JSONObject() }
        val iso = runCatching { JSONObject(isoRaw ?: "{}") }.getOrElse { JSONObject() }

        val normOk = norm.optBoolean("mainOk", false)
        val isoOk = iso.optBoolean("mainOk", false)
        val nm = norm.optJSONObject("main") ?: JSONObject()
        val im = iso.optJSONObject("main") ?: JSONObject()
        val ng = norm.optJSONObject("ghost") ?: JSONObject()
        val ig = iso.optJSONObject("ghost") ?: JSONObject()
        val na = norm.optJSONObject("aux") ?: JSONObject()
        val ia = iso.optJSONObject("aux") ?: JSONObject()

        val normNameLen = norm.optInt("procNameLen", 0)
        val isoNameLen = iso.optInt("procNameLen", 0)
        val dSyscr = nm.optLong("syscr") - im.optLong("syscr")
        val dSyscw = nm.optLong("syscw") - im.optLong("syscw")
        val dIpcRchar = nm.optLong("ipcRchar") - im.optLong("ipcRchar")
        val dIpcWchar = nm.optLong("ipcWchar") - im.optLong("ipcWchar")
        val dWriteBytes = nm.optLong("writeBytes") - im.optLong("writeBytes")
        val avgW = if (dSyscw > 0L) (dIpcWchar.toDouble() / dSyscw.toDouble()) else 0.0
        val dVolCtx = na.optLong("volCtx") - ia.optLong("volCtx")
        val dMinflt = na.optLong("minflt") - ia.optLong("minflt")

        val normGhostValid = ng.optBoolean("valid", false)
        val isoGhostValid = ig.optBoolean("valid", false)
        val normGhostR = ng.optLong("syscr")
        val normGhostW = ng.optLong("syscw")
        val isoGhostR = ig.optLong("syscr")
        val isoGhostW = ig.optLong("syscw")

        // Calibrated against clean stock PLC110 (dR=+2, dW=-1, dIpcW=-52B) vs PLK110 (dR=+8, dW=+5, dIpcW=+18B, avgW=3.6B/w):
        // Require equal-length process names (46/46), bidirectional extra I/O (dR>=5 & dW>=4),
        // non-storage IPC (dWriteBytes==0), and binary-protocol short-write density (avgW <= 28 B/write,
        // filtering out >=40-150 B/write OEM ASCII logd bursts!).
        val shortWriteHit = normOk && isoOk &&
            normNameLen > 0 && normNameLen == isoNameLen &&
            dSyscr >= 5L && dSyscw >= 4L &&
            dWriteBytes == 0L &&
            dIpcWchar in -128L..(dSyscw * 28L)

        // Scheme B: dead-thread ghost I/O conservation law (signal->ioac)
        val ghostWriteHit = normGhostValid && isoGhostValid &&
            normGhostW >= 2L && isoGhostW == 0L

        return PairSample(
            norm = norm,
            iso = iso,
            normOk = normOk,
            isoOk = isoOk,
            normPid = norm.optInt("pid", -1),
            isoPid = iso.optInt("pid", -1),
            normNameLen = normNameLen,
            isoNameLen = isoNameLen,
            dSyscr = dSyscr,
            dSyscw = dSyscw,
            dIpcRchar = dIpcRchar,
            dIpcWchar = dIpcWchar,
            dWriteBytes = dWriteBytes,
            avgBytesPerExtraW = avgW,
            dVolCtx = dVolCtx,
            dMinflt = dMinflt,
            normGhostSyscr = normGhostR,
            normGhostSyscw = normGhostW,
            isoGhostSyscr = isoGhostR,
            isoGhostSyscw = isoGhostW,
            shortWriteHandshakeHit = shortWriteHit,
            ghostThreadWriteHit = ghostWriteHit,
        )
    }

    internal fun resolveEarlyIoVerdict(
        normOk: Boolean,
        isoOk: Boolean,
        ioctlAvail: Boolean,
        nameLenMismatch: Boolean,
        hasSuspiciousReason: Boolean,
        normNameLen: Int = 46,
    ): String = when {
        hasSuspiciousReason -> "SUSPICIOUS"
        !normOk && !isoOk && !ioctlAvail -> "UNAVAILABLE"
        !(normOk && isoOk) || nameLenMismatch || normNameLen <= 0 -> "UNAVAILABLE"
        else -> "CLEAN"
    }

    fun run(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()

        // Scheme C: In-process pure-ioctl Binder zero-delta check (runs on worker thread)
        EarlyIoBridge.captureEarly()
        val ioctlRaw = runCatching { EarlyIoBridge.nativeRunBinderIoctlSelfCheck() }
            .getOrElse { e -> JSONObject().put("avail", false).put("err", e.message ?: "err").toString() }
        val ioctl = runCatching { JSONObject(ioctlRaw) }.getOrElse { JSONObject() }

        // Schemes A + B + D: Round 1 cold-start sample (matched-length 46B IoN vs IoI)
        val r1 = collectPairSample(context)

        // 2nd independent cold-start confirmation ONLY when Round 1 triggers (0 extra latency on clean devices!)
        var r2: PairSample? = null
        var r2FreshPids = false
        if (r1.shortWriteHandshakeHit || r1.ghostThreadWriteHit) {
            runCatching { Thread.sleep(320) }
            val s2 = collectPairSample(context)
            r2 = s2
            r2FreshPids = s2.normPid > 0 && s2.isoPid > 0 &&
                s2.normPid != r1.normPid && s2.isoPid != r1.isoPid
        }
        val durUs = (System.nanoTime() - t0) / 1000L

        val ioctlAvail = ioctl.optBoolean("avail", false)
        val t1 = ioctl.optJSONObject("t1") ?: JSONObject()
        val t2 = ioctl.optJSONObject("t2") ?: JSONObject()
        val ioctlExtraWriteHit = ioctlAvail &&
            t1.optInt("txSt", -1) == 0 && t2.optInt("txSt", -1) == 0 &&
            (t1.optLong("extraSyscw") > 0L || t1.optLong("extraWchar") > 0L) &&
            (t2.optLong("extraSyscw") > 0L || t2.optLong("extraWchar") > 0L)

        val confirmedShortWrite = r1.shortWriteHandshakeHit && (r2?.shortWriteHandshakeHit == true) && r2FreshPids
        val confirmedGhostWrite = r1.ghostThreadWriteHit && (r2?.ghostThreadWriteHit == true) && r2FreshPids
        val nameLenMismatch = r1.normNameLen != r1.isoNameLen

        val nm = r1.norm.optJSONObject("main") ?: JSONObject()
        val im = r1.iso.optJSONObject("main") ?: JSONObject()
        val na = r1.norm.optJSONObject("aux") ?: JSONObject()
        val ia = r1.iso.optJSONObject("aux") ?: JSONObject()

        val rawCombined = JSONObject().apply {
            put("normOk", r1.normOk)
            put("isoOk", r1.isoOk)
            put("deltaMainSyscr", r1.dSyscr)
            put("deltaMainSyscw", r1.dSyscw)
            put("deltaIpcRchar", r1.dIpcRchar)
            put("deltaIpcWchar", r1.dIpcWchar)
            put("avgBytesPerExtraW", String.format(java.util.Locale.US, "%.1f", r1.avgBytesPerExtraW).toDouble())
            put("procNameLens", "${r1.normNameLen}/${r1.isoNameLen}")
            put("nameLenMismatch", nameLenMismatch)
            put("deltaVolCtx", r1.dVolCtx)
            put("deltaMinflt", r1.dMinflt)
            put("normGhostSyscr", r1.normGhostSyscr)
            put("normGhostSyscw", r1.normGhostSyscw)
            put("isoGhostSyscr", r1.isoGhostSyscr)
            put("isoGhostSyscw", r1.isoGhostSyscw)
            put("r1ShortWriteHit", r1.shortWriteHandshakeHit)
            put("r2Confirmed", confirmedShortWrite)
            put("r2FreshPids", r2FreshPids)
            put("ghostWriteConfirmed", confirmedGhostWrite)
            put("ioctlExtraWriteHit", ioctlExtraWriteHit)
            put("norm", r1.norm)
            put("iso", r1.iso)
            if (r2 != null) {
                put(
                    "round2",
                    JSONObject().apply {
                        put("normPid", r2.normPid)
                        put("isoPid", r2.isoPid)
                        put("dSyscr", r2.dSyscr)
                        put("dSyscw", r2.dSyscw)
                        put("dIpcWchar", r2.dIpcWchar)
                        put("avgW", String.format(java.util.Locale.US, "%.1f", r2.avgBytesPerExtraW).toDouble())
                        put("shortWriteHit", r2.shortWriteHandshakeHit)
                        put("ghostWriteHit", r2.ghostThreadWriteHit)
                    },
                )
            }
            put("ioctlSelfCheck", ioctl)
        }.toString()

        val r2Tag = if (r2 != null) {
            " | r2(fresh=$r2FreshPids,dR=${r2.dSyscr},dW=${r2.dSyscw},dIpcW=${r2.dIpcWchar}B,avgW=${String.format(java.util.Locale.US, "%.1f", r2.avgBytesPerExtraW)}B/w)"
        } else {
            ""
        }
        val ev = "main(norm=${nm.optLong("syscr")}/${nm.optLong("syscw")} vs iso=${im.optLong("syscr")}/${im.optLong("syscw")}, " +
            "dR=${r1.dSyscr}, dW=${r1.dSyscw}, dIpcR=${r1.dIpcRchar}B, dIpcW=${r1.dIpcWchar}B, avgW=${String.format(java.util.Locale.US, "%.1f", r1.avgBytesPerExtraW)}B/w, nameLen=${r1.normNameLen}/${r1.isoNameLen}${if (nameLenMismatch) "[MISMATCH]" else ""})$r2Tag | " +
            "ghost(norm=${r1.normGhostSyscr}/${r1.normGhostSyscw}, iso=${r1.isoGhostSyscr}/${r1.isoGhostSyscw}) | " +
            "aux(dVolCtx=${r1.dVolCtx}, dMinflt=${r1.dMinflt}, maxFd=${na.optInt("maxFd")}/${ia.optInt("maxFd")}) | " +
            "ioctl(avail=$ioctlAvail, t1=${t1.optLong("extraSyscr")}/${t1.optLong("extraSyscw")}, t2=${t2.optLong("extraSyscr")}/${t2.optLong("extraSyscw")})"

        val suspReasons = mutableListOf<String>()
        if (ioctlExtraWriteHit) {
            suspReasons += "纯 ioctl 原生 Binder 通道检出同步写系统调用 (2/2 轮: extraSyscw=${t1.optLong("extraSyscw")}/${t2.optLong("extraSyscw")})"
        }
        if (confirmedGhostWrite) {
            suspReasons += "早期已退出短命线程残留写记账 (2/2 轮: norm ghost syscw=${r1.normGhostSyscw} vs iso=0)"
        }
        if (confirmedShortWrite) {
            val r2dR = r2?.dSyscr ?: 0L
            val r2dW = r2?.dSyscw ?: 0L
            suspReasons += "极早主线程检出双向二进制短写 IPC 握手 (2/2 轮冷启: dR=+${r1.dSyscr}/+$r2dR, dW=+${r1.dSyscw}/+$r2dW, avgW=${String.format(java.util.Locale.US, "%.1f", r1.avgBytesPerExtraW)}B/w)"
        }

        val verdict = resolveEarlyIoVerdict(
            normOk = r1.normOk,
            isoOk = r1.isoOk,
            ioctlAvail = ioctlAvail,
            nameLenMismatch = nameLenMismatch,
            hasSuspiciousReason = suspReasons.isNotEmpty(),
            normNameLen = r1.normNameLen,
        )
        return when (verdict) {
            "UNAVAILABLE" -> HoneyBadgerFinding(
                id = "early_io_accounting",
                domain = "zygisk_mem",
                title = "进程早期读写记账与通道自检",
                tier = 2,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = when {
                    nameLenMismatch && r1.normOk && r1.isoOk ->
                        "正常/隔离对比进程名长度失配 (${r1.normNameLen}/${r1.isoNameLen})，Scheme A 无法对齐且 Scheme B/C 未触发异常，降级为不可用"
                    !(r1.normOk && r1.isoOk) && ioctlAvail ->
                        "Scheme A/B 跨进程早期 I/O 采样未完成 (normOk=${r1.normOk}, isoOk=${r1.isoOk})，虽 Scheme C 纯 ioctl 自检通过但整体降级为不可用"
                    r1.normNameLen <= 0 && (r1.normOk || r1.isoOk || ioctlAvail) ->
                        "对比进程名长度采样无效 (${r1.normNameLen}/${r1.isoNameLen})，Scheme A/B 无法完成对齐，降级为不可用"
                    else ->
                        "内核 task_io_accounting (/proc/self/task/io) 在当前沙盒不可读，跳过采集"
                },
                evidence = ev,
                code = "B15",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = rawCombined,
            )

            "SUSPICIOUS" -> HoneyBadgerFinding(
                id = "early_io_accounting",
                domain = "zygisk_mem",
                title = "进程早期读写记账与通道自检",
                tier = 2,
                score = 35,
                verdict = "SUSPICIOUS",
                summary = suspReasons.joinToString(" | "),
                evidence = ev,
                code = "B15",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = rawCombined,
            )

            else -> HoneyBadgerFinding(
                id = "early_io_accounting",
                domain = "zygisk_mem",
                title = "进程早期读写记账与通道自检",
                tier = 2,
                score = 0,
                verdict = "CLEAN",
                summary = "早期主线程读写记账、已退出线程守恒差与纯 ioctl 通道自检均正常 (dR=${r1.dSyscr}, dW=${r1.dSyscw}, ghost=${r1.normGhostSyscr}/${r1.normGhostSyscw})",
                evidence = ev,
                code = "B15",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = durUs,
                rawEvidence = rawCombined,
            )
        }
    }
}
