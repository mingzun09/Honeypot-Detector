package com.scdetector.app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * [A11] Biometric Hardware Key Service Protocol & Boundary Audit (S1 / S2 / S3a / S3b / S4 + S5/S6).
 *
 * Strictly zero-FP on overseas / non-supporting devices: if the exported biometric hardware key
 * service is absent or unbindable, gracefully returns UNAVAILABLE.
 * All RSA-PSS verification runs in pure BigInteger (never trusting JCA providers).
 * Cleans up only our own temporary auth-key alias ("hb_soter_ak") via removeAuthKey (code 5).
 */
object SoterProtocolProbes {

    internal const val PKG = "com.tencent.soter.soterserver"
    internal const val DESC = "com.tencent.soter.soterserver.ISoterService"
    internal const val TX_SOTER_ISO_DEVID = IBinder.FIRST_CALL_TRANSACTION + 2

    private const val GEN_ASK = 1
    private const val GET_ASK = 2
    private const val HAS_ASK = 3
    private const val GEN_AUTH = 4
    private const val REMOVE_AUTH = 5
    private const val GET_AUTH = 6
    private const val INIT_SIGN = 9
    private const val FINISH_SIGN = 10
    internal const val GET_DEVICE_ID = 11
    private const val GET_VERSION = 12

    private const val TEST_AUTH_ALIAS = "hb_soter_ak"
    private const val ABSENT_AUTH_ALIAS = "hb_soter_absent_q7"

    /** Public SPKI of known embedded software reference root (pure offline verification, 0 FP). */
    private const val KNOWN_SOFT_ROOT_SPKI_B64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2cJFTNvNSzXRZyD9qKWoDRWj/Np/a6MXIfzFKWBMBWbavCnrsxqHcEC1phAqibQ5" +
            "HW+yNPWcbRGyHfrDsTw9WdYJ+NmAtTEEO4/OS2LvIfMkiPA4SpaMVDM5WXXdmRKcCPG/LKFx6Qb5SPlulDC0uuPFGDaqorYDUyeDZuRF" +
            "DxUDNPs1UR05GcCY/zu6Od+/Zry9DW5JMS/HjfLc2EZT53ydfG/mXJYBil3UEr0bv2y8mv8rENPXo7HWO3RK2TGkWBtrj1xzskficfBi" +
            "1ZRaSHR7r9ccbnJrSL53JiptsyqTsn9FrHWnJ542hdp9LjS7TDJqKNSS/kpC0BkIWEKDwQIDAQAB"

    private sealed class TxResult {
        data class Reply(val parcel: Parcel) : TxResult()
        data object ReturnedFalse : TxResult()
        data class Threw(val t: Throwable) : TxResult()
    }

    private data class ExportResult(
        val excCode: Int,
        val present: Int,
        val resultCode: Int,
        val data: ByteArray,
    )

    private fun rawTx(binder: IBinder, code: Int, fill: (Parcel) -> Unit = {}): TxResult {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(DESC)
            fill(data)
            val ok = binder.transact(code, data, reply, 0)
            if (ok) {
                reply.setDataPosition(0)
                TxResult.Reply(reply)
            } else {
                reply.recycle()
                TxResult.ReturnedFalse
            }
        } catch (t: Throwable) {
            reply.recycle()
            TxResult.Threw(t)
        } finally {
            data.recycle()
        }
    }

    private fun readExportAndRecycle(res: TxResult): ExportResult? {
        val p = (res as? TxResult.Reply)?.parcel ?: return null
        return try {
            val exc = p.readInt()
            if (exc != 0) return ExportResult(exc, 0, -999, ByteArray(0))
            val present = p.readInt()
            if (present == 0) return ExportResult(0, 0, -998, ByteArray(0))
            val rc = p.readInt()
            val bytes = p.createByteArray() ?: ByteArray(0)
            if (p.dataAvail() >= 4) p.readInt() // exportDataLength
            ExportResult(0, present, rc, bytes)
        } catch (_: Throwable) {
            null
        } finally {
            p.recycle()
        }
    }

    private fun readIntAndRecycle(res: TxResult): Pair<Int, Int>? {
        val p = (res as? TxResult.Reply)?.parcel ?: return null
        return try {
            val exc = p.readInt()
            val v = if (exc == 0 && p.dataAvail() >= 4) p.readInt() else -999
            exc to v
        } catch (_: Throwable) {
            null
        } finally {
            p.recycle()
        }
    }

    private fun splitSoterBlob(blob: ByteArray): Pair<ByteArray, ByteArray>? {
        if (blob.size < 5) return null
        val n = (blob[0].toInt() and 0xff) or
            ((blob[1].toInt() and 0xff) shl 8) or
            ((blob[2].toInt() and 0xff) shl 16) or
            ((blob[3].toInt() and 0xff) shl 24)
        if (n <= 0 || n > blob.size - 5) return null
        return blob.copyOfRange(4, 4 + n) to blob.copyOfRange(4 + n, blob.size)
    }

    private fun parseRsaSpkiModExp(spkiDer: ByteArray): Pair<BigInteger, BigInteger>? {
        return runCatching {
            val pub = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(spkiDer)) as RSAPublicKey
            pub.modulus to pub.publicExponent
        }.getOrNull()
    }

    private fun decodePubKeyToModExp(rawPub: String): Pair<BigInteger, BigInteger>? {
        val cleaned = rawPub
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\/", "/")
            .replace("\\n", "")
            .replace("\r", "")
            .replace("\n", "")
            .trim()
        if (cleaned.isEmpty()) return null
        val der = runCatching { Base64.decode(cleaned, Base64.DEFAULT) }.getOrNull() ?: return null
        return parseRsaSpkiModExp(der)
    }

    private fun mgf1Sha256(seed: ByteArray, len: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var c = 0
        while (out.size() < len) {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(seed)
            md.update(
                byteArrayOf(
                    (c ushr 24).toByte(),
                    (c ushr 16).toByte(),
                    (c ushr 8).toByte(),
                    c.toByte(),
                ),
            )
            out.write(md.digest())
            c++
        }
        return out.toByteArray().copyOf(len)
    }

    /**
     * Pure BigInteger RSASSA-PSS / SHA-256 / MGF1-SHA256 verification with salt-length recovery.
     * Immune to hooked JCA Signature providers. Returns recovered salt length (>= 0) or -1 on failure.
     */
    private fun pssVerifySha256(n: BigInteger, e: BigInteger, msg: ByteArray, sig: ByteArray): Int {
        if (sig.isEmpty()) return -1
        val modBits = n.bitLength()
        if (modBits < 512) return -1
        val emBits = modBits - 1
        val emLen = (emBits + 7) / 8
        val s = BigInteger(1, sig)
        if (s >= n) return -1
        val m = s.modPow(e, n)
        if (m.bitLength() > emBits) return -1
        val rawEm = m.toByteArray()
        val em = if (rawEm.size > emLen) {
            rawEm.copyOfRange(rawEm.size - emLen, rawEm.size)
        } else {
            ByteArray(emLen - rawEm.size) + rawEm
        }
        if (emLen < 35 || em[emLen - 1] != 0xbc.toByte()) return -1
        val h = em.copyOfRange(emLen - 33, emLen - 1)
        val db = em.copyOfRange(0, emLen - 33)
        val mask = mgf1Sha256(h, db.size)
        for (i in db.indices) {
            db[i] = (db[i].toInt() xor mask[i].toInt()).toByte()
        }
        val topMask = 0xff ushr (8 * emLen - emBits)
        db[0] = (db[0].toInt() and topMask).toByte()
        val sep = db.indexOfFirst { it.toInt() != 0 }
        if (sep < 0 || db[sep].toInt() != 1) return -1
        val salt = db.copyOfRange(sep + 1, db.size)
        val md = MessageDigest.getInstance("SHA-256")
        val mHash = md.digest(msg)
        md.reset()
        md.update(ByteArray(8))
        md.update(mHash)
        md.update(salt)
        return if (md.digest().contentEquals(h)) salt.size else -1
    }

    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

    /** Helper invoked inside ProbeIsolatedService (u:r:isolated_app) for S4 cross-UID getDeviceId check. */
    fun queryDeviceIdFromCurrentProcess(soterBinder: IBinder): JSONObject {
        val j = JSONObject().put("uid", Process.myUid())
        val res = rawTx(soterBinder, GET_DEVICE_ID)
        when (res) {
            is TxResult.ReturnedFalse -> j.put("ok", false).put("err", "returned_false")
            is TxResult.Threw -> j.put("ok", false).put("err", "${res.t.javaClass.simpleName}:${res.t.message}")
            is TxResult.Reply -> {
                val exp = readExportAndRecycle(res)
                if (exp == null) {
                    j.put("ok", false).put("err", "parse_null")
                } else {
                    j.put("ok", exp.excCode == 0 && exp.present != 0 && exp.resultCode == 0 && exp.data.isNotEmpty())
                    j.put("exc", exp.excCode)
                    j.put("rc", exp.resultCode)
                    j.put("len", exp.data.size)
                    j.put("hex", exp.data.toHexLower())
                }
            }
        }
        return j
    }

    private fun queryIsolatedDeviceId(context: Context, soterBinder: IBinder): JSONObject {
        val appCtx = context.applicationContext
        val isoRef = AtomicReference<IBinder?>(null)
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                isoRef.set(service)
                latch.countDown()
            }
            override fun onServiceDisconnected(name: ComponentName?) = latch.countDown()
            override fun onBindingDied(name: ComponentName?) = latch.countDown()
            override fun onNullBinding(name: ComponentName?) = latch.countDown()
        }
        val bound = runCatching {
            appCtx.bindService(Intent(appCtx, ProbeIsolatedService::class.java), conn, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
        if (!bound) return JSONObject().put("ok", false).put("err", "iso_bind_false")
        return try {
            if (!latch.await(3, TimeUnit.SECONDS)) {
                JSONObject().put("ok", false).put("err", "iso_bind_timeout")
            } else {
                val iso = isoRef.get() ?: return JSONObject().put("ok", false).put("err", "iso_null")
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    data.writeStrongBinder(soterBinder)
                    iso.transact(TX_SOTER_ISO_DEVID, data, reply, 0)
                    reply.readException()
                    val s = reply.readString() ?: "{}"
                    runCatching { JSONObject(s) }.getOrElse { JSONObject().put("ok", false).put("err", "bad_json") }
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("err", "${t.javaClass.simpleName}:${t.message}")
                } finally {
                    data.recycle()
                    reply.recycle()
                }
            }
        } finally {
            runCatching { appCtx.unbindService(conn) }
        }
    }

    private fun checkUidMatchesCaller(json: JSONObject, myUid: Int): Boolean {
        if (!json.has("uid")) return true
        val raw = json.opt("uid") ?: return true
        val parsed = when (raw) {
            is Number -> raw.toInt()
            is String -> raw.trim().toIntOrNull()
            else -> null
        } ?: return true
        return parsed == myUid || parsed == (myUid % 100000)
    }

    fun run(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val myUid = Process.myUid()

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

        val bindAttempt = runCatching {
            appCtx.bindService(Intent(DESC).setPackage(PKG), conn, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)

        if (!bindAttempt) {
            return HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "当前设备未集成或未导出生物认证硬件密钥服务，跳过协议校验",
                evidence = "bindService=false",
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = JSONObject().put("bound", false).put("reason", "bind_false").toString(),
            )
        }

        val boundOk = runCatching { latch.await(3, TimeUnit.SECONDS) }.getOrDefault(false)
        val svc = binderRef.get()
        if (!boundOk || svc == null) {
            runCatching { appCtx.unbindService(conn) }
            return HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "生物认证硬件密钥服务绑定超时或不可用，跳过协议校验",
                evidence = "boundOk=$boundOk svcNull=${svc == null}",
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = JSONObject().put("bound", false).put("reason", "timeout_or_null").toString(),
            )
        }

        val hard = mutableListOf<String>()
        val raw = JSONObject().apply {
            put("bound", true)
            put("myUid", myUid)
            put("binderClass", svc.javaClass.name)
            put("localIfaceNull", svc.queryLocalInterface(DESC) == null)
        }

        var createdTestAk = false
        try {
            // Sanity: local Binder impersonating remote service
            if (svc.queryLocalInterface(DESC) != null) {
                hard += "生物认证密钥服务返回进程内本地 Binder 对象而非远端代理"
            }

            // -----------------------------------------------------------------
            // [S7] Live-bound service <-> PackageManager <-> VFS lstat() closure
            // Since bindService() already succeeded, the service package and its APK path
            // MUST exist; PMS NameNotFound or lstat()==ENOENT proves selective hiding.
            // (SELinux denials return EACCES, never ENOENT, preserving strict 0% FP.)
            // -----------------------------------------------------------------
            var s7Hit = false
            var s7PkgVisible = false
            var s7SourceDir = ""
            var s7ApkErrno = -1
            var s7DirErrno = -1
            try {
                val appInfo = appCtx.packageManager.getApplicationInfo(PKG, 0)
                s7PkgVisible = true
                s7SourceDir = appInfo.sourceDir.orEmpty()
                if (s7SourceDir.isNotEmpty()) {
                    s7ApkErrno = try {
                        Os.lstat(s7SourceDir)
                        0
                    } catch (e: ErrnoException) {
                        e.errno
                    }
                    val parentDir = File(s7SourceDir).parent.orEmpty()
                    if (parentDir.isNotEmpty()) {
                        s7DirErrno = try {
                            Os.lstat(parentDir)
                            0
                        } catch (e: ErrnoException) {
                            e.errno
                        }
                    }
                    if (s7ApkErrno == OsConstants.ENOENT || s7DirErrno == OsConstants.ENOENT) {
                        s7Hit = true
                        hard += "已绑定存活生物认证服务底层路径返回 ENOENT [S7]: apkErr=$s7ApkErrno dirErr=$s7DirErrno path=$s7SourceDir"
                    }
                }
            } catch (_: PackageManager.NameNotFoundException) {
                s7PkgVisible = false
                s7Hit = true
                hard += "已绑定存活生物认证服务但包管理器查询不可见 [S7]: getApplicationInfo($PKG) 抛出 NameNotFoundException"
            } catch (_: Throwable) {
                // Ignore unexpected IPC/binder errors without flagging
            }
            raw.put("s7Hit", s7Hit)
            raw.put("s7PkgVisible", s7PkgVisible)
            raw.put("s7SourceDir", s7SourceDir)
            raw.put("s7ApkErrno", s7ApkErrno)
            raw.put("s7DirErrno", s7DirErrno)

            // Version telemetry
            val verPair = readIntAndRecycle(rawTx(svc, GET_VERSION))
            raw.put("svcVersion", verPair?.second ?: -1)

            // -----------------------------------------------------------------
            // [S3a] Truncated-argument raw BAD_VALUE status oracle (zero side effects)
            // -----------------------------------------------------------------
            fun classifyTrunc(res: TxResult): Pair<Boolean, String> = when (res) {
                is TxResult.Threw -> {
                    val isRawBadVal = (res.t is IllegalArgumentException && res.t.message == null)
                    isRawBadVal to "threw:${res.t.javaClass.simpleName}(msg=${res.t.message})"
                }
                is TxResult.ReturnedFalse -> false to "returned_false"
                is TxResult.Reply -> {
                    val info = try {
                        val exc = res.parcel.readInt()
                        val v = if (exc == 0 && res.parcel.dataAvail() >= 4) res.parcel.readInt() else -999
                        "reply(exc=$exc,v=$v)"
                    } catch (e: Throwable) {
                        "reply_err(${e.javaClass.simpleName})"
                    } finally {
                        res.parcel.recycle()
                    }
                    false to info
                }
            }
            val (s3aHit1, s3aDesc1) = classifyTrunc(rawTx(svc, HAS_ASK))
            val (s3aHit2, s3aDesc2) = classifyTrunc(rawTx(svc, GET_AUTH) { it.writeInt(myUid) })
            val s3aHit = s3aHit1 || s3aHit2
            raw.put("s3aHasAsk", s3aDesc1)
            raw.put("s3aGetAuth", s3aDesc2)
            raw.put("s3aHit", s3aHit)
            if (s3aHit) {
                hard += "截断参数触发裸事务异常状态 [S3a]: hasAsk=$s3aDesc1 getAuth=$s3aDesc2"
            }

            // -----------------------------------------------------------------
            // [S1] Known software reference root signature + [S5] caller UID echo
            // -----------------------------------------------------------------
            val hasAsk0 = readIntAndRecycle(rawTx(svc, HAS_ASK) { it.writeInt(myUid) })
            raw.put("hasAskInitial", hasAsk0?.second ?: -1)
            if (hasAsk0 == null || hasAsk0.first != 0 || hasAsk0.second == 0) {
                val genAsk = readIntAndRecycle(rawTx(svc, GEN_ASK) { it.writeInt(myUid) })
                raw.put("genAskRc", genAsk?.second ?: -999)
            }

            val askExp = readExportAndRecycle(rawTx(svc, GET_ASK) { it.writeInt(myUid) })
            var askModExp: Pair<BigInteger, BigInteger>? = null
            var s1Hit = false
            var s1Salt = -1
            var s5AskMismatch = false
            raw.put("askRc", askExp?.resultCode ?: -999)
            raw.put("askLen", askExp?.data?.size ?: 0)
            if (askExp != null && askExp.excCode == 0 && askExp.resultCode == 0 && askExp.data.isNotEmpty()) {
                val split = splitSoterBlob(askExp.data)
                if (split != null) {
                    val (askJsonBytes, askSig) = split
                    val askJsonStr = String(askJsonBytes, Charsets.UTF_8)
                    val askObj = runCatching { JSONObject(askJsonStr) }.getOrNull()
                    raw.put("askSigLen", askSig.size)
                    if (askObj != null) {
                        raw.put("askUid", askObj.opt("uid")?.toString().orEmpty())
                        raw.put("askCounter", askObj.optLong("counter", -1L))
                        raw.put("askCpuId", askObj.optString("cpu_id", "").take(48))
                        raw.put("askPubIsPem", askObj.optString("pub_key", "").contains("BEGIN PUBLIC KEY"))
                        askModExp = decodePubKeyToModExp(askObj.optString("pub_key", ""))
                        if (!checkUidMatchesCaller(askObj, myUid)) {
                            s5AskMismatch = true
                            hard += "ASK 导出记录调用者 UID 失配 [S5]: jsonUid=${askObj.opt("uid")} != caller=$myUid"
                        }
                    }
                    val softRootDer = Base64.decode(KNOWN_SOFT_ROOT_SPKI_B64, Base64.DEFAULT)
                    val softRoot = parseRsaSpkiModExp(softRootDer)
                    if (softRoot != null) {
                        s1Salt = pssVerifySha256(softRoot.first, softRoot.second, askJsonBytes, askSig)
                        if (s1Salt >= 20) {
                            s1Hit = true
                            hard += "ASK 签名命中已知公开软件参考根公钥 [S1] (RSASSA-PSS salt=$s1Salt)"
                        }
                    }
                }
            }
            raw.put("s1Hit", s1Hit)
            raw.put("s1Salt", s1Salt)
            raw.put("s5AskMismatch", s5AskMismatch)

            // -----------------------------------------------------------------
            // [S3b] Trailing-argument divergence + [S2] Sign without biometric + [S6] AuthKey<-ASK
            // -----------------------------------------------------------------
            val genAk = readIntAndRecycle(rawTx(svc, GEN_AUTH) {
                it.writeInt(myUid)
                it.writeString(TEST_AUTH_ALIAS)
            })
            val genAkRc = genAk?.second ?: -999
            raw.put("genAuthRc", genAkRc)

            var s3bHit = false
            var s2Hit = false
            var s6ChainBad = false
            var s2FinishRc = -999
            var s2FinishLen = 0
            var s2Fid = ""
            if (genAk != null && genAk.first == 0 && genAkRc == 0) {
                createdTestAk = true

                // [S6] Verify AuthKey blob under ASK pub_key
                val akExp = readExportAndRecycle(rawTx(svc, GET_AUTH) {
                    it.writeInt(myUid)
                    it.writeString(TEST_AUTH_ALIAS)
                })
                raw.put("authKeyRc", akExp?.resultCode ?: -999)
                raw.put("authKeyLen", akExp?.data?.size ?: 0)
                if (akExp != null && akExp.excCode == 0 && akExp.resultCode == 0 && akExp.data.isNotEmpty()) {
                    val splitAk = splitSoterBlob(akExp.data)
                    if (splitAk != null) {
                        val (akJsonBytes, akSig) = splitAk
                        val akObj = runCatching { JSONObject(String(akJsonBytes, Charsets.UTF_8)) }.getOrNull()
                        if (akObj != null) {
                            raw.put("authUid", akObj.opt("uid")?.toString().orEmpty())
                            raw.put("authCounter", akObj.optLong("counter", -1L))
                            if (!checkUidMatchesCaller(akObj, myUid)) {
                                hard += "AuthKey 导出记录调用者 UID 失配 [S5]: jsonUid=${akObj.opt("uid")} != caller=$myUid"
                            }
                        }
                        if (askModExp != null) {
                            val expectedSalt = akObj?.optInt("rsa_pss_saltlen", -1) ?: -1
                            val akSalt = pssVerifySha256(askModExp.first, askModExp.second, akJsonBytes, akSig)
                            raw.put("s6Salt", akSalt)
                            val saltOk = if (expectedSalt > 0) akSalt == expectedSalt else akSalt >= 20
                            if (!saltOk) {
                                s6ChainBad = true
                                hard += "AuthKey 无法通过所属 ASK 公钥 RSASSA-PSS 验签 [S6] (salt=$akSalt)"
                            }
                        }
                    }
                }

                // [S3b] Trailing real alias after absent alias: native Java stub reads ONLY first alias (-6)
                val trailExp = readExportAndRecycle(rawTx(svc, GET_AUTH) {
                    it.writeInt(myUid)
                    it.writeString(ABSENT_AUTH_ALIAS)
                    it.writeString(TEST_AUTH_ALIAS)
                })
                raw.put("s3bTrailRc", trailExp?.resultCode ?: -999)
                raw.put("s3bTrailLen", trailExp?.data?.size ?: 0)
                if (trailExp != null && trailExp.excCode == 0 && trailExp.resultCode == 0 && trailExp.data.isNotEmpty()) {
                    s3bHit = true
                    hard += "服务边界尾随参数解析分叉 [S3b]: 缺席别名+尾随真别名返回 rc=0 (len=${trailExp.data.size})"
                }

                // [S2] initSigh -> immediate finishSign WITHOUT showing BiometricPrompt
                val initRes = rawTx(svc, INIT_SIGN) {
                    it.writeInt(myUid)
                    it.writeString(TEST_AUTH_ALIAS)
                    it.writeString("hb-" + System.nanoTime())
                }
                var initRc = -999
                var session = -1L
                if (initRes is TxResult.Reply) {
                    try {
                        val exc = initRes.parcel.readInt()
                        if (exc == 0 && initRes.parcel.readInt() != 0) {
                            session = initRes.parcel.readLong()
                            initRc = initRes.parcel.readInt()
                        }
                    } catch (_: Throwable) {
                    } finally {
                        initRes.parcel.recycle()
                    }
                }
                raw.put("s2InitRc", initRc)
                raw.put("s2Session", session)
                if (initRc == 0) {
                    val finExp = readExportAndRecycle(rawTx(svc, FINISH_SIGN) { it.writeLong(session) })
                    s2FinishRc = finExp?.resultCode ?: -999
                    s2FinishLen = finExp?.data?.size ?: 0
                    if (finExp != null && finExp.excCode == 0 && s2FinishRc == 0 && s2FinishLen > 0) {
                        val sp = splitSoterBlob(finExp.data)
                        if (sp != null) {
                            val sj = runCatching { JSONObject(String(sp.first, Charsets.UTF_8)) }.getOrNull()
                            s2Fid = sj?.optString("fid", "") ?: ""
                            raw.put("s2TeeName", sj?.optString("tee_n", "") ?: "")
                        }
                        s2Hit = true
                        hard += "未触发任何生物认证即完成硬件密钥签名 [S2] (rc=0, len=$s2FinishLen, fid='$s2Fid')"
                    }
                }
            }
            raw.put("s3bHit", s3bHit)
            raw.put("s2Hit", s2Hit)
            raw.put("s2FinishRc", s2FinishRc)
            raw.put("s2FinishLen", s2FinishLen)
            raw.put("s2Fid", s2Fid)
            raw.put("s6ChainBad", s6ChainBad)

            // -----------------------------------------------------------------
            // [S4] Cross-UID getDeviceId() (code 11) divergence: main UID vs isolated UID
            // -----------------------------------------------------------------
            val mainDev = queryDeviceIdFromCurrentProcess(svc)
            val isoDev = queryIsolatedDeviceId(appCtx, svc)
            raw.put("s4Main", mainDev)
            raw.put("s4Iso", isoDev)
            val mainDevOk = mainDev.optBoolean("ok", false)
            val isoDevOk = isoDev.optBoolean("ok", false)
            val mainHex = mainDev.optString("hex", "")
            val isoHex = isoDev.optString("hex", "")
            val s4Hit = mainDevOk && isoDevOk && mainHex.isNotEmpty() && isoHex.isNotEmpty() && mainHex != isoHex
            raw.put("s4Hit", s4Hit)
            if (s4Hit) {
                hard += "跨 UID 设备标识分叉 [S4]: main(${mainDev.optInt("uid")})=${mainHex.take(16)}.. != iso(${isoDev.optInt("uid")})=${isoHex.take(16)}.."
            }
        } finally {
            if (createdTestAk) {
                runCatching {
                    val r = rawTx(svc, REMOVE_AUTH) {
                        it.writeInt(myUid)
                        it.writeString(TEST_AUTH_ALIAS)
                    }
                    if (r is TxResult.Reply) r.parcel.recycle()
                }
            }
            runCatching { appCtx.unbindService(conn) }
        }

        val dur = (System.nanoTime() - t0) / 1000L
        val ev = "ver=${raw.optInt("svcVersion",-1)} | " +
            "S1(hit=${raw.optBoolean("s1Hit")},salt=${raw.optInt("s1Salt",-1)},askRc=${raw.optInt("askRc",-999)}) | " +
            "S2(hit=${raw.optBoolean("s2Hit")},akRc=${raw.optInt("genAuthRc",-999)},init=${raw.optInt("s2InitRc",-999)},fin=${raw.optInt("s2FinishRc",-999)}) | " +
            "S3a(hit=${raw.optBoolean("s3aHit")},has=${raw.optString("s3aHasAsk")},get=${raw.optString("s3aGetAuth")}) | " +
            "S3b(hit=${raw.optBoolean("s3bHit")},rc=${raw.optInt("s3bTrailRc",-999)}) | " +
            "S4(hit=${raw.optBoolean("s4Hit")},mainOk=${raw.optJSONObject("s4Main")?.optBoolean("ok")},isoOk=${raw.optJSONObject("s4Iso")?.optBoolean("ok")}) | " +
            "S7(hit=${raw.optBoolean("s7Hit")},pkg=${raw.optBoolean("s7PkgVisible")},apkErr=${raw.optInt("s7ApkErrno",-1)},dirErr=${raw.optInt("s7DirErrno",-1)})"

        return when {
            hard.isNotEmpty() -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 70,
                verdict = "DETECTED",
                summary = hard.joinToString(" | "),
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )

            else -> HoneyBadgerFinding(
                id = "att_soter_protocol_audit",
                domain = "attestation",
                title = "生物认证硬件密钥协议与边界校验",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "生物认证硬件密钥签名根、认证门控、参数边界与跨 UID 标识校验均一致",
                evidence = ev,
                code = "A11",
                phase = 5,
                isolation = "isolated_svc",
                durationUs = dur,
                rawEvidence = raw.toString(),
            )
        }
    }
}
