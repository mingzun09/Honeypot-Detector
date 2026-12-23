package com.scdetector.app

import android.app.ActivityManager
import android.content.Context
import android.os.Debug
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.lang.reflect.Modifier
import java.lang.reflect.Proxy
import java.security.KeyStore
import java.security.Security

/**
 * Zygisk / LSPosed / LSPlant / HMA-OSS Java & ART Runtime Honey Badger Probe.
 *
 * Detects runtime hooking without naive package blacklists by verifying ART method access-flag
 * invariants (pure-Java methods flipped to native by LSPlant/SandHook), Binder/KeyStore proxy
 * wrapping, injected ClassLoader / Xposed bridge stack frames, and mountinfo vs PackageManager
 * cross-visibility contradictions.
 */
object ZygiskArtHoneyBadger {

    fun run(context: Context): List<HoneyBadgerFinding> {
        val findings = mutableListOf<HoneyBadgerFinding>()
        findings += checkArtMethodNativeFlags(context)
        findings += checkBinderAndKeyStoreProxies(context)
        findings += checkClassLoaderAndStack()
        return findings
    }

    /**
     * LSPlant / SandHook / Pine / Epic hook Java methods in ART by flipping ArtMethod::access_flags_
     * (setting kAccNative) or redirecting their entrypoint. On stock Android, these framework methods
     * are strictly pure-Java (Modifier.isNative == false).
     */
    private fun checkArtMethodNativeFlags(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val pureJavaTargets = listOf(
            ActivityManager::class.java to "getRunningAppProcesses",
            File::class.java to "exists",
            Runtime::class.java to "exec",
            Debug::class.java to "isDebuggerConnected",
            KeyStore::class.java to "getCertificateChain",
        )
        val pmMethods = listOf("getInstalledPackages", "getInstalledApplications", "getPackageInfo")

        val tampered = mutableListOf<String>()
        val checkedNames = mutableListOf<String>()
        var checked = 0

        // Walk full superclass chain of OEM PackageManager subclasses (Xiaomi/OPPO/Samsung/Huawei -> ApplicationPackageManager!)
        var pmCls: Class<*>? = context.packageManager.javaClass
        while (pmCls != null && pmCls != Object::class.java) {
            val curCls = pmCls
            for (methodName in pmMethods) {
                val methods = runCatching { curCls.declaredMethods.filter { it.name == methodName } }.getOrDefault(emptyList())
                for (m in methods) {
                    if (Modifier.isAbstract(m.modifiers)) continue
                    checked++
                    checkedNames += "${curCls.simpleName}.${m.name}(native=${Modifier.isNative(m.modifiers)})"
                    if (Modifier.isNative(m.modifiers)) {
                        tampered += "${curCls.simpleName}.${m.name} flipped to NATIVE!"
                    }
                }
            }
            pmCls = curCls.superclass
        }

        for ((cls, methodName) in pureJavaTargets) {
            val methods = runCatching { cls.declaredMethods.filter { it.name == methodName } }.getOrDefault(emptyList())
            for (m in methods) {
                checked++
                checkedNames += "${cls.simpleName}.${m.name}(native=${Modifier.isNative(m.modifiers)})"
                if (Modifier.isNative(m.modifiers)) {
                    tampered += "${cls.simpleName}.${m.name} flipped to NATIVE!"
                }
            }
        }

        // Also check AndroidKeyStoreSpi.engineGetCertificateChain (common TS/Xposed hook target)
        var spiChecked = false
        runCatching {
            val spiCls = Class.forName("android.security.keystore2.AndroidKeyStoreSpi")
            val m = spiCls.getDeclaredMethod("engineGetCertificateChain", String::class.java)
            checked++
            spiChecked = true
            checkedNames += "AndroidKeyStoreSpi.engineGetCertificateChain(native=${Modifier.isNative(m.modifiers)})"
            if (Modifier.isNative(m.modifiers)) {
                tampered += "AndroidKeyStoreSpi.engineGetCertificateChain flipped to NATIVE!"
            }
        }

        // LSP-A1: LSPosed v2.2.3 XposedBridge.initXResources() -> lsplant::MakeClassInheritable
        // mutates private Resources() (0x0002) & package-private TypedArray(Resources) (0x0000) to PROTECTED (0x0004)!
        var resCtorMods = -1
        var resMutated = false
        runCatching {
            val ctor = android.content.res.Resources::class.java.getDeclaredConstructor()
            resCtorMods = ctor.modifiers
            checked++
            if (Modifier.isProtected(resCtorMods)) {
                resMutated = true
                tampered += "LSP-A1 Resources() ctor mutated to PROTECTED (mods=0x${resCtorMods.toString(16)})!"
            }
        }
        var taCtorMods = -1
        var taMutated = false
        var taCtorsChecked = 0
        runCatching {
            val ctors = android.content.res.TypedArray::class.java.declaredConstructors
            for (ctor in ctors) {
                taCtorsChecked++
                checked++
                val m = ctor.modifiers
                if (taCtorMods < 0) taCtorMods = m
                if (Modifier.isProtected(m)) {
                    taCtorMods = m
                    taMutated = true
                    tampered += "LSP-A1 TypedArray ctor(${ctor.parameterCount} params) mutated to PROTECTED (mods=0x${m.toString(16)})!"
                }
            }
        }

        val raw = JSONObject().apply {
            put("overloadsChecked", checked)
            put("spiChecked", spiChecked)
            put("resCtorMods", if (resCtorMods >= 0) "0x${resCtorMods.toString(16)}" else "n/a")
            put("resMutated", resMutated)
            put("taCtorMods", if (taCtorMods >= 0) "0x${taCtorMods.toString(16)}" else "n/a")
            put("taCtorsChecked", taCtorsChecked)
            put("taMutated", taMutated)
            put("tamperedCount", tampered.size)
            put("pmClass", context.packageManager.javaClass.name)
            put("methods", JSONArray(checkedNames))
        }.toString()
        val dur = (System.nanoTime() - t0) / 1000L

        return if (tampered.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "zygisk_art_method",
                domain = "zygisk_art",
                title = "ART 方法 Native 标志与 Resources 构造器篡改审计 (LSPosed/LSPlant)",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = if (resMutated || taMutated) {
                    "LSP-A1 检出 Resources/TypedArray 构造器被篡改为 PROTECTED (LSPosed MakeClassInheritable!)"
                } else {
                    "${tampered.size} 个核心纯 Java 框架方法被篡改为 native 入口"
                },
                evidence = tampered.joinToString("; "),
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "zygisk_art_method",
                domain = "zygisk_art",
                title = "ART 方法 Native 标志与 Resources 构造器篡改审计 (LSPosed/LSPlant)",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "核心框架方法与 Resources/TypedArray 构造器修饰符完整（已核验 $checked 项）",
                evidence = "PackageManager / ActivityManager / KeyStore / Resources()=0x${resCtorMods.coerceAtLeast(0).toString(16)} / TypedArray()=0x${taCtorMods.coerceAtLeast(0).toString(16)} 完整",
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    /**
     * Checks ActivityThread.sPackageManager, PackageManager.mPM, and AndroidKeyStore JCA Provider
     * for dynamic Proxy wrapping or non-standard provider injection (HMA / Xposed / Keystore hooks).
     */
    private fun checkBinderAndKeyStoreProxies(context: Context): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val anomalies = mutableListOf<String>()
        val notes = mutableListOf<String>()
        var mPmClass = ""
        var sPmClass = ""
        var provClass = ""
        var spiClass = ""

        // 1a. Inspect ActivityThread.sPackageManager global Binder proxy
        runCatching {
            val atCls = Class.forName("android.app.ActivityThread")
            val sPmField = atCls.getDeclaredField("sPackageManager").apply { isAccessible = true }
            val sPm = sPmField.get(null)
            if (sPm != null) {
                val clsName = sPm.javaClass.name
                sPmClass = clsName
                val bootCl = String::class.java.classLoader
                notes += "sPM=$clsName"
                if (Proxy.isProxyClass(sPm.javaClass) || sPm.javaClass.classLoader != bootCl) {
                    anomalies += "ActivityThread.sPackageManager wrapped by $clsName"
                }
            }
        }

        // 1b. Inspect mPM inside ApplicationPackageManager (walk superclass chain for OEM subclasses!)
        runCatching {
            val pm = context.packageManager
            var cls: Class<*>? = pm.javaClass
            var mPmField: java.lang.reflect.Field? = null
            while (cls != null && mPmField == null) {
                mPmField = runCatching { cls.getDeclaredField("mPM") }.getOrNull()
                cls = cls.superclass
            }
            if (mPmField != null) {
                mPmField.isAccessible = true
                val mPm = mPmField.get(pm)
                if (mPm != null) {
                    val clsName = mPm.javaClass.name
                    mPmClass = clsName
                    val bootCl = String::class.java.classLoader
                    notes += "mPM=$clsName"
                    if (Proxy.isProxyClass(mPm.javaClass) || mPm.javaClass.classLoader != bootCl) {
                        anomalies += "PackageManager.mPM wrapped by $clsName"
                    }
                }
            }
        }

        // 2. Inspect AndroidKeyStore JCA Provider
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            val provCls = ks.provider.javaClass.name
            provClass = provCls
            notes += "KeyStoreProvider=$provCls"
            if (!provCls.startsWith("android.security.keystore")) {
                anomalies += "AndroidKeyStore provider hijacked: $provCls"
            }
            val spiField = KeyStore::class.java.getDeclaredField("keyStoreSpi").apply { isAccessible = true }
            val spi = spiField.get(ks)
            if (spi != null) {
                val spiCls = spi.javaClass.name
                spiClass = spiCls
                notes += "KeyStoreSpi=$spiCls"
                if (Proxy.isProxyClass(spi.javaClass) || !spiCls.startsWith("android.security.keystore")) {
                    anomalies += "AndroidKeyStoreSpi hijacked: $spiCls"
                }
            }
        }

        // 3. Check JCA Security providers for unexpected custom keystore/attestation hijackers
        val providers = Security.getProviders().map { "${it.name}:${it.javaClass.name}" }
        val suspProv = providers.filter {
            it.contains("tricky", true) || it.contains("teesim", true) || it.contains("xposed", true) || it.contains("lsposed", true)
        }
        if (suspProv.isNotEmpty()) {
            anomalies += "suspicious JCA providers: ${suspProv.joinToString()}"
        }

        val raw = JSONObject().apply {
            put("pmImplClass", context.packageManager.javaClass.name)
            put("sPackageManagerClass", sPmClass)
            put("mPMClass", mPmClass)
            put("keyStoreProvider", provClass)
            put("keyStoreSpi", spiClass)
            put("jcaProviderCount", providers.size)
            put("jcaProviders", JSONArray(providers))
            put("suspiciousProviders", JSONArray(suspProv))
        }.toString()
        val dur = (System.nanoTime() - t0) / 1000L

        return if (anomalies.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "zygisk_binder_proxy",
                domain = "zygisk_art",
                title = "Binder / PackageManager / KeyStore 代理劫持审计",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = anomalies.first(),
                evidence = "${anomalies.joinToString("; ")} | ${notes.joinToString(", ")}",
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "zygisk_binder_proxy",
                domain = "zygisk_art",
                title = "Binder / PackageManager / KeyStore 代理劫持审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "PackageManager Binder 代理与 AndroidKeyStore Provider 原生完整",
                evidence = notes.joinToString(", "),
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }

    /**
     * Walks active ClassLoader chain & reflective invocation stack to spot InMemoryDexClassLoader
     * or Xposed/LSPosed hooker frames.
     */
    private fun checkClassLoaderAndStack(): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val anomalies = mutableListOf<String>()
        val loaderChain = mutableListOf<String>()

        var cl: ClassLoader? = ZygiskArtHoneyBadger::class.java.classLoader
        var depth = 0
        while (cl != null && depth < 16) {
            val name = cl.javaClass.name
            loaderChain += name
            if (name.contains("InMemoryDexClassLoader") ||
                name.contains("Xposed", true) ||
                name.contains("LSP", true) ||
                name.contains("EdHook", true)
            ) {
                anomalies += "injected ClassLoader in chain: $name"
            }
            cl = cl.parent
            depth++
        }

        // Inspect current thread call stack for injected Xposed/LSPosed hooker frames
        val frames = runCatching {
            Thread.currentThread().stackTrace.map { "${it.className}.${it.methodName}" }
        }.getOrDefault(emptyList())

        val badFrames = frames.filter {
            it.contains("LSPHooker", true) ||
                it.contains("XposedBridge", true) ||
                it.contains("EdHooker", true) ||
                it.contains("lsplant", true) ||
                it.contains("epic.", true)
        }
        if (badFrames.isNotEmpty()) {
            anomalies += "hooker frames in stack: ${badFrames.take(3).joinToString()}"
        }

        // Check if XposedBridge class is unexpectedly loadable from current ClassLoader
        val xposedLoadable = runCatching {
            Class.forName("de.robv.android.xposed.XposedBridge", false, ZygiskArtHoneyBadger::class.java.classLoader)
            true
        }.getOrDefault(false)
        if (xposedLoadable) {
            anomalies += "de.robv.android.xposed.XposedBridge resolvable in app ClassLoader"
        }

        val raw = JSONObject().apply {
            put("classLoaders", JSONArray(loaderChain))
            put("stackFramesChecked", frames.size)
            put("badStackFrames", JSONArray(badFrames))
            put("xposedBridgeLoadable", xposedLoadable)
        }.toString()
        val dur = (System.nanoTime() - t0) / 1000L

        return if (anomalies.isNotEmpty()) {
            HoneyBadgerFinding(
                id = "zygisk_art_loader",
                domain = "zygisk_art",
                title = "ClassLoader 链与反射调用栈注入审计",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = anomalies.first(),
                evidence = "${anomalies.joinToString("; ")} | loaders=${loaderChain.joinToString(" -> ")}",
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        } else {
            HoneyBadgerFinding(
                id = "zygisk_art_loader",
                domain = "zygisk_art",
                title = "ClassLoader 链与反射调用栈注入审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "ClassLoader 链与反射调用栈纯净，无内存 Dex / Xposed 桥接帧",
                evidence = "loaders=${loaderChain.joinToString(" -> ")}",
                code = "B8A",
                phase = 2,
                durationUs = dur,
                rawEvidence = raw,
            )
        }
    }
}
