package com.scdetector.app

import android.content.Context
import android.os.Build
import android.system.Os
import android.system.OsConstants
import com.scdetector.app.ui.i18n.ProbeLocalizer
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Formats a UnifiedHoneyBadgerReport into a clean, well-structured Markdown (.md)
 * analysis document optimized for human review in GitHub, Obsidian, VS Code, or mobile viewers.
 */
object MarkdownReportFormatter {

    private fun mdCell(text: String): String =
        text.replace("|", "\\|")
            .replace("`", "'")
            .replace("\r", " ")
            .replace("\n", " ")
            .trim()

    private fun mdHtml(text: String): String =
        text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\r", " ")
            .replace("\n", " ")
            .trim()

    private fun appendCodeBlock(sb: StringBuilder, lang: String, content: String) {
        var maxRun = 0
        var cur = 0
        for (ch in content) {
            if (ch == '`') {
                cur++
                if (cur > maxRun) maxRun = cur
            } else {
                cur = 0
            }
        }
        val fence = "`".repeat(maxOf(3, maxRun + 1))
        sb.appendLine("$fence$lang")
        sb.appendLine(content)
        sb.appendLine(fence)
    }

    private fun localizedDomainTitle(d: DomainSummary, isZh: Boolean): String = if (!isZh) {
        d.title
    } else {
        when (d.key) {
            "attestation" -> "硬件证明与密钥链"
            "zygisk" -> "运行时与进程空间"
            "ksu" -> "挂载拓扑与内核边界"
            else -> d.title
        }
    }

    private fun localizedDomainSummary(d: DomainSummary, isZh: Boolean): String = if (!isZh) {
        d.summary
    } else {
        when (d.verdict) {
            "DETECTED" -> "检出异常 (T1=${d.tier1Hits}, 分值=${d.score}/100)"
            "SUSPICIOUS" -> "存在启发式可疑项 (分值=${d.score}/100)"
            "UNAVAILABLE" -> "当前环境不可用"
            else -> "全部不变量校验通过"
        }
    }

    private fun formatUs(us: Long): String = when {
        us <= 0L -> "-"
        us < 1000L -> "${us} us"
        us < 1_000_000L -> String.format(Locale.US, "%.1f ms", us / 1000.0)
        else -> String.format(Locale.US, "%.2f s", us / 1_000_000.0)
    }

    private fun verdictIcon(verdict: String): String = when (verdict) {
        "DETECTED" -> "🔴 DETECTED"
        "SUSPICIOUS" -> "🟡 SUSPICIOUS"
        "UNAVAILABLE" -> "⚪ UNAVAILABLE"
        else -> "🟢 CLEAN"
    }

    private fun appendRawEvidenceTable(sb: StringBuilder, rawJson: String?, isZh: Boolean) {
        if (rawJson.isNullOrBlank()) return
        val obj = runCatching { JSONObject(rawJson) }.getOrNull() ?: return
        val simpleRows = mutableListOf<Pair<String, String>>()
        val complexRows = mutableListOf<Pair<String, String>>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.opt(k)
            when (v) {
                is JSONObject -> complexRows += k to v.toString(2)
                is JSONArray -> {
                    val flat = v.toString()
                    if (flat.length <= 120) simpleRows += k to flat else complexRows += k to v.toString(2)
                }
                null, JSONObject.NULL -> simpleRows += k to "null"
                is String -> simpleRows += k to v.ifEmpty { "(empty)" }
                else -> simpleRows += k to v.toString()
            }
        }
        if (simpleRows.isEmpty() && complexRows.isEmpty()) return

        sb.appendLine(if (isZh) "**原始采样字段 (`rawEvidence`)**" else "**Raw Telemetry Fields (`rawEvidence`)**")
        sb.appendLine()
        if (simpleRows.isNotEmpty()) {
            sb.appendLine(if (isZh) "| 字段 | 采样值 |" else "| Field | Value |")
            sb.appendLine("| :--- | :--- |")
            simpleRows.forEach { (k, v) ->
                sb.appendLine("| `${mdCell(k)}` | `${mdCell(v)}` |")
            }
            sb.appendLine()
        }
        complexRows.forEach { (k, v) ->
            sb.appendLine("- `${mdCell(k)}`:")
            appendCodeBlock(sb, "json", v)
        }
    }

    fun format(context: Context, report: UnifiedHoneyBadgerReport): String {
        val isZh = ProbeLocalizer.isChinese(context.resources.configuration)
        val pageKb = runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L }.getOrDefault(4L)
        val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
        val att = report.attestationTelemetry

        val anomalies = report.findings
            .filter { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
            .sortedWith(compareBy<HoneyBadgerFinding> { if (it.verdict == "DETECTED") 0 else 1 }.thenBy { it.tier })

        val sb = StringBuilder(32768)

        if (isZh) {
            sb.appendLine("# 蜜罐检测（Honeypot Detector）系统完整性分析报告")
            sb.appendLine()
            sb.appendLine("> **声明**：本报告由 **Honeypot Detector v${BuildConfig.VERSION_NAME}**（Gemini Neon 生成，开源研究项目）在无 Root `untrusted_app` 沙盒内采集生成，仅供参考与研究分析，不代表任何正式检测能力。")
        } else {
            sb.appendLine("# Honeypot Detector — System Integrity Analysis Report")
            sb.appendLine()
            sb.appendLine("> **Disclaimer**: Generated by **Honeypot Detector v${BuildConfig.VERSION_NAME}** (authored by Gemini Neon for research purposes only) inside a non-root `untrusted_app` sandbox. Does not represent formal detection capability.")
        }
        sb.appendLine()

        // 1. Overview & Environment
        sb.appendLine(if (isZh) "## 1. 总览与运行环境" else "## 1. Executive Summary & Environment")
        sb.appendLine()
        sb.appendLine(if (isZh) "| 维度 | 数值 / 状态 |" else "| Dimension | Value |")
        sb.appendLine("| :--- | :--- |")
        sb.appendLine("| ${if (isZh) "综合判定" else "Overall Verdict"} | **${verdictIcon(report.overallVerdict)}** (T1=${report.totalTier1Hits}, Score=${report.totalScore}/100) |")
        sb.appendLine("| ${if (isZh) "采集时间 (UTC)" else "Timestamp (UTC)"} | `${report.timestampUtc}` |")
        sb.appendLine("| ${if (isZh) "设备型号" else "Device"} | `${Build.BRAND} ${Build.MODEL}` (`${Build.DEVICE}`, `$abi`, `${pageKb} KB` page) |")
        sb.appendLine("| ${if (isZh) "系统版本" else "OS Version"} | `Android ${Build.VERSION.RELEASE}` (API `${Build.VERSION.SDK_INT}`) |")
        sb.appendLine("| ${if (isZh) "内核版本" else "Kernel"} | `${mdCell(report.unameRelease.ifBlank { "-" })}` |")
        sb.appendLine("| ${if (isZh) "进程沙盒" else "Process Sandbox"} | `PID=${report.pid}`, `PPID=${report.ppid}`, `UID=${report.uid}`, `Seccomp=${report.seccompMode}/${report.seccompFilters}`, `TracerPid=${report.tracerPid}` |")
        sb.appendLine("| ${if (isZh) "SELinux 上下文" else "SELinux Context"} | `${mdCell(report.selinuxCtx.ifBlank { "-" })}` |")
        sb.appendLine("| ${if (isZh) "采样规模" else "Scan Coverage"} | Probes=`${report.findings.size}`, ELF=`${report.elfLibsChecked}`, RO Files=`${report.roFilesScanned}`, MountInfo=`${report.mountinfoLines}` |")
        sb.appendLine()

        // 2. Domain Rollup
        sb.appendLine(if (isZh) "## 2. 分域判定汇总" else "## 2. Domain Summary")
        sb.appendLine()
        sb.appendLine(if (isZh) "| 技术域 | 判定 | Tier 1 命中 | 风险分值 | 说明 |" else "| Domain | Verdict | Tier 1 Hits | Score | Summary |")
        sb.appendLine("| :--- | :--- | :---: | :---: | :--- |")
        report.domains.forEach { d ->
            sb.appendLine("| ${mdCell(localizedDomainTitle(d, isZh))} | ${verdictIcon(d.verdict)} | `${d.tier1Hits}` | `${d.score}/100` | ${mdCell(localizedDomainSummary(d, isZh))} |")
        }
        sb.appendLine()

        // 3. Hardware Key Attestation Telemetry
        sb.appendLine(if (isZh) "## 3. 硬件密钥认证遥测 (TEE / KeyMint)" else "## 3. Hardware Key Attestation Telemetry")
        sb.appendLine()
        sb.appendLine(if (isZh) "| 遥测项 | 状态 / 值 |" else "| Metric | Value |")
        sb.appendLine("| :--- | :--- |")
        sb.appendLine("| ${if (isZh) "启动态分类 (Green/eGreen/fOrange)" else "Boot State Class (Green/eGreen/fOrange)"} | **`${mdCell(att.bootStateClass)}`** |")
        sb.appendLine("| ${if (isZh) "根证书归属" else "Root Classification"} | `${mdCell(att.rootClassification)}` |")
        sb.appendLine("| ${if (isZh) "RKP 服务端签名 (ProvisioningInfo)" else "RKP ProvisioningInfo (OID .30)"} | Entity=`${att.rkpAttestedEntity.ifBlank { "(none)" }}`, vb_state=`${att.rkpVbState.ifBlank { "(none)" }}` |")
        sb.appendLine("| ${if (isZh) "Google 官方吊销列表 (CRL)" else "Google Official CRL"} | `${mdCell(att.crlStatus)}` |")
        sb.appendLine("| ${if (isZh) "安全级别 / 版本" else "Security Level / Version"} | `${att.attestationSecLevel}` / KeyMint `${att.keyMintSecLevel}` (Attest v`${att.attestationVersion}`, KM v`${att.keyMintVersion}`) |")
        sb.appendLine("| ${if (isZh) "启动校验 (Verified Boot)" else "Verified Boot"} | State=`${att.verifiedBootState}`, DeviceLocked=`${att.deviceLocked}` |")
        sb.appendLine("| ${if (isZh) "密钥矩阵" else "Key Matrix"} | TEE EC=`${att.teeEcOk}`, TEE RSA=`${att.teeRsaOk}`, StrongBox Supported=`${att.strongBoxSupported}`, StrongBox OK=`${att.strongBoxOk}` |")
        sb.appendLine("| ${if (isZh) "证书链与 DER" else "Chain & Canonical DER"} | Length=`${att.chainLength}`, DER Valid=`${att.derOrderValid}`, ModuleHash(724)=`${att.hasModuleHash}` |")
        sb.appendLine("| ${if (isZh) "安全补丁级别" else "Patch Levels"} | OS=`${att.osPatchLevel ?: "-"}`, Boot=`${att.bootPatchLevel ?: "-"}`, Vendor=`${att.vendorPatchLevel ?: "-"}`, OSVer=`${att.osVersion ?: "-"}` |")
        sb.appendLine()
        sb.appendLine("```text")
        sb.appendLine("VBH (TEE)  : ${att.verifiedBootHashHex.ifBlank { "(none)" }}")
        sb.appendLine("vbmeta     : ${att.propVbmetaDigest.ifBlank { "(none)" }}")
        sb.appendLine("VBK (TEE)  : ${att.verifiedBootKeyHex.ifBlank { "(none)" }}")
        sb.appendLine("prop VBK   : ${att.propVbmetaPubKeyDigest.ifBlank { "(none)" }}")
        sb.appendLine("```")
        sb.appendLine()

        // 3.1 Biometric Hardware Key (SOTER) Telemetry
        val a11 = report.findings.firstOrNull { it.code == "A11" }
        val a11Raw = a11?.rawEvidence?.let { runCatching { JSONObject(it) }.getOrNull() }
        if (a11 != null && a11Raw != null) {
            sb.appendLine(if (isZh) "### 3.1 生物认证硬件密钥与服务健康遥测 (SOTER)" else "### 3.1 Biometric Hardware Key & Service Telemetry (SOTER)")
            sb.appendLine()
            sb.appendLine(if (isZh) "| 遥测项 | 状态 / 值 |" else "| Metric | Value |")
            sb.appendLine("| :--- | :--- |")
            sb.appendLine("| ${if (isZh) "SOTER 综合健康态" else "SOTER Health Status"} | **`${mdCell(a11Raw.optString("soterStatus", "-"))}`** (`${a11.verdict}`) |")
            sb.appendLine("| ${if (isZh) "官方 SDK / VINTF HAL" else "Official SDK / VINTF HAL"} | SDK=`${mdCell(a11Raw.optString("sdkImpl", "NONE"))}` (conn=`${a11Raw.optBoolean("sdkTrebleConnected")}`), VINTF=`${mdCell(a11Raw.optString("vintfSoterHal", "").ifBlank { "(none)" })}` |")
            sb.appendLine("| ${if (isZh) "生物识别硬件能力" else "Biometric Capabilities"} | FP=`${a11Raw.optBoolean("bioFpHw")}/${a11Raw.optBoolean("bioFpEnrolled")}`, Face=`${a11Raw.optBoolean("bioFaceHw")}/${a11Raw.optBoolean("bioFaceEnrolled")}`, WeakAuth=`${a11Raw.optBoolean("bioAuthAvail")}` |")
            sb.appendLine("| ${if (isZh) "密钥生命周期闭环" else "Key Lifecycle Closure"} | ASK=`rc:${a11Raw.optInt("askRc", -999)}/len:${a11Raw.optInt("askLen", 0)}`, AuthKey=`rc:${a11Raw.optInt("genAuthRc", -999)}`, initSign=`rc:${a11Raw.optInt("s2InitRc", -999)}`, S2=`${mdCell(a11Raw.optString("s2Class", "-"))}` |")
            sb.appendLine("| ${if (isZh) "底层 HAL 服务计数" else "Vendor HAL Service Props"} | maxUpdCnt=`${a11Raw.optInt("halMaxUpdCnt", 0)}`, uptime=`${a11Raw.optLong("halUptimeSec", 0)}s`, stoppedWhileServing=`${a11Raw.optBoolean("s10aHalStopped")}`, restartStorm=`${a11Raw.optBoolean("s10bRestartStorm")}` |")
            sb.appendLine("| ${if (isZh) "跨探针联合校验" else "Joint Cross-Probe Audit"} | KeyMint↔SOTER Split=`${a11Raw.optBoolean("jointKeyMintVsSoterSplit")}`, C3 AppDir=`${a11Raw.optBoolean("jointC3SoterDirAnom")}`, C5 Mount=`${a11Raw.optBoolean("jointC5SoterMountAnom")}`, D2 ScopeSplit=`${a11Raw.optBoolean("jointD2SoterScopeSplit")}`, HiddenBypass=`${a11Raw.optBoolean("jointSusPathSoterBypass")}` |")
            sb.appendLine()
        }

        // 4. Anomalies Highlighted First
        sb.appendLine(if (isZh) "## 4. 检出异常与告警详情 (${anomalies.size} 项)" else "## 4. Detected Anomalies & Alerts (${anomalies.size})")
        sb.appendLine()
        if (anomalies.isEmpty()) {
            sb.appendLine(if (isZh) "> 当前全部 ${report.findings.size} 项探针均未检出异常。" else "> All ${report.findings.size} probes passed with zero anomalies.")
            sb.appendLine()
        } else {
            anomalies.forEachIndexed { idx, f ->
                val title = ProbeLocalizer.title(f, isZh)
                val summary = ProbeLocalizer.summary(f, isZh)
                val dispId = ProbeLocalizer.displayId(f)
                val codeTag = if (f.code.isNotEmpty()) "[${f.code}] " else ""
                sb.appendLine("### 4.${idx + 1} $codeTag$title (`$dispId`)")
                sb.appendLine()
                sb.appendLine("- **Verdict**: ${verdictIcon(f.verdict)} | **Tier**: `T${f.tier}` | **Score**: `+${f.score}` | **Domain**: `${f.domain}` | **Phase**: `P${f.phase}` (`${f.isolation}`) | **Time**: `${formatUs(f.durationUs)}`")
                sb.appendLine("- **${if (isZh) "结论摘要" else "Summary"}**: $summary")
                sb.appendLine()
                if (f.evidence.isNotBlank()) {
                    sb.appendLine(if (isZh) "**核心证据串**" else "**Core Evidence**")
                    appendCodeBlock(sb, "text", f.evidence)
                    sb.appendLine()
                }
                appendRawEvidenceTable(sb, f.rawEvidence, isZh)
            }
        }

        // 5. All Probes Compact Overview Matrix
        sb.appendLine(if (isZh) "## 5. 全量探针总览矩阵 (${report.findings.size} 项)" else "## 5. Full Probe Matrix (${report.findings.size})")
        sb.appendLine()
        sb.appendLine(if (isZh) "| # | 编号 | 探针 ID | 阶段 | 层级 | 判定 | 分值 | 耗时 | 标题 |" else "| # | Code | Probe ID | Phase | Tier | Verdict | Score | Time | Title |")
        sb.appendLine("| :---: | :---: | :--- | :---: | :---: | :--- | :---: | :---: | :--- |")
        report.findings.forEachIndexed { idx, f ->
            val title = ProbeLocalizer.title(f, isZh)
            val dispId = ProbeLocalizer.displayId(f)
            sb.appendLine("| ${idx + 1} | `${f.code.ifEmpty { "-" }}` | `$dispId` | `P${f.phase}` | `T${f.tier}` | ${verdictIcon(f.verdict)} | `+${f.score}` | `${formatUs(f.durationUs)}` | ${mdCell(title)} |")
        }
        sb.appendLine()

        // 6. Complete Per-Probe Forensics Appendix Grouped by Domain
        sb.appendLine(if (isZh) "## 6. 全量探针原始取证明细（按技术域归类）" else "## 6. Complete Per-Probe Forensic Details by Domain")
        sb.appendLine()

        val groups = listOf(
            (if (isZh) "6.1 域 A：硬件证明与密钥链" else "6.1 Domain A: Hardware Attestation & Keystore") to
                report.findings.filter { it.domain == "attestation" },
            (if (isZh) "6.2 域 B：运行时、进程空间与系统服务" else "6.2 Domain B: Runtime, Process Memory & System Services") to
                report.findings.filter { it.domain.startsWith("zygisk_") },
            (if (isZh) "6.3 域 C/D：挂载拓扑、文件系统与内核边界" else "6.3 Domain C/D: Mounts, VFS & Kernel Base") to
                report.findings.filter { it.domain.startsWith("ksu_") },
        )

        groups.forEach { (groupTitle, items) ->
            if (items.isEmpty()) return@forEach
            sb.appendLine("### $groupTitle (${items.size})")
            sb.appendLine()
            items.forEach { f ->
                val title = ProbeLocalizer.title(f, isZh)
                val summary = ProbeLocalizer.summary(f, isZh)
                val dispId = ProbeLocalizer.displayId(f)
                val codeTag = if (f.code.isNotEmpty()) "[${f.code}] " else ""
                sb.appendLine("<details>")
                sb.appendLine("<summary><strong>${mdHtml(codeTag + title)}</strong> (<code>${mdHtml(dispId)}</code> · ${verdictIcon(f.verdict)} · T${f.tier} · +${f.score} · P${f.phase}/${mdHtml(f.isolation)} · ${formatUs(f.durationUs)})</summary>")
                sb.appendLine()
                sb.appendLine("- **${if (isZh) "结论摘要" else "Summary"}**: $summary")
                sb.appendLine()
                if (f.evidence.isNotBlank()) {
                    sb.appendLine(if (isZh) "**核心证据串**" else "**Core Evidence**")
                    appendCodeBlock(sb, "text", f.evidence)
                    sb.appendLine()
                }
                appendRawEvidenceTable(sb, f.rawEvidence, isZh)
                sb.appendLine("</details>")
                sb.appendLine()
            }
        }

        sb.appendLine("---")
        sb.appendLine(
            if (isZh) {
                "*由 Honeypot Detector v${BuildConfig.VERSION_NAME} 生成 · 项目仓库: https://github.com/mingzun09/Honeypot-Detector*"
            } else {
                "*Generated by Honeypot Detector v${BuildConfig.VERSION_NAME} · Repository: https://github.com/mingzun09/Honeypot-Detector*"
            },
        )
        return sb.toString()
    }
}
