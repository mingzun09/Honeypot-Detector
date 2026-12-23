package com.scdetector.app.ui.i18n

import android.content.res.Configuration
import com.scdetector.app.HoneyBadgerFinding

/**
 * Provides clean bilingual (English / Simplified Chinese) localization for all 49 probe titles
 * and user-facing probe summaries, automatically following the active system Locale while keeping
 * raw forensic evidence strings intact.
 */
object ProbeLocalizer {

    fun isChinese(config: Configuration): Boolean {
        val locales = config.locales
        if (locales.isEmpty) return false
        return locales[0]?.language.equals("zh", ignoreCase = true) == true
    }

    private val englishTitles: Map<String, String> = mapOf(
        // Domain A: TEE / KeyMint / Keystore2
        "att_chain_root" to "Certificate Chain / AKI↔SKI / Hardware Root Anchor",
        "att_multikey_matrix" to "Multi-Key Matrix & 4D StrongBox/VINTF Consistency",
        "att_attest_key_split" to "PURPOSE_ATTEST_KEY Dual-Engine Split & Cross-Level Isolation",
        "att_der_structure" to "KeyDescription Canonical DER & Tag 709/724 Audit",
        "att_device_props_gpu" to "Device Properties Attestation (Tag 710–717) & Vulkan GPU Cross-Check",
        "att_binder_aidl" to "Native libbinder_ndk Keystore2 AIDL Metadata & Singleton Audit",
        "att_rot_vbmeta" to "RootOfTrust ↔ GBL/vbmeta Digest & Co-Partition Patch Alignment",
        "att_sentinel_immutability" to "Persistent Sentinel Key Immutability (ReAttest Monitor)",
        "att_keymint_bounds" to "KeyMint Protocol Bounds (128B/129B · Single-Use · X25519 · Imported)",
        "att_strongbox_limits" to "StrongBox Forbidden Algorithms Audit",
        "att_rkp_crl_egreen" to "RKP ProvisioningInfo / Google CRL / eGreen vs fOrange & API 36 MODULE_HASH",
        "att_omk_binder_oracle" to "Keystore2 Synthetic Handle & Exception Chain Honeypot Oracle (OhMyKeymint)",

        // Domain B: Zygisk / Bionic / ART / HMA-OSS
        "zygisk_smaps" to "Core ELF smaps CoW Dirty Pages / PT_GNU_RELRO / ARMv9 BTI",
        "zygisk_atexit" to "Bionic atexit Callback Integrity & Recompaction Algebra",
        "zygisk_anon_elf" to "VMA↔Linker Closure / Stealth ELF / Anti-Spoof JIT Audit",
        "zygisk_elf_text" to "Core ELF .text Disk-vs-Memory Byte Comparison (Dobby/Inline)",
        "zygisk_elf_got" to "Full ELF PLT/GOT & GLOB_DAT Ownership Audit (YukiPLT/LSPlt/ReZygisk)",
        "zygisk_env" to "Process FD / Sealed memfd / SO_PEERCRED / Thread Audit",
        "zygisk_linker_lifo" to "UI-less Isolated Process LinkerBlockAllocator LIFO Hole Probe",
        "hma_settings_install_src" to "SettingsProvider↔adbd Split-Brain & InstallSource Signing Closure (HMA-OSS)",
        "hma_multiservice_matrix" to "Cross-Service Package Visibility & PMS Monotonicity (HMA-OSS)",
        "zygisk_art_method" to "ART Method Native-Flag & Resources Ctor Mutation Audit (LSPosed/LSPlant)",
        "zygisk_binder_proxy" to "Binder / PackageManager / KeyStore Proxy Hijack Audit",
        "zygisk_art_loader" to "ClassLoader Chain & Reflective Stack Injection Audit",
        "zn_lsp_sepolicy_oracle" to "Zygisk Next / LSPosed Global SEPolicy & CTS neverallow Oracle",
        "zygisk_cfi_shadow" to "CFI Shadow Zero-Residue Invariant (Zygisk Next Builtin Linker)",
        "lsp_dex2oat_oracle" to "LSPosed Dex2Oat Abstract Socket & Fallback Oracle",
        "zygisk_sigaction" to "Signal Handler Ownership & sigaltstack Closed-Loop Audit",
        "ksu_priority_inline" to "find_user Inline Hook & Bidirectional getpriority Probe (fgetpriority)",
        "hma_prio_anchors" to "Live System Anchor UID (MediaProvider/Launcher) vs fgetpriority",
        "tosya_kernel_hiding" to "Tosya Kernel Hiding Dual Oracle (Profile↔Data · Cgroup↔getpriority)",
        "tosya_find_user_step" to "Tosya find_user <10000 Threshold Step-Cliff Oracle (TSY-H1)",

        // Domain C: VFS / Meta-Modules / Mount Topology
        "ksu_erofs_statx" to "Read-Only EROFS statx Driver-Layer Metadata Fingerprint (NoMount/Kasumi)",
        "ksu_vfs_mmap_w_ok" to "Isolated Fork mmap 4D Cross-Verify & faccessat(W_OK) Oracle",
        "ksu_erofs_dirent" to "EROFS getdents64 Physical Layout & O_PATH Real Path Audit",
        "ksu_renameat2_tmpfs" to "renameat2 Cross-vfsmount Oracle & tmpfs Skeleton Audit",
        "ksu_mount_topo" to "Mount Matrix / STATX_MNT_ID_UNIQUE / OEM Overlay Semantics",
        "ksu_global_residue" to "Global Post-umount Residue (debugfs / tmpfs / Zygote VMA Content)",
        "ksu_fdinfo_oracle" to "O_PATH fdinfo mnt_id/ino & fstatfs Three-Way Oracle",
        "kasumi_dir_lseek" to "Kasumi SPOOF-Piercing Directory lseek/d_off Triple Oracle (KSM-T1)",
        "kasumi_inotify_fdinfo" to "inotify fdinfo Backing sdev/ino & fhandle Missing Oracle (Kasumi)",

        // Domain D: Kernel Base / SELinux / ABI
        "ksu_appzygote_selinux" to "AppZygote (u:r:app_zygote) SELinux Policy & fake_status Oracle",
        "ksu_cross_process_diff" to "Tri-Process View Diff (Main 10xxx ↔ AppZygote 90xxx ↔ Isolated 99xxx)",
        "ksu_prop_integrity" to "Property Info Trie Diff / Bump-Alloc Order / Immutable ro.* serial Audit",
        "ksu_kernel_anchor" to "auxv AT_ENTRY / [vdso] Version Anchor / MIDR_EL1 Cross-Check",
        "ksu_abi_oracle" to "Kernel ABI Guard Page & execveat Precedence Oracle",
        "ksu_selinux" to "SELinux Enforcing State & Status Split-Brain Audit",
        "ksu_apatch_truncate" to "APatch __NR_truncate(45) Dual-Mode Oracle",
        "ksu_jailbreak_chronometer" to "KSU Jailbreak Mode Timestamp Cliff & Soft-Reboot Generation Oracle (J6/J7)",
        "native_engine_error" to "Native Probe Engine Status",
    )

    private val englishCleanSummaries: Map<String, String> = mapOf(
        "att_chain_root" to "Certificate chain signatures & AKI↔SKI verified, anchored to official hardware root.",
        "att_multikey_matrix" to "EC×2 / RSA-2048 / StrongBox 4D declaration and intermediate CA isolation verified.",
        "att_attest_key_split" to "AttestKey dual-engine consistency, mixed-purpose rejection, and cross-level isolation passed.",
        "att_der_structure" to "KeyDescription canonical DER tag ordering and Tag 709/724 checks passed.",
        "att_device_props_gpu" to "Device properties attestation (Tag 710–717) and Vulkan physical GPU properties align.",
        "att_binder_aidl" to "IKeystoreService and TEE/StrongBox SecurityLevel AIDL hashes align with singleton handles.",
        "att_rot_vbmeta" to "Hardware RootOfTrust, vbmeta digests, and co-partition security patch levels align.",
        "att_sentinel_immutability" to "Persistent sentinel key chain matches across sessions and passed live signing.",
        "att_keymint_bounds" to "128B/129B challenge bounds, single-use enforcement, X25519, and import boundary passed.",
        "att_strongbox_limits" to "StrongBox rejected all forbidden algorithms cleanly.",
        "att_rkp_crl_egreen" to "RKP ProvisioningInfo, Google CRL, API 36 MODULE_HASH/APEX closure, and boot-state classification verified.",
        "att_omk_binder_oracle" to "Keystore2 operation handle lifecycle, exception provenance, EARLY_BOOT_ONLY, and AES-GCM latency match hardware.",
        "zygisk_linker_lifo" to "UI-less isolated process LinkerBlockAllocator and anonymous executable mappings are clean.",
        "hma_settings_install_src" to "SettingsProvider, Bionic init.svc.adbd, and read-only system InstallSource signatures align.",
        "hma_multiservice_matrix" to "PMS equivalence classes, WebView/Home/MediaProvider, and core system UID anchors are consistent.",
        "hma_prio_anchors" to "Core live system anchor UIDs (system_server / MediaProvider / Launcher) respond normally.",
        "zygisk_art_method" to "No pure-Java framework methods or Resources/TypedArray constructors exhibit tampering.",
        "zygisk_binder_proxy" to "PackageManager, ActivityThread.sPackageManager, and KeyStore proxies match system classes.",
        "zygisk_art_loader" to "ClassLoader hierarchy and call stack show no injected modules.",
        "zn_lsp_sepolicy_oracle" to "Kernel SEPolicy contains no unshare_lock_file, lsposed_file, or CTS neverallow violations.",
        "zygisk_sigaction" to "All active signal handlers and sigaltstack resolve inside registered file-backed .so segments.",
        "ksu_fdinfo_oracle" to "All RO O_PATH /proc/self/fdinfo mnt_id/ino and fstatfs f_fsid match statx and mountinfo.",
        "tosya_kernel_hiding" to "Profile↔Data mirror and AppZygote cgroup.events(populated=1)↔getpriority selective checks are consistent.",
        "tosya_find_user_step" to "No selective positive Tosya find_user <10000 step cliff detected across absent UIDs.",
        "kasumi_dir_lseek" to "All RO parent directories preserve POSIX SEEK_END idempotency, lseek(12), and native d_off.",
        "kasumi_inotify_fdinfo" to "All RO inotify fdinfo watches match statx sdev/ino and preserve exportfs fhandle-bytes.",
        "ksu_appzygote_selinux" to "AppZygote 5D SELinux cross-check, avd.seqno, and status deep ABI show no anomalies.",
        "ksu_cross_process_diff" to "Read-only partition mount/content views and AppZygote cgroup↔getpriority align across all three processes.",
        "ksu_jailbreak_chronometer" to "selinux/enforce VFS timestamps and init.svc.zygote/surfaceflinger serials match stock cold boot.",
    )

    private val chineseCleanSummaries: Map<String, String> = mapOf(
        "zygisk_smaps" to "预加载核心 ELF 的 PT_GNU_RELRO、.text 脏页、ARMv9 BTI 与 VMA 结构完整。",
        "zygisk_atexit" to "Bionic atexit 回调指针全部落入已注册文件映射 .so，重压实代数一致。",
        "zygisk_anon_elf" to "VMA↔Linker 三向闭环完整，未发现匿名隐身 ELF 或三段式拓扑。",
        "zygisk_elf_text" to "核心运行时 ELF 的 .text 内存代码段与磁盘镜像逐字节一致。",
        "zygisk_elf_got" to "全量已加载 ELF 的 PLT/GOT 与 GLOB_DAT 槽位均指向已注册系统 .so 合法入口。",
        "zygisk_env" to "进程 FD、密封 memfd、对端 Socket 与线程状态均无注入痕迹。",
        "zygisk_cfi_shadow" to "CFI Shadow 常驻页完整，无脱离已注册 DSO 的孤立未校验粒度。",
        "lsp_dex2oat_oracle" to "未检出活跃 @lsp_dex2oat 抽象 Socket、dex2oat 包装挂载或降级属性。",
        "zygisk_sigaction" to "全部活跃信号处理器与 sigaltstack 均落入已注册文件映射 .so 代码段。",
        "ksu_priority_inline" to "系统与应用 UID 的 getpriority/setpriority(-20) 双向校验一致。",
        "tosya_kernel_hiding" to "隔离进程 Profile↔Data 目录镜像与 AppZygote cgroup.events(populated=1)↔getpriority 选择性活体校验均一致。",
        "tosya_find_user_step" to "getpriority(-ESRCH) 在 UID 10000 边界无 Tosya 选择性正向阶跃特征。",
        "ksu_erofs_statx" to "全部纯 EROFS 只读文件均保持 0x14 驱动属性掩码、IMMUTABLE、无 BTIME 与物理 inode 上界。",
        "ksu_erofs_dirent" to "EROFS 目录 getdents64 物理布局（d_off/字典序/nlink/d_ino）与 O_PATH 真实路径完整。",
        "ksu_vfs_mmap_w_ok" to "隔离子进程 mmap/maps/xattr 四维互证与 faccessat(W_OK)=-EROFS 校验通过。",
        "ksu_renameat2_tmpfs" to "全部只读分区父子目录 renameat2(276) 均返回 -EROFS，无 tmpfs 骨架。",
        "ksu_mount_topo" to "挂载矩阵、STATX_MNT_ID(_UNIQUE) 与 OEM 只读 Overlay 语义一致。",
        "ksu_global_residue" to "无非标 debugfs、/proc|/sys tmpfs 遮蔽、maps 幽灵分裂或 Zygote 零脏页内容裂脑。",
        "ksu_fdinfo_oracle" to "全部只读 O_PATH 句柄的 fdinfo mnt_id/ino 与 fstatfs f_fsid 均与 statx/mountinfo 一致。",
        "kasumi_dir_lseek" to "全部只读系统父目录均保持 POSIX SEEK_END 幂等、lseek(12) 与原生 d_off 物理格式。",
        "kasumi_inotify_fdinfo" to "全部只读 inotify fdinfo 均与 statx sdev/ino 对齐且保留 exportfs fhandle-bytes。",
        "ksu_prop_integrity" to "属性共享内存域、prop_area 分配序与安全只读 ro.* 写计数全部完整。",
        "ksu_kernel_anchor" to "auxv AT_ENTRY、[vdso] 内核版本锚点与 EL0 MIDR_EL1 硬件标识完全一致。",
        "ksu_abi_oracle" to "全部 7 项内核系统调用 ABI 优先级与哨兵页预言机均符合原生 Linux 语义。",
        "ksu_selinux" to "SELinux Enforcing MAC 强制校验通过（所有可读 selinuxfs 节点均返回 EACCES）。",
        "ksu_apatch_truncate" to "__NR_truncate(45) 在负长度参数下正常短路返回，无 APatch 超级调用特征。",
    )

    private fun containsCjk(text: String): Boolean = text.any { ch ->
        ch in '\u4E00'..'\u9FFF' || ch in '\u3400'..'\u4DBF'
    }

    fun title(finding: HoneyBadgerFinding, isZh: Boolean): String {
        if (isZh) return finding.title
        return englishTitles[finding.id] ?: finding.title
    }

    fun summary(finding: HoneyBadgerFinding, isZh: Boolean): String {
        val raw = finding.summary
        if (isZh) {
            if (!containsCjk(raw) && finding.verdict == "CLEAN") {
                return chineseCleanSummaries[finding.id] ?: raw
            }
            return raw
        }
        if (!containsCjk(raw)) return raw
        return when (finding.verdict) {
            "CLEAN" -> {
                if (finding.id == "att_sentinel_immutability" && raw.contains("初始化")) {
                    "Initialized persistent sentinel anchor (future sessions will verify immutability)."
                } else {
                    englishCleanSummaries[finding.id] ?: "All invariant checks passed for ${finding.id}."
                }
            }
            "UNAVAILABLE" -> "Probe unavailable or skipped on this device/ROM (see evidence & raw telemetry below)."
            "SUSPICIOUS" -> "Heuristic signal triggered (+${finding.score}); inspect core evidence & raw telemetry below."
            else -> "Hard invariant anomaly detected (T${finding.tier}, +${finding.score}); inspect core evidence & raw telemetry below."
        }
    }
}
