package com.scdetector.app.ui.i18n

import android.content.res.Configuration
import com.scdetector.app.HoneyBadgerFinding

/**
 * Provides clean bilingual (English / Simplified Chinese) localization for all 53 probe titles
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
        // Domain A: Hardware Attestation & Keystore
        "att_chain_root" to "Certificate Chain Signature & Hardware Root Anchor",
        "att_multikey_matrix" to "Multi-Key Matrix & StrongBox/VINTF Consistency",
        "att_attest_key_split" to "AttestKey Dual-Engine Consistency & Level Isolation",
        "att_der_structure" to "Attestation Canonical DER & Extension Tag Audit",
        "att_device_props_gpu" to "Device Properties Attestation & Physical GPU Check",
        "att_binder_aidl" to "Native Keystore2 AIDL Metadata & Handle Singleton",
        "att_rot_vbmeta" to "RootOfTrust Digest & Co-Partition Patch Alignment",
        "att_sentinel_immutability" to "Persistent Sentinel Key Chain Immutability",
        "att_keymint_bounds" to "KeyMint Protocol Bounds & Single-Use Enforcement",
        "att_strongbox_limits" to "StrongBox Forbidden Algorithms & Hardware Limits",
        "att_rkp_crl_egreen" to "RKP Provisioning, CRL & Boot-State Classification",
        "att_omk_binder_oracle" to "Keystore2 Operation Handle & Exception Chain Audit",
        "att_vts_char_wrap_diff" to "Key Characteristics Closure & Wrapped-Import Differential",
        "att_soter_protocol_audit" to "Biometric Key Service Protocol & Boundary Audit",

        // Domain B: Runtime, Process Memory & System Services
        "zygisk_smaps" to "Core ELF Dirty Pages, PT_GNU_RELRO & BTI Integrity",
        "zygisk_atexit" to "Bionic atexit Callback Legality & Recompaction Audit",
        "zygisk_anon_elf" to "VMA↔Linker Closure, Stealth ELF & JIT Audit",
        "zygisk_elf_text" to "Core ELF .text Disk-vs-Memory Byte Integrity",
        "zygisk_elf_got" to "Full ELF PLT/GOT & GLOB_DAT Ownership Audit",
        "zygisk_env" to "Process FD, Sealed memfd, Peer Socket & Thread Audit",
        "zygisk_linker_lifo" to "Isolated Process Linker Allocator & Anon Exec Audit",
        "hma_settings_install_src" to "Debug Settings Consistency & InstallSource Closure",
        "hma_multiservice_matrix" to "Cross-Service Package Visibility & PMS Monotonicity",
        "zygisk_art_method" to "Runtime Method Native-Flag & Constructor Integrity",
        "zygisk_binder_proxy" to "System Service Binder & Manager Proxy Integrity",
        "zygisk_art_loader" to "ClassLoader Hierarchy & Reflective Call-Stack Audit",
        "zn_lsp_sepolicy_oracle" to "Global SELinux Policy Types & CTS neverallow Audit",
        "zygisk_cfi_shadow" to "CFI Shadow Zero-Residue Integrity Audit",
        "lsp_dex2oat_oracle" to "Dex2Oat Abstract Socket & Compiler Flags Audit",
        "zygisk_sigaction" to "Signal Handler Ownership & sigaltstack Closure",
        "ksu_priority_inline" to "User Priority Syscall Bidirectional Consistency",
        "hma_prio_anchors" to "Live System Anchor UID Priority Query Audit",
        "tosya_kernel_hiding" to "Isolated Profile Mirror & Live Cgroup Consistency",
        "tosya_find_user_step" to "User Priority Threshold Boundary Step Anomaly",
        "early_io_accounting" to "Early Process I/O Accounting & Channel Audit",
        "pkg_installer_oracle" to "Package Installer Session & Sideload Ledger Audit",
        "pkg_visibility_correlator" to "Package Visibility Timing & Storage Metadata Audit",
        "cross_service_pkg_oracle" to "Cross-Service Package Visibility & System Ledger Audit",

        // Domain C: Mount Topology & VFS Integrity
        "ksu_erofs_statx" to "Read-Only Partition Metadata & Synthetic Inode Audit",
        "ksu_vfs_mmap_w_ok" to "Isolated Fork Read-Only Mapping & Write-Check Audit",
        "ksu_erofs_dirent" to "Read-Only Directory Layout & Real Path Audit",
        "ksu_renameat2_tmpfs" to "Cross-Mount Rename Boundary & tmpfs Skeleton Audit",
        "ksu_mount_topo" to "Mount Topology, Mount-ID Gaps & Overlay Audit",
        "ksu_global_residue" to "Global Mount Residue & Preloaded Page Content Audit",
        "ksu_fdinfo_oracle" to "FD Mount-ID/Inode & Filesystem Metadata Consistency",
        "kasumi_dir_lseek" to "Read-Only Directory Seek Idempotency & Cursor Audit",
        "kasumi_inotify_fdinfo" to "Inotify Backing Device/Inode & File-Handle Audit",

        // Domain D: Kernel Base, SELinux & ABI
        "ksu_appzygote_selinux" to "AppZygote SELinux Policy & Status Page Consistency",
        "ksu_cross_process_diff" to "Tri-Process Read-Only Mount & View Diff Audit",
        "ksu_prop_integrity" to "Property Shared-Memory Trie & Read-Only Serial Audit",
        "ksu_kernel_anchor" to "Entry Anchor, vDSO Kernel Version & CPU-ID Check",
        "ksu_abi_oracle" to "Kernel Syscall ABI Precedence & Guard Page Audit",
        "ksu_selinux" to "SELinux Enforcing State & Policy Interface Audit",
        "ksu_apatch_truncate" to "Negative-Length Truncate Syscall Boundary Audit",
        "ksu_jailbreak_chronometer" to "Policy Timestamp Cliff & Soft-Reboot Generation Audit",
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
        "att_vts_char_wrap_diff" to "Attestation levels match Keystore2 TEE characteristics across algorithms; wrapped-key import and single-use differentials are consistent.",
        "att_soter_protocol_audit" to "Biometric hardware key signature root, auth enforcement, parameter boundaries, and cross-UID device ID checks are consistent.",
        "zygisk_linker_lifo" to "UI-less isolated process LinkerBlockAllocator and anonymous executable mappings are clean.",
        "hma_settings_install_src" to "SettingsProvider, Bionic init.svc.adbd, and read-only system InstallSource signatures align.",
        "hma_multiservice_matrix" to "PMS equivalence classes, WebView/Home/MediaProvider, and core system UID anchors are consistent.",
        "hma_prio_anchors" to "Core live system anchor UIDs (system_server / MediaProvider / Launcher) respond normally.",
        "zygisk_art_method" to "No pure-Java framework methods or Resources/TypedArray constructors exhibit tampering.",
        "zygisk_binder_proxy" to "PackageManager, ActivityThread.sPackageManager, and KeyStore proxies match system classes.",
        "zygisk_art_loader" to "ClassLoader hierarchy and call stack show no injected modules.",
        "zn_lsp_sepolicy_oracle" to "Kernel SEPolicy contains no non-stock file types or CTS neverallow violations.",
        "zygisk_sigaction" to "All active signal handlers and sigaltstack resolve inside registered file-backed .so segments.",
        "ksu_fdinfo_oracle" to "All RO O_PATH /proc/self/fdinfo mnt_id/ino and fstatfs f_fsid match statx and mountinfo.",
        "tosya_kernel_hiding" to "Isolated Profile↔Data mirror and AppZygote cgroup.events(populated=1)↔getpriority checks are consistent.",
        "tosya_find_user_step" to "No selective positive threshold step anomaly detected at UID 10000 across absent UIDs.",
        "early_io_accounting" to "Early main-thread I/O accounting, dead-thread conservation, and pure-ioctl Binder channel baseline collected.",
        "pkg_installer_oracle" to "PackageInstaller 3-point calibration and sideload ledger audit passed with zero high-risk packages found.",
        "pkg_visibility_correlator" to "Binder query timing distribution, /data/app VFS metadata, and external storage cross-checks are consistent.",
        "cross_service_pkg_oracle" to "Cross-service package visibility channels and multi-OEM system configuration ledgers passed self-calibration with zero high-risk anomalies.",
        "kasumi_dir_lseek" to "All RO parent directories preserve POSIX SEEK_END idempotency, lseek(12), and native d_off.",
        "kasumi_inotify_fdinfo" to "All RO inotify fdinfo watches match statx sdev/ino and preserve exportfs fhandle-bytes.",
        "ksu_appzygote_selinux" to "AppZygote 5D SELinux cross-check, avd.seqno, and status deep ABI show no anomalies.",
        "ksu_cross_process_diff" to "Read-only partition mount and directory/file views align across all three processes.",
        "ksu_jailbreak_chronometer" to "selinux/enforce VFS timestamps and init.svc.zygote/surfaceflinger serials match stock cold boot.",
    )

    private val chineseCleanSummaries: Map<String, String> = mapOf(
        "zygisk_smaps" to "预加载核心共享库的 PT_GNU_RELRO、.text 脏页、ARMv9 BTI 与 VMA 结构完整。",
        "zygisk_atexit" to "进程退出回调指针全部落入已注册文件映射共享库，重压实代数一致。",
        "zygisk_anon_elf" to "内存映射与链接器闭环完整，未发现匿名隐身镜像或异常三段拓扑。",
        "zygisk_elf_text" to "核心运行时共享库的代码段与磁盘镜像逐字节一致。",
        "zygisk_elf_got" to "全量已加载共享库的 PLT/GOT 与 GLOB_DAT 槽位均指向合法入口。",
        "zygisk_env" to "进程句柄、密封匿名内存文件、对端套接字与线程状态均正常。",
        "zygisk_cfi_shadow" to "控制流完整性影子页常驻区域完整，无孤立未校验粒度残影。",
        "lsp_dex2oat_oracle" to "未检出异常编译守护抽象套接字、编译程序包装挂载或异常降级参数。",
        "zygisk_sigaction" to "全部活跃信号处理器与备用信号栈均落入已注册文件映射代码段。",
        "ksu_priority_inline" to "系统与应用 UID 的优先级查询与设置双向校验一致。",
        "tosya_kernel_hiding" to "隔离视角配置目录镜像与活体 cgroup↔getpriority 选择性校验均一致。",
        "tosya_find_user_step" to "不存在 UID 在 10000 边界处的优先级查询响应无选择性正向阶跃异常。",
        "early_io_accounting" to "已完成早期主线程读写记账、幽灵线程守恒差与纯 ioctl 通道基线采样。",
        "pkg_installer_oracle" to "安装会话三点自校准与侧载记录校验通过，未发现高风险特权或注入管理包。",
        "pkg_visibility_correlator" to "Binder 查询时序分布、/data/app 文件系统元数据与外部存储交叉核验均未发现隐藏异常。",
        "cross_service_pkg_oracle" to "跨服务包可见性通道与多品牌系统配置账本自校准通过，未发现高风险隐藏包或篡改异常。",
        "ksu_erofs_statx" to "全部只读分区文件均保持原生驱动元数据属性、不可变位与合法节点上界。",
        "ksu_erofs_dirent" to "只读目录物理布局（偏移、字典序、链接数、节点号）与真实路径一致。",
        "ksu_vfs_mmap_w_ok" to "隔离子进程只读映射四维互证与写权限拒绝 (-EROFS) 校验通过。",
        "ksu_renameat2_tmpfs" to "全部只读父子目录跨重命名均返回 -EROFS，无异常临时骨架目录。",
        "ksu_mount_topo" to "挂载拓扑、挂载标识间隙与只读叠加挂载语义一致。",
        "ksu_global_residue" to "无非标调试文件系统、特殊目录遮蔽、设备分裂或预加载页内容异常。",
        "ksu_fdinfo_oracle" to "全部只读句柄的挂载标识、节点号与文件系统标识均与元数据一致。",
        "kasumi_dir_lseek" to "全部只读系统父目录均保持定位幂等性、常规偏移定位与原生目录游标格式。",
        "kasumi_inotify_fdinfo" to "全部只读事件监控句柄的底层设备号、节点号与文件句柄信息均一致。",
        "ksu_prop_integrity" to "属性共享内存域、属性块分配序与不可变只读属性写计数均正常。",
        "ksu_kernel_anchor" to "进程入口锚点、内核版本信息与处理器硬件标识完全一致。",
        "ksu_abi_oracle" to "全部内核系统调用 ABI 优先级与哨兵页校验均符合原生语义。",
        "ksu_selinux" to "安全强制模式校验通过（非特权沙盒访问策略只读节点均被拒绝）。",
        "ksu_apatch_truncate" to "负长度截断系统调用均按原生语义正常短路返回，无异常超级调用特征。",
    )

    private val neutralDisplayIds: Map<String, String> = mapOf(
        "att_omk_binder_oracle" to "att_binder_lifecycle",
        "att_vts_char_wrap_diff" to "att_char_wrap_diff",
        "att_soter_protocol_audit" to "biometric_key_protocol",
        "hma_settings_install_src" to "debug_settings_install_src",
        "hma_multiservice_matrix" to "multiservice_pkg_matrix",
        "hma_prio_anchors" to "live_anchor_prio",
        "zn_lsp_sepolicy_oracle" to "sepolicy_neverallow_audit",
        "lsp_dex2oat_oracle" to "dex2oat_socket_audit",
        "tosya_kernel_hiding" to "isolated_profile_cgroup",
        "tosya_find_user_step" to "prio_threshold_step",
        "kasumi_dir_lseek" to "vfs_dir_lseek",
        "kasumi_inotify_fdinfo" to "vfs_inotify_fdinfo",
        "ksu_apatch_truncate" to "abi_truncate_boundary",
        "ksu_jailbreak_chronometer" to "policy_timestamp_chronometer",
        "ksu_erofs_statx" to "vfs_ro_metadata",
        "ksu_erofs_dirent" to "vfs_ro_dirent",
        "ksu_vfs_mmap_w_ok" to "vfs_ro_mmap_w_ok",
        "ksu_renameat2_tmpfs" to "vfs_rename_boundary",
        "ksu_mount_topo" to "vfs_mount_topology",
        "ksu_global_residue" to "vfs_global_residue",
        "ksu_fdinfo_oracle" to "vfs_fdinfo_consistency",
        "ksu_appzygote_selinux" to "appzygote_selinux_status",
        "ksu_cross_process_diff" to "tri_process_view_diff",
        "ksu_prop_integrity" to "prop_area_integrity",
        "ksu_kernel_anchor" to "kernel_entry_anchor",
        "ksu_abi_oracle" to "kernel_abi_guard",
        "ksu_selinux" to "selinux_enforcing_audit",
        "ksu_priority_inline" to "user_prio_consistency",
        "zygisk_smaps" to "elf_smaps_relro_bti",
        "zygisk_atexit" to "bionic_atexit_audit",
        "zygisk_anon_elf" to "vma_linker_closure",
        "zygisk_elf_text" to "core_elf_text_audit",
        "zygisk_elf_got" to "full_elf_got_audit",
        "zygisk_env" to "proc_fd_memfd_env",
        "zygisk_linker_lifo" to "isolated_linker_alloc",
        "zygisk_cfi_shadow" to "cfi_shadow_integrity",
        "zygisk_sigaction" to "sigaction_ownership",
        "zygisk_art_method" to "runtime_method_ctor",
        "zygisk_binder_proxy" to "service_binder_proxy",
        "zygisk_art_loader" to "classloader_stack_audit",
    )

    fun displayId(finding: HoneyBadgerFinding): String =
        neutralDisplayIds[finding.id] ?: finding.id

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
            "CLEAN" -> when {
                finding.id == "att_sentinel_immutability" && raw.contains("初始化") ->
                    "Initialized persistent sentinel anchor (future sessions will verify immutability)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("SPOOFED_GREEN") ->
                    "RKP, Google CRL, and API 36 MODULE_HASH passed locally, but another Domain A hard break downgraded classification to SPOOFED_GREEN (eGreen)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "RKP, Google CRL, and API 36 MODULE_HASH passed, but the hardware root is unpinned — classified as UNPINNED_OEM_ROOT (not NATIVE_GREEN)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("其他探针触发硬性破绽") ->
                    "RKP, Google CRL, and API 36 MODULE_HASH passed locally, but another Domain A probe hit a hard anomaly (boot-state classification downgraded)."
                finding.id == "att_rot_vbmeta" && raw.contains("SELF_SIGNED_YELLOW") ->
                    "Locked custom-AVB (SELF_SIGNED_YELLOW) hardware RootOfTrust, vbmeta digests, and co-partition security patch levels align."
                finding.id == "tosya_kernel_hiding" &&
                    (raw.contains("全局同级 UID 优先级阻断") || raw.contains("已由 B6 负责检出")) ->
                    "No selective per-UID hiding detected (global blanket peer-UID getpriority blocking observed; handled by B6)."
                else -> englishCleanSummaries[finding.id] ?: "All invariant checks passed for ${finding.id}."
            }
            "UNAVAILABLE" -> when {
                finding.id == "att_chain_root" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Chain signatures and CA constraints passed, but Huawei/Honor OEM root SHA-256 is not yet pinned (UNPINNED_OEM_ROOT)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Hardware root is unpinned (UNPINNED_OEM_ROOT); RKP/CRL/boot-state root verification unavailable."
                else -> "Probe unavailable or skipped on this device/ROM (see evidence & raw telemetry below)."
            }
            "SUSPICIOUS" -> "Heuristic signal triggered (+${finding.score}); inspect core evidence & raw telemetry below."
            else -> "Hard invariant anomaly detected (T${finding.tier}, +${finding.score}); inspect core evidence & raw telemetry below."
        }
    }
}
