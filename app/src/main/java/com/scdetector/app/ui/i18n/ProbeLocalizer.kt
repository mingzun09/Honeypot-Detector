package com.scdetector.app.ui.i18n

import android.content.res.Configuration
import com.scdetector.app.HoneyBadgerFinding

/**
 * Provides clean bilingual (English / Simplified Chinese) localization for all 43 probe titles
 * and user-facing probe summaries, automatically following the active system Locale while keeping
 * raw forensic evidence strings intact.
 */
object ProbeLocalizer {

    fun isChinese(config: Configuration): Boolean {
        val locale = config.locales[0]
        return locale.language.equals("zh", ignoreCase = true)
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
        "att_keymint_bounds" to "KeyMint Protocol Bounds (128B/129B/4KB · Single-Use · OAEP/X25519/Ed25519)",
        "att_strongbox_limits" to "StrongBox Forbidden Algorithms & Concurrent Slot/LRU Eviction",
        "att_rkp_crl_egreen" to "RKP ProvisioningInfo / Google CRL / eGreen vs fOrange & API 36 MODULE_HASH",
        "att_omk_binder_oracle" to "Keystore2 Synthetic Handle & Exception Chain Honeypot Oracle (OhMyKeymint)",

        // Domain B: Zygisk / Bionic / ART / HMA-OSS
        "zygisk_smaps" to "Core ELF smaps CoW Dirty Pages / PT_GNU_RELRO / ARMv9 BTI",
        "zygisk_atexit" to "Bionic atexit Callback Integrity & Recompaction Algebra",
        "zygisk_anon_elf" to "VMA↔Linker Closure / Stealth ELF / Anti-Spoof JIT Audit",
        "zygisk_elf_text" to "Core ELF .text Disk-vs-Memory Byte Comparison (Dobby/Inline)",
        "zygisk_elf_got" to "Full ELF PLT/GOT Ownership Audit (YukiPLT/LSPlt/ReZygisk)",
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
        "ksu_priority_inline" to "find_user Inline Hook & Bidirectional getpriority Probe (fgetpriority)",
        "hma_prio_anchors" to "Live System Anchor UID (MediaProvider/Launcher) vs fgetpriority",

        // Domain C: VFS / Meta-Modules / Mount Topology
        "ksu_erofs_statx" to "Read-Only EROFS statx Driver-Layer Metadata Fingerprint (NoMount/Kasumi)",
        "ksu_vfs_mmap_w_ok" to "Isolated Fork mmap 4D Cross-Verify & faccessat(W_OK) Oracle",
        "ksu_erofs_dirent" to "EROFS getdents64 Physical Layout & O_PATH Real Path Audit",
        "ksu_renameat2_tmpfs" to "renameat2 Cross-vfsmount Oracle & tmpfs Skeleton Audit",
        "ksu_mount_topo" to "Mount Matrix / STATX_MNT_ID_UNIQUE / OEM Overlay Semantics",
        "ksu_global_residue" to "Global Post-umount Residue (debugfs / tmpfs Masking / Zygote maps)",

        // Domain D: Kernel Base / SELinux / ABI
        "ksu_appzygote_selinux" to "AppZygote (u:r:app_zygote) SELinux Policy & fake_status Oracle",
        "ksu_cross_process_diff" to "Tri-Process View Diff (Main 10xxx ↔ AppZygote 90xxx ↔ Isolated 99xxx)",
        "ksu_prop_integrity" to "Property Info Trie Diff / Immutable ro.* serial / adb_root Audit",
        "ksu_kernel_anchor" to "auxv AT_ENTRY / [vdso] Version Anchor / MIDR_EL1 Cross-Check",
        "ksu_abi_oracle" to "Kernel ABI Guard Page & execveat Precedence Oracle",
        "ksu_selinux" to "SELinux Enforcing State & Status Split-Brain Audit",
        "ksu_apatch_truncate" to "APatch __NR_truncate(45) Dual-Mode Oracle",
        "ksu_jailbreak_chronometer" to "KSU Jailbreak Mode Timestamp Cliff & Soft-Reboot Generation Oracle (J6/J7)",
    )

    private val englishCleanSummaries: Map<String, String> = mapOf(
        "att_chain_root" to "Certificate chain signatures & AKI↔SKI verified, anchored to official hardware root.",
        "att_multikey_matrix" to "EC×2 / RSA-2048 / StrongBox 4D declaration and intermediate CA isolation verified.",
        "att_attest_key_split" to "AttestKey dual-engine consistency, mixed-purpose rejection, and cross-level isolation passed.",
        "att_der_structure" to "KeyDescription canonical DER tag ordering and Tag 709/724 checks passed.",
        "att_device_props_gpu" to "Device properties attestation (Tag 710–717) and Vulkan physical GPU properties align.",
        "att_binder_aidl" to "IKeystoreService and TEE/StrongBox SecurityLevel AIDL hashes align with singleton handles.",
        "att_rot_vbmeta" to "Hardware RootOfTrust, vbmeta digests, and co-partition security patch levels align.",
        "att_sentinel_immutability" to "Persistent sentinel key chain matches across sessions (no silent ReAttest mutation).",
        "att_keymint_bounds" to "128B/129B challenge bounds, single-use enforcement, and X25519/Ed25519 checks passed.",
        "att_strongbox_limits" to "StrongBox rejected all forbidden algorithms with normal concurrent hardware slot behavior.",
        "att_rkp_crl_egreen" to "RKP ProvisioningInfo, Google CRL (1,822 entries), API 36 MODULE_HASH, and boot-state classification verified.",
        "att_omk_binder_oracle" to "Keystore2 operation handle lifecycle, Binder exception provenance, and 16B AES-GCM latency match native hardware.",
        "zygisk_linker_lifo" to "UI-less isolated process LinkerBlockAllocator and anonymous executable mappings are clean.",
        "hma_settings_install_src" to "SettingsProvider, Bionic init.svc.adbd, and read-only system InstallSource signatures align.",
        "hma_multiservice_matrix" to "PMS equivalence classes, WebView service, and core system UID anchors are consistent.",
        "hma_prio_anchors" to "Core live system anchor UIDs (system_server / MediaProvider / Launcher) respond normally.",
        "zygisk_art_method" to "No pure-Java framework methods or Resources/TypedArray constructors exhibit tampering.",
        "zygisk_binder_proxy" to "PackageManager, Binder, and KeyStore proxies match expected system classes.",
        "zygisk_art_loader" to "ClassLoader hierarchy and reflective call stack show no injected modules.",
        "zn_lsp_sepolicy_oracle" to "Kernel SEPolicy contains no unshare_lock_file, lsposed_file, or CTS neverallow violations.",
        "zygisk_cfi_shadow" to "CFI shadow resident pages contain zero orphan kUncheckedShadow granules outside registered DSOs.",
        "lsp_dex2oat_oracle" to "No active @lsp_dex2oat abstract UNIX socket or dex2oat wrapper/flags detected.",
        "ksu_appzygote_selinux" to "AppZygote 5D SELinux cross-check, avd.seqno, and status deep ABI show no anomalies.",
        "ksu_cross_process_diff" to "Read-only partition mount views match across Main, AppZygote, and Isolated processes.",
        "ksu_jailbreak_chronometer" to "selinux/enforce VFS timestamps and init.svc.zygote/surfaceflinger serials match stock cold boot.",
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
        if (isZh || !containsCjk(raw)) return raw
        return when (finding.verdict) {
            "CLEAN" -> englishCleanSummaries[finding.id] ?: "All invariant checks passed for ${finding.id}."
            "UNAVAILABLE" -> "Probe unavailable or skipped on this device/ROM (see evidence & raw telemetry below)."
            "SUSPICIOUS" -> "Heuristic signal triggered (+${finding.score}); inspect core evidence & raw telemetry below."
            else -> "Hard invariant anomaly detected (T${finding.tier}, +${finding.score}); inspect core evidence & raw telemetry below."
        }
    }
}
