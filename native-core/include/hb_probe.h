#ifndef HB_PROBE_H
#define HB_PROBE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HB_MAX_FINDINGS 64

typedef enum {
    HB_VERDICT_CLEAN       = 0,
    HB_VERDICT_SUSPICIOUS  = 1,
    HB_VERDICT_DETECTED    = 2,
    HB_VERDICT_UNAVAILABLE = 3
} hb_verdict_t;

typedef enum {
    HB_ISO_IN_PROC   = 0, /* Consolidated read-only or safe in-process */
    HB_ISO_FORK      = 1, /* Disposable fork() child (0 parent pollution) */
    HB_ISO_PROC_SVC  = 2, /* Dedicated Android Service process */
    HB_ISO_LATCHED   = 3  /* End-of-run single-shot latched */
} hb_iso_mode_t;

typedef enum {
    HB_OPT_RAW_EVIDENCE = (1u << 0), /* Populate rawEvidence JSON per finding */
    HB_OPT_NO_POLLUTE   = (1u << 1), /* Skip irreversible in-proc mutations */
    HB_OPT_FORK_B2      = (1u << 2), /* Allow CLI fork() execution for B2 */
    HB_OPT_ALLOW_REPLAY = (1u << 3)  /* Allow latched replay */
} hb_opt_flags_t;

/* Native probe selection bitmask (0 = run all enabled Batch 1+ native probes) */
#define HB_P_B1      (1u << 0)  /* smaps 3D + PT_GNU_RELRO CoW + ARMv9 BTI */
#define HB_P_B3      (1u << 1)  /* [anon:atexit handlers] ptr legality + g_array */
#define HB_P_B4      (1u << 2)  /* VMA<->dl_iterate_phdr closed loop + JIT + anon ELF */
#define HB_P_B5      (1u << 3)  /* Full GOT + .text + sealed memfd/SO_PEERCRED/env */
#define HB_P_C5      (1u << 4)  /* mountinfo/mounts/mountstats + STATX_MNT_ID_UNIQUE */
#define HB_P_C6      (1u << 5)  /* non-std debugfs T1 + Zygote maps split + loop + CleanNs */
#define HB_P_D3      (1u << 6)  /* property_info vs disk *_property_contexts + ro.* serial */
#define HB_P_D4      (1u << 7)  /* auxv AT_ENTRY + [vdso] .note.Linux + cpu_spoof */
#define HB_P_C1      (1u << 8)  /* EROFS statx driver fingerprint (mask/IMMUTABLE/BTIME) */
#define HB_P_C3      (1u << 9)  /* EROFS getdents64 (d_off/hm/nm/lex/nlink/d_ino) + st_ctime */
#define HB_P_C2      (1u << 10) /* fork() mmap->maps + mincore + faccessat(W_OK) + xattr */
#define HB_P_C4      (1u << 11) /* renameat2(-EXDEV/-EROFS) + tmpfs BOGO_DIRENT + ext storage */
#define HB_P_B6      (1u << 12) /* getpriority/setpriority(-20) profile-aware find_user */
#define HB_P_D2S     (1u << 13) /* SELinux active enforcement + status read vs mmap(g_pg) */
#define HB_P_D1A     (1u << 14) /* fork() guard-page ABI oracles incl. execveat(281) */
#define HB_P_D5      (1u << 15) /* fork() APatch __NR_truncate(45) dual-mode (<6.7 / >=6.7) */
#define HB_P_B10     (1u << 16) /* ZN-2 [anon:cfi shadow] mincore zero-residue audit */
#define HB_P_B11     (1u << 17) /* LSP-B1/B3 @lsp_dex2oat<stat_hex> socket oracle & dex2oat */
#define HB_P_D6      (1u << 18) /* J6/J7 KSU Jailbreak Mode enforce.mtime cliff & soft_reboot serials */
#define HB_P_C7      (1u << 19) /* Phase 1 O_PATH /proc/self/fdinfo mnt_id/ino <-> statx <-> fstatfs oracle */
#define HB_P_B12     (1u << 20) /* Phase 0 sigaction handler ownership & sigaltstack closed-loop audit */
#define HB_P_C8      (1u << 21) /* Phase 1 Kasumi SPOOF-piercing dir lseek(SEEK_END/12) + linear d_off oracle */
#define HB_P_C9      (1u << 22) /* Phase 3 Kasumi inotify_add_watch + /proc/self/fdinfo sdev/ino/fhandle oracle */
#define HB_P_B14     (1u << 23) /* Phase 4 Tier-2 Tosya find_user <10000 ABBA step-cliff oracle (TSY-H1) */

#define HB_P_ALL_NATIVE ( \
    HB_P_B1 | HB_P_B3 | HB_P_B4 | HB_P_B5 | \
    HB_P_C5 | HB_P_C6 | HB_P_D3 | HB_P_D4 | \
    HB_P_C1 | HB_P_C3 | HB_P_C2 | HB_P_C4 | \
    HB_P_B6 | HB_P_D2S | HB_P_D1A | HB_P_D5 | \
    HB_P_B10 | HB_P_B11 | HB_P_D6 | HB_P_C7 | HB_P_B12 | \
    HB_P_C8 | HB_P_C9 | HB_P_B14 )

/* Phase mask bits (0 = all phases 0..5) */
#define HB_PHASE_0 (1u << 0)
#define HB_PHASE_1 (1u << 1)
#define HB_PHASE_2 (1u << 2)
#define HB_PHASE_3 (1u << 3)
#define HB_PHASE_4 (1u << 4)
#define HB_PHASE_5 (1u << 5)

typedef struct {
    uint32_t probe_mask;     /* 0 = HB_P_ALL_NATIVE */
    uint32_t phase_mask;     /* 0 = all phases */
    uint32_t flags;          /* hb_opt_flags_t */
    const char *b2_lib_a;    /* reserved for Batch 2 B2 dummy lib A */
    const char *b2_lib_b;    /* reserved for Batch 2 B2 dummy lib B */
    int worker_tid;          /* optional self worker TID to exclude in B5 */
} hb_scan_options_t;

typedef struct {
    char id[44];
    char code[8];            /* e.g. "B1", "C1", "D5" */
    char domain[24];         /* "ksu_vfs", "ksu_abi", "zygisk_elf", "zygisk_mem" */
    char title[112];
    int tier;                /* 1 = hard deterministic invariant break, 2 = heuristic */
    int score;               /* 0..100 risk contribution */
    int phase;               /* 0..5 */
    hb_iso_mode_t iso_mode;
    uint64_t duration_us;    /* telemetry only; NEVER used for risk verdict */
    hb_verdict_t verdict;
    char summary[220];
    char evidence[360];
    size_t raw_off;          /* offset into rep->raw_arena (0 if none) */
    size_t raw_len;          /* byte length of JSON fragment in rep->raw_arena */
} hb_finding_t;

typedef struct {
    int pid;
    int ppid;
    int uid;
    int user_id;
    int seccomp_mode;
    int seccomp_filters;
    int tracer_pid;
    size_t page_size;
    int kernel_major;
    int kernel_minor;
    int has_paca;
    int has_bti;
    int has_mte;
    int has_gpu_or_webview;
    char selinux_ctx[128];
    char uname_release[128];
    char uname_version[128];

    /* KSU / VFS / ABI domain metrics */
    int mountinfo_lines;
    int mounts_lines;
    int mountstats_lines;
    int mountstats_errno;
    int ro_mount_lines;
    uint32_t ro_mount_hash;
    int mount_orphans;
    int mount_holes;
    int ro_files_scanned;
    int ro_dirs_scanned;
    int hidden_mount_hits;
    int erofs_redirect_hits;
    int dpath_leak_hits;
    int dirent_anomaly_hits;
    int renameat2_hits;
    int mmap_w_ok_hits;
    int prop_diff_hits;
    int abi_oracle_anomalies;
    int prio_sys_visible;
    int prio_app_visible;
    int selinux_enforcing_verified;

    /* Zygisk / ELF / Memory domain metrics */
    int elf_libs_checked;
    int elf_text_tamper_hits;
    int elf_got_hook_hits;
    int smaps_rx_dirty_hits;
    int smaps_relro_cow_hits;
    int smaps_bti_missing_hits;
    int smaps_anon_exec_hits;
    int smaps_vma_split_hits;
    int atexit_anomaly_hits;
    int suspicious_fd_hits;
    int suspicious_thread_hits;

    /* Unified finding list */
    int finding_count;
    hb_finding_t findings[HB_MAX_FINDINGS];

    /* Dynamic arena storing per-finding rawEvidence JSON objects */
    char *raw_arena;
    size_t raw_arena_len;
    size_t raw_arena_cap;

    /* Domain rollups */
    int ksu_tier1_hits;
    int ksu_score;
    hb_verdict_t ksu_verdict;
    char ksu_summary[240];

    int zygisk_tier1_hits;
    int zygisk_score;
    hb_verdict_t zygisk_verdict;
    char zygisk_summary[240];

    int total_tier1_hits;
    int total_score;
    hb_verdict_t overall_verdict;
    char overall_summary[280];
} hb_native_report_t;

int hb_add_finding_ex(
    hb_native_report_t *rep,
    const char *code,
    const char *id,
    const char *domain,
    const char *title,
    int tier,
    int score,
    int phase,
    hb_iso_mode_t iso_mode,
    uint64_t duration_us,
    hb_verdict_t verdict,
    const char *summary,
    const char *evidence,
    const char *raw_json
);

void hb_add_finding(
    hb_native_report_t *rep,
    const char *id,
    const char *domain,
    const char *title,
    int tier,
    int score,
    hb_verdict_t verdict,
    const char *summary,
    const char *evidence
);

int hb_run_native_scan(hb_native_report_t *out);
int hb_run_native_scan_ex(const hb_scan_options_t *opts, hb_native_report_t *out);
void hb_report_free(hb_native_report_t *rep);

/* Dynamic JSON serializer (caller must free() returned pointer) */
char *hb_native_report_to_json_alloc(const hb_native_report_t *rep);
/* Backwards-compatible fixed-buffer wrapper */
int hb_native_report_to_json(const hb_native_report_t *rep, char *buf, size_t buf_size);

/* Probe CSV parser (e.g. "B1,C1,D5") & catalog JSON */
int hb_parse_probe_csv(const char *csv, uint32_t *out_mask);
char *hb_list_probes_json_alloc(void);

/* Batch 2 & 3 isolated/binder entrypoints (caller must free() returned JSON) */
char *hb_run_b2_probe_json_alloc(const char *lib_a, const char *lib_b);
char *hb_run_appzygote_probe_json_alloc(void);
char *hb_run_isolated_view_json_alloc(void);
char *hb_run_main_ro_scope_fp_json_alloc(void);
char *hb_run_keystore_binder_json_alloc(void);
char *hb_run_omk_binder_oracle_json_alloc(int run_qti_slots);
char *hb_run_keystore_key_chars_json_alloc(const char *alias);

#ifdef __cplusplus
}
#endif

#endif /* HB_PROBE_H */
