#ifndef HB_INTERNAL_H
#define HB_INTERNAL_H

#include "hb_probe.h"
#include "hb_syscall_arm64.h"

#include <stdint.h>
#include <stddef.h>
#include <sys/stat.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2UL
#endif
#ifndef EXT4_SUPER_MAGIC
#define EXT4_SUPER_MAGIC 0xEF53UL
#endif
#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010UL
#endif
#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630UL
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994UL
#endif
#ifndef ST_RDONLY
#define ST_RDONLY 1
#endif

/* Linux 5.8 / 6.8 statx constants (safe across NDK 25-27) */
#ifndef HB_STATX_BASIC_STATS
#define HB_STATX_BASIC_STATS    0x000007ffU
#endif
#ifndef HB_STATX_BTIME
#define HB_STATX_BTIME          0x00000800U
#endif
#ifndef HB_STATX_MNT_ID
#define HB_STATX_MNT_ID         0x00001000U
#endif
#ifndef HB_STATX_DIOALIGN
#define HB_STATX_DIOALIGN       0x00002000U
#endif
#ifndef HB_STATX_MNT_ID_UNIQUE
#define HB_STATX_MNT_ID_UNIQUE  0x00004000U
#endif
#ifndef HB_STATX_ALL_V2
#define HB_STATX_ALL_V2         (HB_STATX_BASIC_STATS | HB_STATX_BTIME | HB_STATX_MNT_ID | HB_STATX_MNT_ID_UNIQUE)
#endif
#ifndef HB_STATX_ATTR_COMPRESSED
#define HB_STATX_ATTR_COMPRESSED 0x00000004ULL
#endif
#ifndef HB_STATX_ATTR_IMMUTABLE
#define HB_STATX_ATTR_IMMUTABLE  0x00000010ULL
#endif
#ifndef HB_STATX_ATTR_ENCRYPTED
#define HB_STATX_ATTR_ENCRYPTED  0x00000800ULL
#endif
#ifndef HB_STATX_ATTR_MOUNT_ROOT
#define HB_STATX_ATTR_MOUNT_ROOT 0x00002000ULL
#endif
/* Mask of FS-specific attribute bits (strips VFS-generic MOUNT_ROOT 0x2000) */
#define HB_FS_ATTR_MASK_FILTER   0x00100874ULL

/* Raw kernel struct statx layout (Linux 5.8 - 6.18+ ABI stable) */
typedef struct {
    int64_t  tv_sec;
    uint32_t tv_nsec;
    int32_t  __reserved;
} hb_statx_ts_t;

typedef struct {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    hb_statx_ts_t stx_atime;
    hb_statx_ts_t stx_btime;
    hb_statx_ts_t stx_ctime;
    hb_statx_ts_t stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
} hb_statx_t;

typedef struct {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
} hb_dirent64_t;

/* Frozen Phase 0a VMA entry (unified from /proc/self/smaps) */
#define HB_MAX_VMAS    32768
#define HB_MAX_MOUNTS  1024
#define HB_MAX_DL_SEGS 4096
#define HB_MAX_FDS     512
#define HB_MAX_SAMPLES 16

typedef struct {
    uintptr_t start;
    uintptr_t end;
    unsigned long offset;
    unsigned int dev_major;
    unsigned int dev_minor;
    uint64_t inode;
    uint8_t r, w, x, p, s;
    uint8_t has_bt;       /* VmFlags contains "bt" */
    uint8_t has_mt;       /* VmFlags contains "mt" */
    uint8_t has_lo;       /* VmFlags contains "lo" (mlock) */
    long size_kb;
    long rss_kb;
    long shared_dirty_kb;
    long private_dirty_kb;
    long anon_kb;
    long locked_kb;       /* smaps Locked: kB */
    char path[256];
} hb_vma_t;

typedef struct {
    int mnt_id;
    int parent_id;
    unsigned int major;
    unsigned int minor;
    int is_ro;
    int has_master;       /* optional fields contain "master:" */
    int has_shared;       /* optional fields contain "shared:" */
    int master_id;        /* parsed master:<N> peer group ID (0 if absent) */
    int shared_id;        /* parsed shared:<N> peer group ID (0 if absent) */
    int is_oem_legit_ovl; /* structural OEM read-only overlay whitelist */
    char root[160];
    char mp[224];
    char opts[192];
    char fs_type[40];
    char source[160];
    char super_opts[1024];
} hb_mnt_t;

typedef struct {
    uintptr_t base;
    uintptr_t start;
    uintptr_t end;
    char name[256];
} hb_dl_exec_seg_t;

typedef struct {
    int fd_num;
    char target[320];
    int seals;          /* F_GET_SEALS result for memfd, -1 otherwise */
    int peer_uid;       /* SO_PEERCRED uid for unix sockets, -1 otherwise */
    int peer_pid;
    char peer_addr[128];
} hb_fd_entry_t;

typedef struct {
    uintptr_t at_phdr;
    uintptr_t at_phent;
    uintptr_t at_phnum;
    uintptr_t at_base;
    uintptr_t at_entry;
    uintptr_t at_sysinfo_ehdr; /* [vdso] base */
    uintptr_t at_hwcap;
    uintptr_t at_hwcap2;
    int auxv_file_ok;
} hb_auxv_snap_t;

/* Frozen Phase 0a Process Snapshot */
typedef struct {
    int initialized;
    size_t page_size;
    int kernel_major;
    int kernel_minor;
    int has_paca;
    int has_bti;
    int has_mte;
    int libc_has_bt;        /* baseline: does libc.so .text carry VmFlags: bt? */
    int has_gpu_or_webview; /* process loaded Adreno/Mali/WebView/V8/X5/Flutter */

    /* Unified smaps/maps array (sorted by start) */
    hb_vma_t *vmas;
    int vma_count;
    int vma_cap;
    int smaps_ok;

    /* Mount table snapshot */
    hb_mnt_t *mnts;
    int mnt_count;
    int mountinfo_lines;
    int mounts_lines;
    int mountstats_lines;
    int mountstats_errno;
    int ro_mount_lines;
    uint32_t ro_mount_hash;
    dev_t data_dev;
    uint64_t data_mnt_id_unique;

    /* dl_iterate_phdr executable segment table */
    hb_dl_exec_seg_t *dl_segs;
    int dl_seg_count;
    int dl_seg_cap;

    /* FD snapshot (raw getdents64 + readlinkat) */
    hb_fd_entry_t *fds;
    int fd_count;

    /* Auxv snapshot */
    hb_auxv_snap_t auxv;

    /* Initial CPU affinity mask count */
    int init_affinity_cpus;
} hb_proc_snap_t;

/* Consolidated Phase 1 VFS Walk Summary */
typedef struct {
    int initialized;
    int total_files;
    int total_dirs;
    int erofs_files;
    int ext4_files;

    /* C1: EROFS statx driver fingerprint + st_ctime/selinux + Kasumi 0xC0000000 synthetic inode & vdir xattr */
    int c1_attr_mask_hits;
    int c1_no_immutable_hits;
    int c1_btime_hits;
    int c1_ctime_live_hits;
    int c1_legacy_erofs_hits;
    int c1_kasumi_ino_hits;
    int c1_vdir_xattr_hits;
    char c1_first_ev[340];
    char c1_sample_path[256];

    /* C3: EROFS getdents64 physical invariants (incl. V1 byte accounting) + O_PATH d_path */
    int c3_doff_oob_hits;
    int c3_cursor_sig_hits;   /* 0x686D ("hm") or 0x6E6D ("nm") */
    int c3_lex_order_hits;
    int c3_nlink_mismatch_hits;
    int c3_dino_mismatch_hits;
    int c3_dpath_leak_hits;
    int c3_erofs_acct_hits;   /* V1: I1 final d_off!=st_size, I2 +12 step/blk-head, I3 tail byte closure */
    int c3_dirent_enoent_hits;/* RO EROFS getdents64 entry returned -ENOENT on immediate statx(NOFOLLOW) */
    int c3_soter_app_dir_anom;/* Directional flag: /system_ext/app or system app dirs hit V1/nlink/enoent hiding */
    char c3_first_ev[340];

    /* C5: Hidden mount / statx mnt_id / starburst / MOUNT_ROOT */
    int c5_hidden_dev_hits;
    int c5_ghost_mntid_hits;
    int c5_mntid_32_64_split_hits;
    int c5_starburst_dir_hits;
    int c5_hidden_mnt_root_hits;
    int c5_late_mount_inv_hits;
    int c5_statx_unique_supported;
    char c5_first_ev[340];

    /* C4: tmpfs skeleton dir / rebuilt symlink hits seen during walk */
    int c4_tmpfs_skeleton_hits;
    char c4_skel_ev[340];

    /* C7: openat(O_PATH) /proc/self/fdinfo/<pfd> mnt_id/ino <-> statx <-> fstatfs(f_fsid) */
    int c7_files_checked;
    int c7_mntid_mismatch_hits;
    int c7_ino_mismatch_hits;
    int c7_fsid_mismatch_hits;
    char c7_first_ev[340];

    /* Representative RO files collected for Phase 3B C2 fork() mmap+W_OK check */
    char c2_candidates[HB_MAX_SAMPLES][256];
    uint32_t c2_cand_major[HB_MAX_SAMPLES];
    uint32_t c2_cand_minor[HB_MAX_SAMPLES];
    uint64_t c2_cand_ino[HB_MAX_SAMPLES];
    int c2_cand_is_erofs[HB_MAX_SAMPLES];
    int c2_cand_count;

    /* Representative RO (parent, child) dir pairs for Phase 3B C4 renameat2 */
    char c4_parents[HB_MAX_SAMPLES][224];
    char c4_children[HB_MAX_SAMPLES][256];
    int c4_pair_count;
} hb_vfs_walk_t;

typedef struct {
    hb_native_report_t *rep;
    hb_scan_options_t opts;
    hb_proc_snap_t snap;
    hb_vfs_walk_t vfs;
} hb_ctx_t;

/* Raw syscall helpers & snapshot builders (hb_snapshot.c / hb_json.c) */
uint64_t hb_monotonic_us(void);
size_t hb_sb_appendf(char *buf, size_t cap, size_t len, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
void hb_json_escape_str(const char *src, char *dst, size_t dst_cap);
int hb_safe_copy_from_self(const void *src, void *dst, size_t len);
int hb_raw_read_file(const char *path, char **out_buf, size_t *out_len, int *out_errno);
long hb_raw_statx(int dirfd, const char *path, int flags, unsigned int mask, hb_statx_t *stx);
int hb_is_legit_oem_overlay(const hb_mnt_t *m);
int hb_is_ro_system_partition(const char *mp);
uint32_t hb_hash_ro_mountinfo_buf(const char *buf, int *out_lines, int *out_ro_lines, int *out_debugfs);
const hb_mnt_t *hb_find_covering_mount(const hb_mnt_t *mnts, int n, const char *path);
const hb_vma_t *hb_find_vma(const hb_proc_snap_t *snap, uintptr_t raw_addr, int is_code);
int hb_is_range_readable(const hb_proc_snap_t *snap, uintptr_t raw_addr, size_t len);
int hb_is_verified_art_jit(const hb_proc_snap_t *snap, const hb_vma_t *v);
int hb_is_preloaded_core_elf(const char *path);
int hb_elf_has_bti_note(const char *path);

void hb_snapshot_init(hb_ctx_t *ctx);
void hb_snapshot_free(hb_proc_snap_t *snap);
void hb_vfs_walk_init(hb_ctx_t *ctx);

/* Disposable fork() helper for Seccomp-unsafe / side-effect syscalls */
int hb_fork_safe_syscall(size_t page_size, long nr, long a0, long a1, long a2,
                         long a3, long a4, long a5, long *out_ret);

/* Individual probe functions */
/* Zygisk / Bionic / Memory domain (hb_zygisk.c) */
void hb_probe_b1_smaps_relro_bti(hb_ctx_t *ctx);
void hb_probe_b3_atexit_audit(hb_ctx_t *ctx);
void hb_probe_b4_vma_closed_loop(hb_ctx_t *ctx);
void hb_probe_b5_elf_got_text_env(hb_ctx_t *ctx);
void hb_probe_b10_cfi_shadow(hb_ctx_t *ctx);
void hb_probe_b11_lsp_dex2oat_oracle(hb_ctx_t *ctx);
void hb_probe_b12_sigaction_audit(hb_ctx_t *ctx);

/* VFS / Metamodules / Kernel Root domain (hb_ksu.c) */
void hb_probe_c5_mount_matrix(hb_ctx_t *ctx);
void hb_probe_c6_global_residue(hb_ctx_t *ctx);
void hb_probe_c7_fdinfo_oracle(hb_ctx_t *ctx);
void hb_probe_c8_kasumi_dir_lseek(hb_ctx_t *ctx);
void hb_probe_c9_kasumi_inotify_fdinfo(hb_ctx_t *ctx);
void hb_probe_d3_prop_integrity(hb_ctx_t *ctx);
void hb_probe_d4_kernel_anchor(hb_ctx_t *ctx);
void hb_probe_c1_erofs_statx(hb_ctx_t *ctx);
void hb_probe_c3_erofs_dirent(hb_ctx_t *ctx);
void hb_probe_c2_vfs_mmap_w_ok(hb_ctx_t *ctx);
void hb_probe_c4_renameat2_tmpfs(hb_ctx_t *ctx);
void hb_probe_b6_priority_inline(hb_ctx_t *ctx);
void hb_probe_b14_tosya_find_user_step(hb_ctx_t *ctx);
void hb_probe_d2s_selinux_active(hb_ctx_t *ctx);
void hb_probe_d1a_abi_oracle(hb_ctx_t *ctx);
void hb_probe_d5_apatch_truncate(hb_ctx_t *ctx);
void hb_probe_d6_jailbreak_chronometer(hb_ctx_t *ctx);

#endif /* HB_INTERNAL_H */
