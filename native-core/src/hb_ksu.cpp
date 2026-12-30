#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hb_internal.h"
#include "hb_raii.hpp"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef IN_DONT_FOLLOW
#define IN_DONT_FOLLOW 0x02000000
#endif

namespace {

/* ============================================================================
 * Shared Zero-STL C++20 Helpers (RAII, ABI-Safe Stat, Async-Signal-Safe Utils)
 * ============================================================================ */

static inline long ptr_arg(const void *p) noexcept {
    return static_cast<long>(reinterpret_cast<uintptr_t>(p));
}

static inline double finite_or_zero(double v) noexcept {
    return __builtin_isfinite(v) ? v : 0.0;
}

#if defined(__aarch64__)
static void jw_append_double(hb::SafeJsonWriter &jw, double v, int prec) noexcept {
    if (!__builtin_isfinite(v)) {
        jw.raw_cstr("0.0");
        return;
    }
    char tmp[64];
    int n = snprintf(tmp, sizeof(tmp), "%.*f", prec, v);
    if (n > 0 && static_cast<size_t>(n) < sizeof(tmp)) {
        jw.raw(tmp, static_cast<size_t>(n));
    } else {
        jw.raw_cstr("0.0");
    }
}
#endif

/* RAII guard for buffers returned by C helper hb_raw_read_file() */
class ScopedCAlloc {
public:
    constexpr ScopedCAlloc() noexcept = default;
    ~ScopedCAlloc() noexcept { reset(); }

    ScopedCAlloc(const ScopedCAlloc &) = delete;
    ScopedCAlloc &operator=(const ScopedCAlloc &) = delete;

    char *ptr = nullptr;
    size_t len = 0;

    [[nodiscard]] bool valid() const noexcept { return ptr != nullptr; }
    explicit operator bool() const noexcept { return valid(); }

    void reset() noexcept {
        free(ptr);
        ptr = nullptr;
        len = 0;
    }
};

/* 3-ABI & API-28/29 Seccomp-safe basic stat helper:
 * Uses hb_raw_statx when snap->has_statx is true; cleanly falls back to fstatat
 * when Seccomp blocks __NR_statx (Android 9/10) or kernel returns -ENOSYS. */
static int ksu_stat_basic(const hb_proc_snap_t *snap, const char *path, int at_flags,
                          uint32_t *out_maj, uint32_t *out_min,
                          uint64_t *out_ino, uint16_t *out_mode,
                          int64_t *out_mtime, int64_t *out_ctime) noexcept {
    if (!snap || !snap->initialized || snap->has_statx) {
        hb_statx_t stx;
        long rc = hb_raw_statx(AT_FDCWD, path, at_flags, HB_STATX_BASIC_STATS, &stx);
        if (rc == 0) {
            if (out_maj) *out_maj = stx.stx_dev_major;
            if (out_min) *out_min = stx.stx_dev_minor;
            if (out_ino) *out_ino = stx.stx_ino;
            if (out_mode) *out_mode = stx.stx_mode;
            if (out_mtime) *out_mtime = stx.stx_mtime.tv_sec;
            if (out_ctime) *out_ctime = stx.stx_ctime.tv_sec;
            return 0;
        }
        if (rc != -ENOSYS && rc != -EPERM) return -1;
    }

    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstatat(AT_FDCWD, path, &st, at_flags) != 0) return -1;
    if (out_maj) *out_maj = static_cast<uint32_t>(major(st.st_dev));
    if (out_min) *out_min = static_cast<uint32_t>(minor(st.st_dev));
    if (out_ino) *out_ino = static_cast<uint64_t>(st.st_ino);
    if (out_mode) *out_mode = static_cast<uint16_t>(st.st_mode);
    if (out_mtime) *out_mtime = static_cast<int64_t>(st.st_mtime);
    if (out_ctime) *out_ctime = static_cast<int64_t>(st.st_ctime);
    return 0;
}

static int count_buf_lines_local(const char *buf) noexcept {
    if (!buf) return -1;
    int n = 0;
    const char *p = buf;
    while (*p) {
        n++;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return n;
}

/* Async-signal-safe string/number helpers for fork() children (ZERO stdio/malloc/locale) */
static void as_copy_bounded(char *dst, size_t dst_cap, const char *src, size_t src_len) noexcept {
    if (!dst || dst_cap == 0) return;
    if (!src || src_len == 0) {
        dst[0] = '\0';
        return;
    }
    size_t n = (src_len < dst_cap - 1) ? src_len : (dst_cap - 1);
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    dst[n] = '\0';
}

static bool as_streq(const char *a, const char *b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == *b;
}

static bool as_contains_n(const char *hay, size_t hay_len, const char *needle, size_t needle_len) noexcept {
    if (!hay || !needle || needle_len == 0 || hay_len < needle_len) return false;
    size_t limit = hay_len - needle_len;
    for (size_t i = 0; i <= limit; i++) {
        size_t j = 0;
        while (j < needle_len && hay[i + j] == needle[j]) j++;
        if (j == needle_len) return true;
    }
    return false;
}

static bool as_parse_hex_u64(const char **pp, uint64_t *out) noexcept {
    const char *p = *pp;
    uint64_t val = 0;
    size_t digits = 0;
    while (*p) {
        unsigned int d = 0;
        if (*p >= '0' && *p <= '9') d = static_cast<unsigned int>(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = static_cast<unsigned int>(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F') d = static_cast<unsigned int>(*p - 'A' + 10);
        else break;
        val = (val << 4) | d;
        digits++;
        p++;
    }
    if (digits == 0) return false;
    *pp = p;
    *out = val;
    return true;
}

static bool as_parse_dec_u64(const char **pp, uint64_t *out) noexcept {
    const char *p = *pp;
    uint64_t val = 0;
    size_t digits = 0;
    while (*p >= '0' && *p <= '9') {
        val = val * 10ULL + static_cast<uint64_t>(*p - '0');
        digits++;
        p++;
    }
    if (digits == 0) return false;
    *pp = p;
    *out = val;
    return true;
}

static void as_skip_spaces(const char **pp) noexcept {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t') p++;
    *pp = p;
}

/* Pure-integer async-signal-safe /proc/self/maps line parser (ZERO sscanf/malloc) */
static bool as_parse_maps_line(const char *line, uint64_t *out_start, uint64_t *out_end,
                               uint32_t *out_maj, uint32_t *out_min, uint64_t *out_ino,
                               char *out_path, size_t path_cap, bool *out_has_path) noexcept {
    const char *p = line;
    uint64_t s = 0, e = 0, off = 0, maj = 0, min = 0, ino = 0;
    if (!as_parse_hex_u64(&p, &s)) return false;
    if (*p != '-') return false;
    p++;
    if (!as_parse_hex_u64(&p, &e)) return false;
    if (*p != ' ' && *p != '\t') return false;
    as_skip_spaces(&p);

    /* Skip permissions token (e.g. r--p) */
    const char *perm_start = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (p == perm_start || (*p != ' ' && *p != '\t')) return false;
    as_skip_spaces(&p);

    /* Skip file offset (hex) */
    if (!as_parse_hex_u64(&p, &off)) return false;
    if (*p != ' ' && *p != '\t') return false;
    as_skip_spaces(&p);

    /* Parse dev major:minor (hex:hex) */
    if (!as_parse_hex_u64(&p, &maj)) return false;
    if (*p != ':') return false;
    p++;
    if (!as_parse_hex_u64(&p, &min)) return false;
    if (*p != ' ' && *p != '\t') return false;
    as_skip_spaces(&p);

    /* Parse inode (decimal) */
    if (!as_parse_dec_u64(&p, &ino)) return false;
    as_skip_spaces(&p);

    /* Optional pathname (rest of line) */
    size_t plen = 0;
    while (p[plen] != '\0' && p[plen] != '\n' && p[plen] != '\r') plen++;
    as_copy_bounded(out_path, path_cap, p, plen);

    *out_start = s;
    *out_end = e;
    *out_maj = static_cast<uint32_t>(maj);
    *out_min = static_cast<uint32_t>(min);
    *out_ino = ino;
    *out_has_path = (plen > 0);
    return true;
}

static int is_mount_hole_noise_mp(const char *mp) noexcept {
    if (!mp) return 1;
    if (strncmp(mp, "/apex", 5) == 0) return 1;
    if (strncmp(mp, "/bootstrap-apex", 15) == 0) return 1;
    if (strncmp(mp, "/mnt/opex", 9) == 0) return 1;
    if (strncmp(mp, "/data", 5) == 0) return 1;
    if (strncmp(mp, "/my_", 4) == 0) return 1;
    if (strstr(mp, "overlay") != nullptr) return 1;
    return 0;
}

/* Standard read-only block devices allowed for /vendor_dlkm & /system_dlkm (P0-7 AVD fix) */
static bool is_valid_dlkm_block_source(const char *src) noexcept {
    if (!src) return false;
    return strncmp(src, "/dev/block/dm-", 14) == 0 ||
           strncmp(src, "/dev/block/mapper/", 18) == 0 ||
           strncmp(src, "/dev/block/vd", 13) == 0 ||
           strncmp(src, "/dev/block/sd", 13) == 0 ||
           strncmp(src, "/dev/block/mmcblk", 17) == 0 ||
           strncmp(src, "/dev/block/by-name/", 19) == 0 ||
           strncmp(src, "/dev/block/loop", 15) == 0;
}

/* C9 helper: inotify_add_watch + /proc/self/fdinfo/<ifd> parser */
static int probe_single_inotify_fdinfo(
    const char *path,
    uint64_t *out_ino,
    uint32_t *out_sdev,
    int *out_has_fhandle,
    int *out_wd_err
) noexcept {
    *out_ino = 0;
    *out_sdev = 0;
    *out_has_fhandle = 0;
    *out_wd_err = 0;

    long ifd_r = hb::sys::raw6(__NR_inotify_init1, IN_CLOEXEC);
    if (ifd_r < 0) {
        *out_wd_err = static_cast<int>(-ifd_r);
        return -1;
    }
    hb::ScopedFd ifd(static_cast<int>(ifd_r));

    long wd = hb::sys::raw6(__NR_inotify_add_watch, ifd.get(), ptr_arg(path),
                            IN_ATTRIB | IN_DONT_FOLLOW);
    if (wd < 0) {
        *out_wd_err = static_cast<int>(-wd);
        return -1;
    }

    char fdi_path[64];
    snprintf(fdi_path, sizeof(fdi_path), "/proc/self/fdinfo/%d", ifd.get());
    long rfd_r = hb::sys::openat(AT_FDCWD, fdi_path, O_RDONLY | O_CLOEXEC, 0);
    if (rfd_r < 0) return -2;
    hb::ScopedFd rfd(static_cast<int>(rfd_r));

    char fdi_buf[1024];
    long nr = 0;
    do {
        nr = hb::sys::read(rfd.get(), fdi_buf, sizeof(fdi_buf) - 1);
    } while (nr == -EINTR);
    if (nr <= 0) return -2;

    fdi_buf[static_cast<size_t>(nr)] = '\0';
    int parsed = 0;
    char *line = fdi_buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "inotify ", 8) == 0) {
            unsigned int wd_hex = 0, sdev_hex = 0;
            unsigned long long ino_hex = 0;
            if (sscanf(line, "inotify wd:%x ino:%llx sdev:%x",
                       &wd_hex, &ino_hex, &sdev_hex) == 3) {
                *out_ino = static_cast<uint64_t>(ino_hex);
                *out_sdev = static_cast<uint32_t>(sdev_hex);
                *out_has_fhandle = (strstr(line, "fhandle-bytes:") != nullptr) ? 1 : 0;
                parsed = 1;
            }
            break;
        }
        line = nl ? (nl + 1) : nullptr;
    }
    return parsed ? 0 : -2;
}

} // namespace

extern "C" {

/* ============================================================================
 * [C1] EROFS statx() Driver Metadata Fingerprint (Immune to touch + chcon)
 * ============================================================================ */
void hb_probe_c1_erofs_statx(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int hits = w->c1_attr_mask_hits + w->c1_no_immutable_hits +
               w->c1_btime_hits + w->c1_ctime_live_hits + w->c1_legacy_erofs_hits +
               w->c1_kasumi_ino_hits + w->c1_vdir_xattr_hits;

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("erofsFiles", w->erofs_files);
        jw.kv_i64("ext4Files", w->ext4_files, true);
        jw.kv_i64("attrMaskHits", w->c1_attr_mask_hits, true);
        jw.kv_i64("noImmutableHits", w->c1_no_immutable_hits, true);
        jw.kv_i64("btimeHits", w->c1_btime_hits, true);
        jw.kv_i64("ctimeLiveHits", w->c1_ctime_live_hits, true);
        jw.kv_i64("legacyHits", w->c1_legacy_erofs_hits, true);
        jw.kv_i64("kasumiInoHits", w->c1_kasumi_ino_hits, true);
        jw.kv_i64("vdirXattrHits", w->c1_vdir_xattr_hits, true);
        jw.kv_bool("erofsLegacyAttrMode", snap->erofs_legacy_attr_mode != 0, true);
        jw.kv_bool("hasStatx", snap->has_statx != 0, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "RO partition metadata break: mask=%d no_immut=%d btime=%d ctime=%d synth_ino=%d vdir_xa=%d (%d EROFS)",
                 w->c1_attr_mask_hits, w->c1_no_immutable_hits, w->c1_btime_hits,
                 w->c1_ctime_live_hits, w->c1_kasumi_ino_hits, w->c1_vdir_xattr_hits, w->erofs_files);
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, w->c1_first_ev, raw_ptr);
    } else if (w->erofs_files == 0) {
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No pure EROFS RO files scanned (device uses EXT4; 0 synthetic 0xC0000000 inodes)",
                          "EROFS-only rules skipped to guarantee 0 FP on EXT4 partitions",
                          raw_ptr);
    } else if (snap->initialized && !snap->has_statx) {
        /* AUD-09: Check !has_statx FIRST so API < 30 Seccomp fallback is never misreported as legacy kernel. */
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d pure EROFS files passed fallback stat/xattr checks (statx blocked by Seccomp API<30)",
                 w->erofs_files);
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "statx unavailable (API<30 Seccomp): 0x14 mask skipped; verified ctime + ino<0xC0000000 + vdir xattr",
                          raw_ptr);
    } else if (snap->erofs_legacy_attr_mode) {
        /* P0-4: Linux < 5.3 / 4.19 EROFS backport does not populate 0x14 attr mask */
        char sum[220];
        char ev[220];
        snprintf(sum, sizeof(sum),
                 "All %d pure EROFS files passed legacy-kernel metadata & nid checks (0x14 attr-mask skipped on Linux %d.%d)",
                 w->erofs_files, snap->kernel_major, snap->kernel_minor);
        snprintf(ev, sizeof(ev),
                 "legacy EROFS attr mode active (Linux <5.3 / 4.19 backport): 0x14 mask skipped; verified !BTIME + ctime + ino<0xC0000000 + vdir xattr");
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d pure EROFS files preserve 0x14 fs-attr-mask, IMMUTABLE, !BTIME & physical nid bounds",
                 w->erofs_files);
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified (stx_attributes_mask & 0x100874)==0x14 + IMMUTABLE + !BTIME + ino<0xC0000000",
                          raw_ptr);
    }
}

/* ============================================================================
 * [C3] EROFS getdents64 Physical Format (d_off/0x686D/0x6E6D/lex/nlink/d_ino) + d_path
 * ============================================================================ */
void hb_probe_c3_erofs_dirent(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    int hits = w->c3_cursor_sig_hits + w->c3_doff_oob_hits + w->c3_lex_order_hits +
               w->c3_nlink_mismatch_hits + w->c3_dino_mismatch_hits + w->c3_dpath_leak_hits +
               w->c3_erofs_acct_hits + w->c3_dirent_enoent_hits;

    const char *dialect_str = "none";
    if (w->c3_erofs_modern_dirs > 0 && w->c3_erofs_legacy_dirs > 0) {
        dialect_str = "mixed_anomaly";
    } else if (w->c3_erofs_modern_dirs > 0) {
        dialect_str = "per_entry_12";
    } else if (w->c3_erofs_legacy_dirs > 0) {
        dialect_str = "block_base_legacy";
    }

    char sample_doff_str[96] = "";
    size_t sp = 0;
    for (int i = 0; i < w->c3_sample_doff_cnt && i < 4; i++) {
        int n = snprintf(sample_doff_str + sp, sizeof(sample_doff_str) - sp,
                         "%s%llu", i ? "," : "", static_cast<unsigned long long>(w->c3_sample_doff[i]));
        if (n > 0 && sp + static_cast<size_t>(n) < sizeof(sample_doff_str)) {
            sp += static_cast<size_t>(n);
        }
    }

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("roDirs", w->total_dirs);
        jw.kv_i64("cursorSigHits", w->c3_cursor_sig_hits, true);
        jw.kv_i64("doffOobHits", w->c3_doff_oob_hits, true);
        jw.kv_i64("lexOrderHits", w->c3_lex_order_hits, true);
        jw.kv_i64("nlinkMismatchHits", w->c3_nlink_mismatch_hits, true);
        jw.kv_i64("dinoMismatchHits", w->c3_dino_mismatch_hits, true);
        jw.kv_i64("dpathLeakHits", w->c3_dpath_leak_hits, true);
        jw.kv_i64("erofsAcctHits", w->c3_erofs_acct_hits, true);
        jw.kv_i64("direntEnoentHits", w->c3_dirent_enoent_hits, true);
        jw.kv_bool("soterAppDirAnom", w->c3_soter_app_dir_anom != 0, true);
        jw.kv_i64("kernelMajor", ctx->snap.kernel_major, true);
        jw.kv_i64("kernelMinor", ctx->snap.kernel_minor, true);
        jw.kv_str("erofsDoffDialect", dialect_str, true);
        jw.kv_i64("erofsModernDirs", w->c3_erofs_modern_dirs, true);
        jw.kv_i64("erofsLegacyDirs", w->c3_erofs_legacy_dirs, true);
        jw.kv_str("sampleDoff", sample_doff_str, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (hits > 0) {
        char sum[240];
        snprintf(sum, sizeof(sum),
                 "EROFS dirent/d_path anomaly: sig=%d doff=%d lex=%d nlink=%d dino=%d dpath=%d acct=%d enoent=%d",
                 w->c3_cursor_sig_hits, w->c3_doff_oob_hits, w->c3_lex_order_hits,
                 w->c3_nlink_mismatch_hits, w->c3_dino_mismatch_hits,
                 w->c3_dpath_leak_hits, w->c3_erofs_acct_hits, w->c3_dirent_enoent_hits);
        hb_add_finding_ex(rep, "C3", "ksu_erofs_dirent", "ksu_vfs",
                          "只读目录物理布局与真实路径异常",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, w->c3_first_ev, raw_ptr);
    } else if (w->total_dirs == 0 && w->total_files == 0) {
        hb_add_finding_ex(rep, "C3", "ksu_erofs_dirent", "ksu_vfs",
                          "只读目录物理布局与真实路径异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No RO directories or files scanned in Phase 1 VFS walk",
                          "gracefully degraded to UNAVAILABLE (0 dirs / 0 files scanned)",
                          raw_ptr);
    } else {
        char sum[220];
        char clean_ev[220];
        snprintf(sum, sizeof(sum),
                 "EROFS dirent invariants & O_PATH d_path intact across %d dirs / %d files",
                 w->total_dirs, w->total_files);
        snprintf(clean_ev, sizeof(clean_ev),
                 "d_off bounds (%s, modern=%d, legacy=%d), ASCII lex order, st_nlink==2+subdirs, d_ino==stx_ino & d_path OK",
                 dialect_str, w->c3_erofs_modern_dirs, w->c3_erofs_legacy_dirs);
        hb_add_finding_ex(rep, "C3", "ksu_erofs_dirent", "ksu_vfs",
                          "只读目录物理布局与真实路径异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          clean_ev, raw_ptr);
    }
}

/* ============================================================================
 * [C5] Mount Matrix: Views + OEM Whitelist + DLKM + STATX_MNT_ID(_UNIQUE)
 * ============================================================================ */
void hb_probe_c5_mount_matrix(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    int orphans = 0, holes = 0, ida_gaps_skipped = 0, dlkm_tampered = 0, ro_polluted = 0;
    int oem_legit_overlays = 0, soter_mount_anom = 0;
    char ev[350] = "";
    char hole_ev[160] = "";

    unsigned int data_maj = static_cast<unsigned int>(major(snap->data_dev));
    unsigned int data_min = static_cast<unsigned int>(minor(snap->data_dev));

    for (int i = 0; i < snap->mnt_count; i++) {
        const hb_mnt_t *m = &snap->mnts[i];
        if (m->is_oem_legit_ovl) oem_legit_overlays++;

        /* 1. Orphan parent_id (parent mount hidden by mount_hide) */
        if (i > 0 && strcmp(m->mp, "/") != 0) {
            int found = 0;
            for (int j = 0; j < snap->mnt_count; j++) {
                if (snap->mnts[j].mnt_id == m->parent_id) { found = 1; break; }
            }
            if (!found) {
                orphans++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "orphan mnt_id=%d missing parent=%d mp=%s",
                             m->mnt_id, m->parent_id, m->mp);
                }
            }
        }

        /* 2. Filtered RO mount_id gap telemetry ONLY (NEVER standalone verdict!) */
        if (i > 0) {
            const hb_mnt_t *prev = &snap->mnts[i - 1];
            int gap = m->mnt_id - prev->mnt_id;
            if (gap >= 2 && hb_is_ro_system_partition(prev->mp) &&
                !is_mount_hole_noise_mp(prev->mp) &&
                !is_mount_hole_noise_mp(m->mp)) {
                int consecutive_master = (prev->master_id > 0 && m->master_id > 0 &&
                                          m->master_id == prev->master_id + 1);
                if (prev->is_oem_legit_ovl || m->is_oem_legit_ovl || consecutive_master) {
                    ida_gaps_skipped++;
                } else {
                    holes++;
                    if (hole_ev[0] == '\0') {
                        snprintf(hole_ev, sizeof(hole_ev), "%s(%d,m:%d)->%s(%d,m:%d)",
                                 prev->mp, prev->mnt_id, prev->master_id,
                                 m->mp, m->mnt_id, m->master_id);
                    }
                }
            }
        }

        /* 3. DLKM integrity (P0-7: allow standard RO block devices incl. AVD /dev/block/vd*,
         * while still strictly rejecting rw, overlay, tmpfs, or /data bind mounts!) */
        if (strcmp(m->mp, "/vendor_dlkm") == 0 || strcmp(m->mp, "/system_dlkm") == 0) {
            bool ok_fs = (strcmp(m->fs_type, "erofs") == 0 || strcmp(m->fs_type, "ext4") == 0);
            bool ok_src = is_valid_dlkm_block_source(m->source);
            bool is_data_bind = (snap->data_dev != 0 && m->major == data_maj && m->minor == data_min);
            if (!ok_fs || !m->is_ro || !ok_src || is_data_bind) {
                dlkm_tampered++;
                snprintf(ev, sizeof(ev), "DLKM tampered: %s fs=%s ro=%d src=%s dev=%u:%u",
                         m->mp, m->fs_type, m->is_ro, m->source, m->major, m->minor);
            }
        }

        /* 4. Direct mountinfo pollution under RO partitions (non-OEM overlay, tmpfs, /data bind) */
        int under_ro_sys = (strncmp(m->mp, "/system/", 8) == 0 ||
                            strncmp(m->mp, "/vendor/", 8) == 0 ||
                            strncmp(m->mp, "/product/", 9) == 0 ||
                            strncmp(m->mp, "/system_ext/", 12) == 0 ||
                            strncmp(m->mp, "/odm/", 5) == 0 ||
                            strncmp(m->mp, "/my_", 4) == 0);
        if (under_ro_sys) {
            int is_soter_mp = (strcmp(m->mp, "/system_ext/app") == 0 ||
                               strcmp(m->mp, "/system/app") == 0 ||
                               strcmp(m->mp, "/product/app") == 0 ||
                               strcmp(m->mp, "/vendor/app") == 0 ||
                               strstr(m->mp, "/SoterService") != nullptr);
            if (strstr(m->fs_type, "overlay") != nullptr && !m->is_oem_legit_ovl) {
                ro_polluted++;
                if (is_soter_mp) soter_mount_anom = 1;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "non-OEM overlay@%s (%s)", m->mp, m->super_opts);
                }
            } else if (strcmp(m->fs_type, "tmpfs") == 0) {
                ro_polluted++;
                if (is_soter_mp) soter_mount_anom = 1;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "tmpfs under RO partition: %s", m->mp);
            } else if (snap->data_dev != 0 && m->major == data_maj && m->minor == data_min &&
                       strcmp(m->mp, "/vendor/firmware_mnt") != 0) {
                ro_polluted++;
                if (is_soter_mp) soter_mount_anom = 1;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "/data bind-mount under RO partition: %s", m->mp);
            }
        }
    }

    rep->mount_orphans = orphans;
    rep->mount_holes = holes;

    /* mountstats: ONLY ENOENT (2) indicates ksu_mount_hide_file_open! EACCES (13) is normal on Release APK! */
    int mountstats_enoent = (snap->mountinfo_lines > 0 && snap->mountstats_errno == ENOENT);

    /* TOCTOU guard: if mountinfo_lines != mounts_lines, re-read both once before flagging Tier 1 */
    int mi_lines = snap->mountinfo_lines;
    int m_lines = snap->mounts_lines;
    int view_mismatch = (mi_lines > 0 && m_lines > 0 && mi_lines != m_lines) ? 1 : 0;
    bool view_toctou_rechecked = false;
    if (view_mismatch) {
        view_toctou_rechecked = true;
        ScopedCAlloc mi2, m2;
        if (hb_raw_read_file("/proc/self/mountinfo", &mi2.ptr, &mi2.len, nullptr) == 0 && mi2 &&
            hb_raw_read_file("/proc/self/mounts", &m2.ptr, &m2.len, nullptr) == 0 && m2) {
            int mi2_n = count_buf_lines_local(mi2.ptr);
            int m2_n = count_buf_lines_local(m2.ptr);
            if (mi2_n > 0 && m2_n > 0) {
                mi_lines = mi2_n;
                m_lines = m2_n;
                view_mismatch = (mi_lines != m_lines) ? 1 : 0;
            }
        }
    }

    int statx_hidden = w->c5_hidden_dev_hits + w->c5_ghost_mntid_hits +
                       w->c5_mntid_32_64_split_hits + w->c5_starburst_dir_hits +
                       w->c5_hidden_mnt_root_hits;

    if (view_mismatch && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "mountinfo(%d) != mounts(%d) confirmed after TOCTOU recheck",
                 mi_lines, m_lines);
    }
    if (statx_hidden > 0 && ev[0] == '\0') snprintf(ev, sizeof(ev), "%s", w->c5_first_ev);
    if (mountstats_enoent && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "mountstats open returned ENOENT(2) while mountinfo=%d", mi_lines);
    }

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("mountinfo", mi_lines);
        jw.kv_i64("mounts", m_lines, true);
        jw.kv_i64("mountstats", snap->mountstats_lines, true);
        jw.kv_i64("mountstatsErrno", snap->mountstats_errno, true);
        jw.kv_bool("viewToctouRechecked", view_toctou_rechecked, true);
        jw.kv_i64("orphans", orphans, true);
        jw.kv_i64("holes", holes, true);
        jw.kv_i64("idaGapsSkipped", ida_gaps_skipped, true);
        jw.kv_str("holeSample", hole_ev, true);
        jw.kv_i64("dlkmTampered", dlkm_tampered, true);
        jw.kv_i64("roPolluted", ro_polluted, true);
        jw.kv_bool("soterMountAnom", soter_mount_anom != 0, true);
        jw.kv_i64("oemLegitOverlays", oem_legit_overlays, true);
        jw.kv_bool("statxUniqueSupported", w->c5_statx_unique_supported != 0, true);
        jw.kv_u64("dataMntIdUnique", snap->data_mnt_id_unique, true);
        jw.kv_i64("lateMountInv", w->c5_late_mount_inv_hits, true);
        jw.kv_i64("hiddenDev", w->c5_hidden_dev_hits, true);
        jw.kv_i64("ghostMntId", w->c5_ghost_mntid_hits, true);
        jw.kv_i64("split32vs64", w->c5_mntid_32_64_split_hits, true);
        jw.kv_i64("starburstDirs", w->c5_starburst_dir_hits, true);
        jw.kv_i64("hiddenMntRoot", w->c5_hidden_mnt_root_hits, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    const bool hard = (view_mismatch || mountstats_enoent || orphans > 0 || dlkm_tampered > 0 ||
                       ro_polluted > 0 || statx_hidden > 0 || w->c5_late_mount_inv_hits > 0);
    if (hard) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Mount/statx matrix break: views=%d/%d(ms_err=%d) orph=%d dlkm=%d poll=%d statx_hid=%d late_inv=%d",
                 mi_lines, m_lines, snap->mountstats_errno,
                 orphans, dlkm_tampered, ro_polluted, statx_hidden, w->c5_late_mount_inv_hits);
        hb_add_finding_ex(rep, "C5", "ksu_mount_topo", "ksu_vfs",
                          "挂载拓扑、挂载间隙与叠加挂载异常",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev[0] ? ev : "mount matrix contradiction", raw_ptr);
    } else if (snap->mnt_count == 0) {
        hb_add_finding_ex(rep, "C5", "ksu_mount_topo", "ksu_vfs",
                          "挂载拓扑、挂载间隙与叠加挂载异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "Mount table unavailable (/proc/self/mountinfo yielded 0 mounts)",
                          "gracefully degraded to UNAVAILABLE (0 mounts parsed)",
                          raw_ptr);
    } else {
        char sum[220];
        char clean_ev[220];
        snprintf(sum, sizeof(sum),
                 "Mount matrix & statx MNT_ID intact (%d mounts, %d OEM RO overlays, 64b_uniq=%s)",
                 snap->mnt_count, oem_legit_overlays, w->c5_statx_unique_supported ? "on" : "off");
        snprintf(clean_ev, sizeof(clean_ev),
                 "views consistent, 0 ghost/starburst mnt_ids, 0 non-OEM overlays (ida_gaps=%d, skipped=%d)",
                 holes, ida_gaps_skipped);
        hb_add_finding_ex(rep, "C5", "ksu_mount_topo", "ksu_vfs",
                          "挂载拓扑、挂载间隙与叠加挂载异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          clean_ev, raw_ptr);
    }
}

/* ============================================================================
 * [C6] Persistent Global Residue: debugfs(T1) + /proc|/sys tmpfs + Zygote maps + loop + CleanNs
 * ============================================================================ */
void hb_probe_c6_global_residue(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int nonstd_debugfs = 0, proc_sys_tmpfs = 0, maps_ghost_dev = 0, detached_vma_dev = 0;
    int clean_ns_anomaly = 0, extra_ext4_loops = 0;
    char ev[350] = "";

    /* 1. Non-standard debugfs (Tier 1) & /proc|/sys tmpfs (explicitly excluding /sys/fs/cgroup!) */
    int root_has_prop = 0;
    int root_seen = 0;
    for (int i = 0; i < snap->mnt_count; i++) {
        const hb_mnt_t *m = &snap->mnts[i];
        if (strcmp(m->mp, "/") == 0) {
            root_seen = 1;
            if (m->has_master || m->has_shared) root_has_prop = 1;
        }
        if (strcmp(m->fs_type, "debugfs") == 0 && strncmp(m->mp, "/sys/kernel/debug", 17) != 0) {
            nonstd_debugfs++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "non-standard debugfs@%s", m->mp);
        }
        if (strcmp(m->fs_type, "tmpfs") == 0) {
            if (strncmp(m->mp, "/proc/", 6) == 0 ||
                (strncmp(m->mp, "/sys/", 5) == 0 && strcmp(m->mp, "/sys/fs/cgroup") != 0 &&
                 strncmp(m->mp, "/sys/fs/cgroup/", 15) != 0)) {
                proc_sys_tmpfs++;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "tmpfs masking %s (root=%s)", m->mp, m->root);
            }
        }
    }
    if (root_seen && !root_has_prop) {
        clean_ns_anomaly = 1;
        if (ev[0] == '\0') {
            snprintf(ev, sizeof(ev), "root '/' lacks master:/shared: mount propagation (CleanNs/setns)");
        }
    }

    /* 2. Zygote-inherited /proc/self/maps vs stat() ghost device split on RO partitions */
    unsigned int data_maj = static_cast<unsigned int>(major(snap->data_dev));
    unsigned int data_min = static_cast<unsigned int>(minor(snap->data_dev));
    char last_checked[256] = "";
    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        if (v->path[0] != '/') continue;
        if (strcmp(v->path, last_checked) == 0) continue;
        int is_sys = (strncmp(v->path, "/system/", 8) == 0 || strncmp(v->path, "/vendor/", 8) == 0 ||
                      strncmp(v->path, "/product/", 9) == 0 || strncmp(v->path, "/system_ext/", 12) == 0 ||
                      strncmp(v->path, "/my_", 4) == 0);
        if (!is_sys) continue;
        snprintf(last_checked, sizeof(last_checked), "%s", v->path);

        if (strstr(v->path, "(deleted)") != nullptr) {
            maps_ghost_dev++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "Zygote-inherited deleted RO VMA: %s", v->path);
            continue;
        }
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, v->path);
        if (cov && cov->is_oem_legit_ovl) continue;

        /* Check if VMA maps /data block device under a RO system path */
        if (snap->data_dev != 0 && v->dev_major == data_maj && v->dev_minor == data_min) {
            maps_ghost_dev++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "Zygote VMA %s backed by /data dev=%u:%u",
                         v->path, v->dev_major, v->dev_minor);
            }
            continue;
        }

        /* MNT_DETACH orphan-VMA check: RO system VMA whose backing dev is completely absent from mountinfo */
        if (snap->mnt_count > 0 && (v->dev_major != 0 || v->dev_minor != 0)) {
            bool dev_in_mi = false;
            for (int j = 0; j < snap->mnt_count; j++) {
                if (snap->mnts[j].major == v->dev_major && snap->mnts[j].minor == v->dev_minor) {
                    dev_in_mi = true;
                    break;
                }
            }
            if (!dev_in_mi) {
                detached_vma_dev++;
                maps_ghost_dev++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev),
                             "RO system VMA %s backed by detached dev=%u:%u (absent from mountinfo)",
                             v->path, v->dev_major, v->dev_minor);
                }
                continue;
            }
        }

        /* Compare VMA (dev, ino) with current namespace stat (API 28-29 & 3-ABI safe) */
        uint32_t st_maj = 0, st_min = 0;
        uint64_t st_ino = 0;
        if (ksu_stat_basic(snap, v->path, 0, &st_maj, &st_min, &st_ino, nullptr, nullptr, nullptr) == 0) {
            if (st_maj != v->dev_major || st_min != v->dev_minor || st_ino != v->inode) {
                if (!cov || strstr(cov->fs_type, "overlay") == nullptr) {
                    maps_ghost_dev++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "Zygote maps split on %s: maps=%u:%u/%llu != disk=%u:%u/%llu",
                                 v->path, v->dev_major, v->dev_minor, static_cast<unsigned long long>(v->inode),
                                 st_maj, st_min, static_cast<unsigned long long>(st_ino));
                    }
                }
            }
        }
    }

    /* 2b. KSM-T5: Zygote-inherited zero-dirty RO VMA first-4KB <-> reopened disk pread64 content check.
     * Pierces Kasumi SPOOF + maps_rules (Zygote uid=0 is always VIEW; child SPOOF reopens stock EROFS). */
    int vma_content_checked = 0, vma_content_split = 0;
    size_t c6_pg = snap->page_size ? snap->page_size : 4096u;
    if (snap->smaps_ok) {
        char last_cpath[256] = "";
        for (int i = 0; i < snap->vma_count && vma_content_checked < 32; i++) {
            const hb_vma_t *v = &snap->vmas[i];
            if (v->path[0] != '/' || !v->r || v->w || v->offset != 0) continue;
            if (v->end <= v->start) continue;
            size_t vma_len = static_cast<size_t>(v->end - v->start);
            if (vma_len < c6_pg || vma_len < 4096u) continue;
            if (v->private_dirty_kb != 0 || v->shared_dirty_kb != 0 || v->anon_kb != 0) continue;
            if (strcmp(v->path, last_cpath) == 0) continue;
            if (strstr(v->path, "(deleted)") != nullptr) continue;
            int is_ro_sys = (strncmp(v->path, "/system/", 8) == 0 || strncmp(v->path, "/vendor/", 8) == 0 ||
                             strncmp(v->path, "/product/", 9) == 0 || strncmp(v->path, "/system_ext/", 12) == 0 ||
                             strncmp(v->path, "/odm/", 5) == 0 || strncmp(v->path, "/my_", 4) == 0);
            if (!is_ro_sys) continue;
            const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, v->path);
            if (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != nullptr)) continue;
            unsigned char mc = 0;
            if (hb::sys::mincore(reinterpret_cast<void *>(v->start), c6_pg, &mc) != 0 || !(mc & 1u)) continue;

            snprintf(last_cpath, sizeof(last_cpath), "%s", v->path);
            uint8_t mem_pg[4096], disk_pg[4096];
            if (hb_safe_copy_from_self(reinterpret_cast<const void *>(v->start), mem_pg, sizeof(mem_pg)) != 0) {
                continue;
            }
            long dfd_r = hb::sys::openat(AT_FDCWD, v->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
            if (dfd_r < 0) continue;
            hb::ScopedFd dfd(static_cast<int>(dfd_r));

            long pr = 0;
            do {
                pr = hb::sys::pread64(dfd.get(), disk_pg, sizeof(disk_pg), 0);
            } while (pr == -EINTR);
            if (pr != static_cast<long>(sizeof(disk_pg))) continue;

            hb::CheckedSpan mem_span(mem_pg, sizeof(mem_pg));
            hb::CheckedSpan disk_span(disk_pg, sizeof(disk_pg));
            vma_content_checked++;
            if (mem_span.size() == disk_span.size() &&
                memcmp(mem_span.data(), disk_span.data(), mem_span.size()) != 0) {
                vma_content_split++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev),
                             "Zygote zero-dirty VMA page 0 != reopened disk pread64 on %s (SPOOF/maps_spoof split!)",
                             v->path);
                }
            }
        }
    }

    /* 3. /sys/fs/ext4/loop0..63 vs mountinfo diff (Tier 2 heuristic; 0 FP on APEX/OPEX) */
    struct stat probe_st;
    int ext4_probe_rc = lstat("/sys/fs/ext4/_hb_no_loop", &probe_st);
    int ext4_eacces_means_exists = (ext4_probe_rc < 0 && errno == ENOENT);
    if (ext4_eacces_means_exists) {
        for (int l = 0; l < 64; l++) {
            char lp[48];
            snprintf(lp, sizeof(lp), "/sys/fs/ext4/loop%d", l);
            struct stat st;
            int rc = lstat(lp, &st);
            if (rc == 0 || (rc < 0 && errno == EACCES)) {
                char devname[32];
                snprintf(devname, sizeof(devname), "/dev/block/loop%d", l);
                int in_mi = 0;
                for (int j = 0; j < snap->mnt_count; j++) {
                    if (strcmp(snap->mnts[j].source, devname) == 0) { in_mi = 1; break; }
                }
                if (!in_mi) extra_ext4_loops++;
            }
        }
    }

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("nonStdDebugfs", nonstd_debugfs);
        jw.kv_i64("procSysTmpfs", proc_sys_tmpfs, true);
        jw.kv_i64("mapsGhostDev", maps_ghost_dev, true);
        jw.kv_i64("detachedVmaDev", detached_vma_dev, true);
        jw.kv_i64("vmaContentChecked", vma_content_checked, true);
        jw.kv_i64("vmaContentSplit", vma_content_split, true);
        jw.kv_i64("cleanNsAnomaly", clean_ns_anomaly, true);
        jw.kv_i64("extraExt4Loops", extra_ext4_loops, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    const int hard = nonstd_debugfs + proc_sys_tmpfs + maps_ghost_dev + vma_content_split;
    const int soft = clean_ns_anomaly + extra_ext4_loops;
    if (hard > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Persistent global residue: nonstd_debugfs=%d proc/sys_tmpfs=%d maps_ghost=%d vma_split=%d",
                 nonstd_debugfs, proc_sys_tmpfs, maps_ghost_dev, vma_content_split);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          1, 60, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (soft > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Global namespace/loop heuristic: clean_ns=%d unmounted_ext4_loops=%d",
                 clean_ns_anomaly, extra_ext4_loops);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          2, 20, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev[0] ? ev : "unlisted /sys/fs/ext4/loop* node(s)",
                          raw_ptr);
    } else if (snap->mnt_count == 0 && snap->vma_count == 0) {
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "Mount table and VMA snapshot both unavailable (0 mounts, 0 VMAs)",
                          "gracefully degraded to UNAVAILABLE",
                          raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "No debugfs, /proc|/sys tmpfs masks, maps ghost, or Zygote zero-dirty VMA splits (%d VMAs verified)",
                 vma_content_checked);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          sum, "root propagation, ext4 loops & Zygote zero-dirty page-0 pread64 intact",
                          raw_ptr);
    }
}

/* ============================================================================
 * [C7] O_PATH /proc/self/fdinfo/<pfd> mnt_id/ino <-> statx <-> fstatfs(f_fsid)
 * Pierces VFS/statx/mountinfo hooks via independent fs/proc/fd.c seq_show path.
 * ============================================================================ */
void hb_probe_c7_fdinfo_oracle(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    int hits = w->c7_mntid_mismatch_hits + w->c7_ino_mismatch_hits + w->c7_fsid_mismatch_hits;
    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("filesChecked", w->c7_files_checked);
        jw.kv_i64("mntIdMismatch", w->c7_mntid_mismatch_hits, true);
        jw.kv_i64("inoMismatch", w->c7_ino_mismatch_hits, true);
        jw.kv_i64("fsidMismatch", w->c7_fsid_mismatch_hits, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (w->c7_files_checked == 0) {
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No /proc/self/fdinfo entries readable for RO O_PATH samples",
                          "gracefully skipped (fdinfo unavailable or 0 RO files scanned)",
                          raw_ptr);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "O_PATH fdinfo/fstatfs oracle break: mnt_id=%d ino=%d fsid=%d (%d RO files)",
                 w->c7_mntid_mismatch_hits, w->c7_ino_mismatch_hits,
                 w->c7_fsid_mismatch_hits, w->c7_files_checked);
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, w->c7_first_ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO O_PATH fdinfo mnt_id/ino & fstatfs f_fsid match statx & mountinfo",
                 w->c7_files_checked);
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified /proc/self/fdinfo mnt_id & ino == statx == fstatfs(O_PATH)",
                          raw_ptr);
    }
}

/* ============================================================================
 * [C8] KSM-T1: Kasumi SPOOF-Piercing Directory lseek(SEEK_END/12) + Linear d_off Oracle
 * ============================================================================ */
void hb_probe_c8_kasumi_dir_lseek(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    static constexpr const char *k_dirs[] = {
        "/", "/system", "/system/bin", "/system/etc", "/system/etc/security",
        "/system/etc/security/cacerts", "/system/etc/selinux", "/system/framework",
        "/system/lib64", "/system/lib", "/system/fonts", "/system/app", "/system/priv-app",
        "/vendor", "/vendor/bin", "/vendor/etc", "/vendor/lib64", "/vendor/lib",
        "/vendor/etc/vintf", "/product", "/product/etc", "/product/overlay",
        "/product/priv-app", "/system_ext", "/system_ext/etc", "/odm/etc"
    };

    int dirs_checked = 0, a1_seek_end_hits = 0, a2_seek12_einval_hits = 0, a3_linear_doff_hits = 0;
    char ev[350] = "";

    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        const char *dir = k_dirs[i];
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, dir);
        if (cov && (strcmp(cov->fs_type, "tmpfs") == 0 ||
                    strcmp(cov->fs_type, "proc") == 0 ||
                    strcmp(cov->fs_type, "sysfs") == 0)) {
            continue;
        }

        long dfd_r = hb::sys::openat(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd_r < 0) continue;
        hb::ScopedFd dfd(static_cast<int>(dfd_r));

        struct statfs sfs;
        struct stat st;
        if (fstatfs(dfd.get(), &sfs) != 0 || fstat(dfd.get(), &st) != 0 ||
            static_cast<unsigned long>(sfs.f_type) == TMPFS_MAGIC) {
            continue;
        }

        dirs_checked++;
        int is_oem_ovl = (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != nullptr));
        int is_erofs = (static_cast<unsigned long>(sfs.f_type) == EROFS_SUPER_MAGIC_V1);
        int is_ext4  = (static_cast<unsigned long>(sfs.f_type) == EXT4_SUPER_MAGIC);
        int is_f2fs  = (static_cast<unsigned long>(sfs.f_type) == F2FS_SUPER_MAGIC);

        /* A1 (All RO FS): 3 consecutive lseek64(fd, 0, SEEK_END) MUST be idempotent.
         * Uses hb::sys::lseek64 (_llseek on ARM32). */
        int64_t r1 = hb::sys::lseek64(dfd.get(), 0, SEEK_END);
        int64_t r2 = hb::sys::lseek64(dfd.get(), 0, SEEK_END);
        int64_t r3 = hb::sys::lseek64(dfd.get(), 0, SEEK_END);
        if (r1 > 0 && r2 == r1 + 1 && r3 == r2 + 1) {
            a1_seek_end_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: lseek(0,SEEK_END) non-idempotent %lld->%lld->%lld (virtual dir cookie drift)",
                         dir, static_cast<long long>(r1), static_cast<long long>(r2),
                         static_cast<long long>(r3));
            }
        }

        /* A2 (Pure EROFS/EXT4/F2FS, st_size>=24): Fresh dirfd lseek64(12, SEEK_SET) MUST NOT return -EINVAL */
        if (!is_oem_ovl && (is_erofs || is_ext4 || is_f2fs) && st.st_size >= 24) {
            long dfd2_r = hb::sys::openat(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            if (dfd2_r >= 0) {
                hb::ScopedFd dfd2(static_cast<int>(dfd2_r));
                int64_t s12 = hb::sys::lseek64(dfd2.get(), 12, SEEK_SET);
                if (s12 == -EINVAL) {
                    a2_seek12_einval_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s: fresh dirfd lseek(12,SEEK_SET)==-EINVAL (f_type=0x%lx sz=%lld)",
                                 dir, static_cast<unsigned long>(sfs.f_type),
                                 static_cast<long long>(st.st_size));
                    }
                }
            }
        }

        /* A3 (Strict EROFS/EXT4 ONLY — NEVER F2FS!): getdents64 d_off == 1, 2, 3, 4 monotonic +1 */
        if (!is_oem_ovl && (is_erofs || is_ext4)) {
            if (hb::sys::lseek64(dfd.get(), 0, SEEK_SET) == 0) {
                uint8_t dbuf[4096];
                long nr = hb::sys::getdents64(dfd.get(), dbuf, sizeof(dbuf));
                int64_t offs[6] = { 0 };
                int cnt = 0;
                if (nr > 0 && static_cast<size_t>(nr) <= sizeof(dbuf)) {
                    /* CheckedSpan + memcpy decoding eliminates alignment & d_reclen OOB UB */
                    static constexpr size_t kDirent64HdrMin = 19u; /* d_ino(8)+d_off(8)+d_reclen(2)+d_type(1) */
                    hb::CheckedSpan dspan(dbuf, static_cast<size_t>(nr));
                    size_t pos = 0;
                    while (cnt < 6 && dspan.in_bounds(pos, kDirent64HdrMin)) {
                        int64_t d_off = 0;
                        uint16_t d_reclen = 0;
                        if (!dspan.read<int64_t>(pos + 8u, &d_off) ||
                            !dspan.read<uint16_t>(pos + 16u, &d_reclen)) {
                            break;
                        }
                        if (d_reclen < kDirent64HdrMin || !dspan.in_bounds(pos, d_reclen)) {
                            break;
                        }
                        pos += d_reclen;
                        offs[cnt++] = d_off;
                    }
                }
                if (cnt >= 4 && offs[0] == 1 && offs[1] == 2 && offs[2] == 3 && offs[3] == 4) {
                    a3_linear_doff_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s: getdents64 linear +1 d_off=[%lld,%lld,%lld,%lld] on f_type=0x%lx",
                                 dir, static_cast<long long>(offs[0]), static_cast<long long>(offs[1]),
                                 static_cast<long long>(offs[2]), static_cast<long long>(offs[3]),
                                 static_cast<unsigned long>(sfs.f_type));
                    }
                }
            }
        }
    }

    int hits = a1_seek_end_hits + a2_seek12_einval_hits + a3_linear_doff_hits;
    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("dirsChecked", dirs_checked);
        jw.kv_i64("seekEndHits", a1_seek_end_hits, true);
        jw.kv_i64("seek12EinvalHits", a2_seek12_einval_hits, true);
        jw.kv_i64("linearDoffHits", a3_linear_doff_hits, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (dirs_checked == 0) {
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No readable RO system directories available for C8",
                          "skipped cleanly", raw_ptr);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "RO directory seek/cursor anomaly: seek_end=%d seek12=%d linear_doff=%d (%d dirs)",
                 a1_seek_end_hits, a2_seek12_einval_hits, a3_linear_doff_hits, dirs_checked);
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 70, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO parent dirs preserve POSIX SEEK_END idempotency, lseek(12) & native d_off",
                 dirs_checked);
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 SEEK_END cookie drifts, 0 lseek(12)==-EINVAL, 0 linear +1 d_off sequences",
                          raw_ptr);
    }
}

/* ============================================================================
 * [C9] KSM-T4: Kasumi inotify_add_watch + /proc/self/fdinfo/<ifd> Oracle
 * ============================================================================ */
void hb_probe_c9_kasumi_inotify_fdinfo(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    /* 1. Self-calibrate per-superblock fhandle-bytes baseline on clean system anchors */
    static constexpr const char *k_anchors[] = {
        "/system/bin/app_process64", "/system/bin/app_process32",
        "/system/lib64/libc.so", "/system/lib/libc.so",
        "/system/etc", "/vendor/etc", "/product/etc", "/system_ext/etc"
    };
    uint32_t base_sdev[10];
    int base_has_fh[10];
    int base_cnt = 0;

    for (size_t i = 0; i < sizeof(k_anchors) / sizeof(k_anchors[0]) && base_cnt < 10; i++) {
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, k_anchors[i]);
        if (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != nullptr)) continue;
        uint32_t st_maj = 0, st_min = 0;
        uint64_t st_ino = 0;
        uint16_t st_mode = 0;
        if (ksu_stat_basic(snap, k_anchors[i], AT_SYMLINK_NOFOLLOW,
                           &st_maj, &st_min, &st_ino, &st_mode, nullptr, nullptr) != 0) {
            continue;
        }
        if (S_ISLNK(st_mode)) continue;
        uint32_t exp_sdev = (st_maj << 20) | st_min;
        int seen = 0;
        for (int b = 0; b < base_cnt; b++) {
            if (base_sdev[b] == exp_sdev) { seen = 1; break; }
        }
        if (seen) continue;
        uint64_t f_ino = 0;
        uint32_t f_sdev = 0;
        int f_fh = 0, werr = 0;
        if (probe_single_inotify_fdinfo(k_anchors[i], &f_ino, &f_sdev, &f_fh, &werr) == 0 &&
            f_sdev == exp_sdev && f_ino == st_ino) {
            base_sdev[base_cnt] = exp_sdev;
            base_has_fh[base_cnt] = f_fh;
            base_cnt++;
        }
    }

    /* 2. Build deduplicated probe list: Phase 1 candidates + high-value RO files & dirs */
    char targets[32][256];
    int tcnt = 0;
    if (w->c1_sample_path[0] && tcnt < 32) {
        snprintf(targets[tcnt++], sizeof(targets[0]), "%s", w->c1_sample_path);
    }
    for (int i = 0; i < w->c2_cand_count && tcnt < 32; i++) {
        int dup = 0;
        for (int k = 0; k < tcnt; k++) {
            if (strcmp(targets[k], w->c2_candidates[i]) == 0) { dup = 1; break; }
        }
        if (!dup) snprintf(targets[tcnt++], sizeof(targets[0]), "%s", w->c2_candidates[i]);
    }
    static constexpr const char *k_extra[] = {
        "/system/bin/app_process64", "/system/bin/app_process32",
        "/system/lib64/libc.so", "/system/lib/libc.so",
        "/system/lib64/libart.so", "/system/lib/libart.so",
        "/system/lib64/libandroid_runtime.so", "/system/framework/framework.jar",
        "/system/fonts/Roboto-Regular.ttf", "/system/build.prop", "/vendor/build.prop",
        "/system/etc", "/vendor/etc", "/product/etc", "/system/bin",
        "/system/lib64", "/system/lib", "/odm/etc"
    };
    for (size_t i = 0; i < sizeof(k_extra) / sizeof(k_extra[0]) && tcnt < 32; i++) {
        int dup = 0;
        for (int k = 0; k < tcnt; k++) {
            if (strcmp(targets[k], k_extra[i]) == 0) { dup = 1; break; }
        }
        if (!dup) snprintf(targets[tcnt++], sizeof(targets[0]), "%s", k_extra[i]);
    }

    int watched = 0, sdev_ino_split = 0, fhandle_missing = 0, ksm_ino_hits = 0, eopnotsupp_hits = 0;
    char ev[350] = "";

    for (int i = 0; i < tcnt; i++) {
        const char *p = targets[i];
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, p);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != nullptr) continue;
        if (strcmp(cov->fs_type, "erofs") != 0 && strcmp(cov->fs_type, "ext4") != 0) continue;

        uint32_t st_maj = 0, st_min = 0;
        uint64_t st_ino = 0;
        uint16_t st_mode = 0;
        struct statfs sfs;
        if (ksu_stat_basic(snap, p, AT_SYMLINK_NOFOLLOW,
                           &st_maj, &st_min, &st_ino, &st_mode, nullptr, nullptr) != 0) {
            continue;
        }
        if (S_ISLNK(st_mode)) continue;
        if (statfs(p, &sfs) != 0) continue;
        if (static_cast<unsigned long>(sfs.f_type) != EROFS_SUPER_MAGIC_V1 &&
            static_cast<unsigned long>(sfs.f_type) != EXT4_SUPER_MAGIC) {
            continue;
        }

        /* Resolve canonical path via O_PATH so parent symlinks onto OEM RO overlays are excluded */
        long pfd_r = hb::sys::openat(AT_FDCWD, p, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
        if (pfd_r >= 0) {
            hb::ScopedFd pfd_chk(static_cast<int>(pfd_r));
            char fdp[64], realp[256];
            snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", pfd_chk.get());
            long rlen = hb::sys::readlinkat(AT_FDCWD, fdp, realp, sizeof(realp) - 1);
            if (rlen > 0) {
                realp[static_cast<size_t>(rlen)] = '\0';
                const hb_mnt_t *cov_real = hb_find_covering_mount(snap->mnts, snap->mnt_count, realp);
                if (cov_real && (cov_real->is_oem_legit_ovl || strstr(cov_real->fs_type, "overlay") != nullptr)) {
                    continue;
                }
            }
        }

        uint32_t exp_sdev = (st_maj << 20) | st_min;
        int sdev_has_fh_base = -1;
        for (int b = 0; b < base_cnt; b++) {
            if (base_sdev[b] == exp_sdev) { sdev_has_fh_base = base_has_fh[b]; break; }
        }

        uint64_t f_ino = 0;
        uint32_t f_sdev = 0;
        int f_fh = 0, werr = 0;
        int rc = probe_single_inotify_fdinfo(p, &f_ino, &f_sdev, &f_fh, &werr);
        if (rc < 0) {
            if (werr == EOPNOTSUPP && sdev_has_fh_base >= 0) {
                eopnotsupp_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev),
                             "%s: inotify_add_watch returned EOPNOTSUPP on native sdev=0x%x", p, exp_sdev);
                }
            }
            continue;
        }

        watched++;
        if (f_sdev != exp_sdev || f_ino != st_ino) {
            sdev_ino_split++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: inotify fdinfo(sdev=0x%x ino=0x%llx) != statx(sdev=0x%x ino=0x%llx)",
                         p, f_sdev, static_cast<unsigned long long>(f_ino),
                         exp_sdev, static_cast<unsigned long long>(st_ino));
            }
        }
        if (f_ino >= 0xC0000000ULL && f_ino < 0xFFFFFF00ULL) {
            int oob = 0;
            if (static_cast<unsigned long>(sfs.f_type) == EROFS_SUPER_MAGIC_V1 &&
                sfs.f_blocks > 0 && sfs.f_bsize >= 4096) {
                oob = (f_ino >= (static_cast<uint64_t>(sfs.f_blocks) * static_cast<uint64_t>(sfs.f_bsize)) / 16ULL);
            } else if (static_cast<unsigned long>(sfs.f_type) == EXT4_SUPER_MAGIC && sfs.f_files > 0) {
                oob = (f_ino > static_cast<uint64_t>(sfs.f_files));
            }
            if (oob) {
                ksm_ino_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "%s: inotify fdinfo synthetic ino=0x%llx",
                             p, static_cast<unsigned long long>(f_ino));
                }
            }
        }
        if (sdev_has_fh_base == 1 && f_fh == 0) {
            fhandle_missing++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: inotify fdinfo missing fhandle-bytes on exportfs-verified sdev=0x%x (ino=0x%llx)",
                         p, exp_sdev, static_cast<unsigned long long>(f_ino));
            }
        }
    }

    int hits = sdev_ino_split + fhandle_missing + ksm_ino_hits + eopnotsupp_hits;
    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("baseSuperblocks", base_cnt);
        jw.kv_i64("watched", watched, true);
        jw.kv_i64("sdevInoSplit", sdev_ino_split, true);
        jw.kv_i64("fhandleMissing", fhandle_missing, true);
        jw.kv_i64("ksmInoHits", ksm_ino_hits, true);
        jw.kv_i64("eopnotsuppHits", eopnotsupp_hits, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (watched == 0 && eopnotsupp_hits == 0) {
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "inotify_add_watch / fdinfo unavailable on RO partitions in this sandbox",
                          "0 RO targets watched (gracefully skipped)", raw_ptr);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "inotify fdinfo anomaly: sdev_ino=%d no_fhandle=%d synth_ino=%d eopnotsupp=%d (%d watched)",
                 sdev_ino_split, fhandle_missing, ksm_ino_hits, eopnotsupp_hits, watched);
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 65, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO inotify watches match statx sdev/ino & preserve exportfs fhandle-bytes (%d sbs)",
                 watched, base_cnt);
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified inotify fdinfo sdev==MKDEV(maj,min), ino==stx_ino & fhandle-bytes intact",
                          raw_ptr);
    }
}

} // extern "C"

namespace {

/* ============================================================================
 * C2 Binary IPC Struct & Helper Functions (100% Async-Signal-Safe Child)
 * ============================================================================ */
enum c2_ev_kind_t : int {
    C2_EV_NONE = 0,
    C2_EV_W_OK = 1,
    C2_EV_FSTATFS_TYPE = 2,
    C2_EV_FSTATFS_RDONLY = 3,
    C2_EV_XATTR_SPLIT = 4,
    C2_EV_XATTR_OVERLAY = 5,
    C2_EV_MMAP_SPLIT = 6,
    C2_EV_MINCORE_HOLE = 7
};

struct c2_child_res_t {
    int checked;
    int w_ok_eacces;
    int mmap_dev_ino_split;
    int mmap_mincore_hole;
    int fstatfs_mismatch;
    int xattr_mismatch;
    int child_done;

    int ev_kind;
    int ev_cand_idx;
    long ev_err;
    uint64_t ev_f_type;
    uint64_t ev_f_flags;
    uint32_t ev_maps_maj;
    uint32_t ev_maps_min;
    uint64_t ev_maps_ino;
    char ev_str1[160];
    char ev_str2[160];
};

/* ============================================================================
 * B6 Helpers
 * ============================================================================ */
static int hb_b6_read_thread_vol_ctx(long *out_vol) noexcept {
    char buf[4096];
    long fd_r = hb::sys::openat(AT_FDCWD, "/proc/thread-self/status", O_RDONLY | O_CLOEXEC, 0);
    if (fd_r < 0) return -1;
    hb::ScopedFd fd(static_cast<int>(fd_r));

    size_t got = 0;
    while (got + 1 < sizeof(buf)) {
        long n = hb::sys::read(fd.get(), buf + got, sizeof(buf) - 1 - got);
        if (n == -EINTR) continue;
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    if (got == 0) return -1;
    buf[got] = '\0';

    const char *p = strstr(buf, "voluntary_ctxt_switches:");
    if (!p) return -1;
    p += sizeof("voluntary_ctxt_switches:") - 1;
    while (*p == ' ' || *p == '\t') p++;
    char *endp = nullptr;
    long v = strtol(p, &endp, 10);
    if (endp == p) return -1;
    *out_vol = v;
    return 0;
}

static long hb_b6_pick_absent_uid(long start_u, long min_u) noexcept {
    for (long u = start_u; u >= min_u; u--) {
        if (u == 9999L) continue;
        if (hb::sys::getpriority(PRIO_USER, static_cast<int>(u)) == -ESRCH) {
            return u;
        }
    }
    return -1L;
}

/* ============================================================================
 * D2S Kernel selinuxfs/status ABI Layout
 * ============================================================================ */
struct hb_se_status_t {
    uint32_t version;
    uint32_t sequence;
    uint32_t enforcing;
    uint32_t policyload;
    uint32_t deny_unknown;
};

/* ============================================================================
 * D3 Property Contexts & Bionic prop_area Integrity Helpers
 * AUD-12: Dynamic OwnedArray<ctx_entry_t> eliminates fixed 1024-entry truncation FP
 * on heavy OEM ROMs while guarding against OOM via ctx_set_t::oom.
 * ============================================================================ */
struct ctx_entry_t {
    char val[80];
};

struct ctx_set_t {
    hb::OwnedArray<ctx_entry_t> items;
    bool oom = false;
};

static void ctx_set_add(ctx_set_t *s, const char *val) noexcept {
    if (!s || !val || strncmp(val, "u:object_r:", 11) != 0) return;
    if (s->oom) return;
    for (size_t i = 0; i < s->items.size(); i++) {
        if (strcmp(s->items[i].val, val) == 0) return;
    }
    ctx_entry_t entry;
    snprintf(entry.val, sizeof(entry.val), "%s", val);
    if (!s->items.push_back(entry)) {
        s->oom = true;
    }
}

static int ctx_set_has(const ctx_set_t *s, const char *val) noexcept {
    if (!s || !val) return 0;
    for (size_t i = 0; i < s->items.size(); i++) {
        if (strcmp(s->items[i].val, val) == 0) return 1;
    }
    return 0;
}

/* Parse AOSP PropertyInfoArea binary header (v1, Android 10-17) with CheckedSpan */
static int parse_property_info_contexts(ctx_set_t *out, uint32_t *out_ver) noexcept {
    ScopedCAlloc fbuf;
    if (hb_raw_read_file("/dev/__properties__/property_info", &fbuf.ptr, &fbuf.len, nullptr) != 0 || !fbuf) {
        return -1;
    }
    hb::CheckedSpan fspan(fbuf.ptr, fbuf.len);
    if (!fspan.in_bounds(0, 28u)) return -1;

    uint32_t cur_ver = 0, min_ver = 0, area_sz = 0, ctx_off = 0, typ_off = 0;
    (void)fspan.read<uint32_t>(0, &cur_ver);
    (void)fspan.read<uint32_t>(4, &min_ver);
    (void)fspan.read<uint32_t>(8, &area_sz);
    (void)fspan.read<uint32_t>(12, &ctx_off);
    (void)fspan.read<uint32_t>(16, &typ_off);
    if (out_ver) *out_ver = cur_ver;

    /* Forward-compat guard (Android 18 v2 safe fallback) */
    if (min_ver > 1u || static_cast<size_t>(area_sz) > fspan.size() ||
        ctx_off < 24u || ctx_off >= area_sz || typ_off <= ctx_off || typ_off > area_sz) {
        return -2;
    }

    hb::CheckedSpan area = fspan.subspan(0, area_sz);
    uint32_t num = 0;
    if (area.read<uint32_t>(ctx_off, &num) && num > 0 && num < 16384u) {
        size_t table_off = static_cast<size_t>(ctx_off) + 4u;
        size_t table_bytes = static_cast<size_t>(num) * 4u;
        if (area.in_bounds(table_off, table_bytes)) {
            for (uint32_t i = 0; i < num; i++) {
                uint32_t soff = 0;
                if (!area.read<uint32_t>(table_off + static_cast<size_t>(i) * 4u, &soff)) continue;
                size_t slen = 0;
                if (area.cstr_len(soff, &slen)) {
                    const char *s = reinterpret_cast<const char *>(area.data() + soff);
                    if (strncmp(s, "u:object_r:", 11) == 0) {
                        ctx_set_add(out, s);
                    }
                }
            }
        }
    }
    return 0;
}

static bool d3_read_contexts_file(const char *path, ctx_set_t *out) noexcept {
    ScopedCAlloc fbuf;
    if (hb_raw_read_file(path, &fbuf.ptr, &fbuf.len, nullptr) != 0 || !fbuf) {
        return false;
    }
    char *line = fbuf.ptr;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '\0' && *p != '#') {
            char key[128] = "", ctxs[96] = "";
            if (sscanf(p, "%127s %95s", key, ctxs) == 2 && strncmp(ctxs, "u:object_r:", 11) == 0) {
                ctx_set_add(out, ctxs);
            }
        }
        line = nl ? (nl + 1) : nullptr;
    }
    return true;
}

static bool str_ends_with(const char *s, const char *suffix) noexcept {
    if (!s || !suffix) return false;
    size_t sl = strlen(s);
    size_t fl = strlen(suffix);
    return (sl >= fl && strcmp(s + (sl - fl), suffix) == 0);
}

/* P1-15: Read standard AOSP + DLKM + OEM (ColorOS/OnePlus/HyperOS/MIUI) *_property_contexts */
static int parse_disk_property_contexts(ctx_set_t *out, int *files_read) noexcept {
    static constexpr const char *k_paths[] = {
        "/system/etc/selinux/plat_property_contexts",
        "/system_ext/etc/selinux/system_ext_property_contexts",
        "/product/etc/selinux/product_property_contexts",
        "/vendor/etc/selinux/vendor_property_contexts",
        "/odm/etc/selinux/odm_property_contexts",
        "/odm/etc/selinux/precompiled_property_contexts",
        "/system_dlkm/etc/selinux/system_dlkm_property_contexts",
        "/vendor_dlkm/etc/selinux/vendor_dlkm_property_contexts",
        "/my_product/etc/selinux/my_product_property_contexts",
        "/my_product/etc/selinux/product_property_contexts",
        "/my_product/etc/selinux/oplus_property_contexts",
        "/my_heytap/etc/selinux/my_heytap_property_contexts",
        "/my_stock/etc/selinux/my_stock_property_contexts",
        "/mi_ext/etc/selinux/mi_ext_property_contexts",
        "/mi_ext/etc/selinux/product_property_contexts"
    };

    static constexpr const char *k_oem_dirs[] = {
        "/system_dlkm/etc/selinux",
        "/vendor_dlkm/etc/selinux",
        "/my_product/etc/selinux",
        "/my_heytap/etc/selinux",
        "/my_stock/etc/selinux",
        "/mi_ext/etc/selinux"
    };

    char seen_paths[48][160];
    int seen_cnt = 0;
    auto mark_seen = [&](const char *p) -> bool {
        for (int k = 0; k < seen_cnt; k++) {
            if (strcmp(seen_paths[k], p) == 0) return false;
        }
        if (seen_cnt < 48) {
            snprintf(seen_paths[seen_cnt++], sizeof(seen_paths[0]), "%s", p);
        }
        return true;
    };

    int plat_ok = 0, vend_ok = 0;
    *files_read = 0;

    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
        if (!d3_read_contexts_file(k_paths[i], out)) continue;
        (void)mark_seen(k_paths[i]);
        (*files_read)++;
        if (i == 0) plat_ok = 1;
        if (i == 3 || i == 5) vend_ok = 1;
    }

    /* Opportunistic directory scan on RO DLKM/OEM selinux dirs to catch any vendor-named *_property_contexts */
    for (size_t d = 0; d < sizeof(k_oem_dirs) / sizeof(k_oem_dirs[0]); d++) {
        long dfd_r = hb::sys::openat(AT_FDCWD, k_oem_dirs[d], O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd_r < 0) continue;
        hb::ScopedFd dfd(static_cast<int>(dfd_r));

        uint8_t dbuf[4096];
        for (;;) {
            long nr = hb::sys::getdents64(dfd.get(), dbuf, sizeof(dbuf));
            if (nr <= 0 || static_cast<size_t>(nr) > sizeof(dbuf)) break;
            static constexpr size_t kDirentHdr = 19u;
            hb::CheckedSpan dspan(dbuf, static_cast<size_t>(nr));
            size_t pos = 0;
            while (dspan.in_bounds(pos, kDirentHdr)) {
                uint16_t reclen = 0;
                if (!dspan.read<uint16_t>(pos + 16u, &reclen) ||
                    reclen < kDirentHdr || !dspan.in_bounds(pos, reclen)) {
                    break;
                }
                size_t name_off = pos + kDirentHdr;
                size_t max_name = static_cast<size_t>(reclen) - kDirentHdr;
                const char *name_ptr = reinterpret_cast<const char *>(dspan.data() + name_off);
                size_t nlen = strnlen(name_ptr, max_name);
                if (nlen > 0 && nlen < max_name && str_ends_with(name_ptr, "_property_contexts")) {
                    char full[160];
                    int fn = snprintf(full, sizeof(full), "%s/%s", k_oem_dirs[d], name_ptr);
                    if (fn > 0 && static_cast<size_t>(fn) < sizeof(full) && mark_seen(full)) {
                        if (d3_read_contexts_file(full, out)) {
                            (*files_read)++;
                        }
                    }
                }
                pos += reclen;
            }
        }
    }

    return (plat_ok && vend_ok) ? 0 : -1;
}

struct ro_serial_ctx_t {
    int ro_total;
    int ro_sec_modified;
    int ro_other_modified;
    char first_mod[220];
};

static int is_security_immutable_ro_prop(const char *name) noexcept {
    static constexpr const char *k_sec[] = {
        "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked",
        "ro.boot.vbmeta.device_state",
        "ro.boot.vbmeta.digest",
        "ro.boot.vbmeta.public_key_digest",
        "ro.boot.veritymode",
        "ro.boot.warranty_bit",
        "ro.boot.selinux",
        "ro.boot.mode",
        "ro.boot.bootreason",
        "ro.debuggable",
        "ro.secure",
        "ro.adb.secure",
        "ro.build.tags",
        "ro.build.type"
    };
    for (size_t i = 0; i < sizeof(k_sec) / sizeof(k_sec[0]); i++) {
        if (strcmp(name, k_sec[i]) == 0) return 1;
    }
    return 0;
}

/* J3 / D3+: Bionic prop_area bump-allocator conservation, empty-leaf & leaf-offset monotonicity audit.
 * All 4 uint32_t integer wraparound hazards eliminated via CheckedSpan + subtraction bounds. */
struct pa_walk_t {
    hb::CheckedSpan span;
    int nodes_visited;
    int empty_leaves;
    int order_anom;
    uint64_t accounted_bytes;
    char order_ev[220];
};

static void walk_prop_bt(pa_walk_t *w, uint32_t off, int depth) noexcept {
    if (depth > 48 || w->nodes_visited > 2048) return;
    /* Wraparound Fix #1: subtraction bounds via CheckedSpan::in_bounds (no off + 20u wrap) */
    if (!w->span.in_bounds(off, 20u)) return;
    w->nodes_visited++;

    uint32_t namelen = 0, prop_off = 0, left = 0, right = 0, children = 0;
    (void)w->span.read<uint32_t>(static_cast<size_t>(off) + 0u,  &namelen);
    (void)w->span.read<uint32_t>(static_cast<size_t>(off) + 4u,  &prop_off);
    (void)w->span.read<uint32_t>(static_cast<size_t>(off) + 8u,  &left);
    (void)w->span.read<uint32_t>(static_cast<size_t>(off) + 12u, &right);
    (void)w->span.read<uint32_t>(static_cast<size_t>(off) + 16u, &children);

    /* Wraparound Fix #2: bound namelen first, then check 20 + namelen + 1 via CheckedSpan */
    if (namelen > 256u) return;
    size_t bt_raw = 20u + static_cast<size_t>(namelen) + 1u;
    if (!w->span.in_bounds(off, bt_raw)) return;

    uint32_t bt_aligned = static_cast<uint32_t>((bt_raw + 3u) & ~static_cast<size_t>(3u));
    w->accounted_bytes += bt_aligned;

    /* Non-root prop_bt with children==0 && prop==0 cannot exist in stock init (resetprop --delete tombstone) */
    if (off != 0 && children == 0 && prop_off == 0) {
        w->empty_leaves++;
    }

    /* Wraparound Fix #3: subtraction bounds for prop_off + 96u */
    if (prop_off != 0 && w->span.in_bounds(prop_off, 96u)) {
        uint32_t ser = 0;
        (void)w->span.read<uint32_t>(prop_off, &ser);
        size_t name_off = static_cast<size_t>(prop_off) + 96u;
        size_t nlen = 0;
        if (w->span.cstr_len(name_off, &nlen)) {
            const char *pname = reinterpret_cast<const char *>(w->span.data() + name_off);
            w->accounted_bytes += ((96ULL + static_cast<uint64_t>(nlen) + 1ULL + 3ULL) & ~3ULL);
            if (children == 0 && is_security_immutable_ro_prop(pname)) {
                uint64_t exp_off = static_cast<uint64_t>(off) + static_cast<uint64_t>(bt_aligned);
                if (static_cast<uint64_t>(prop_off) < exp_off ||
                    static_cast<uint64_t>(prop_off) > exp_off + 256ULL) {
                    w->order_anom++;
                    if (w->order_ev[0] == '\0') {
                        snprintf(w->order_ev, sizeof(w->order_ev),
                                 "bump-alloc jump on %s (bt=%u exp=%llu actual=%u)",
                                 pname, off, static_cast<unsigned long long>(exp_off), prop_off);
                    }
                }
            }
        }
        if (ser & (1u << 16)) { /* kLongFlag */
            uint32_t loff = 0;
            if (w->span.read<uint32_t>(static_cast<size_t>(prop_off) + 60u, &loff) && loff > 0) {
                /* Wraparound Fix #4: subtraction check eliminates prop_off + loff uint32 wraparound */
                size_t rem_from_prop = w->span.size() - static_cast<size_t>(prop_off);
                if (static_cast<size_t>(loff) < rem_from_prop) {
                    size_t lval_off = static_cast<size_t>(prop_off) + static_cast<size_t>(loff);
                    size_t llen = 0;
                    if (w->span.cstr_len(lval_off, &llen)) {
                        w->accounted_bytes += ((static_cast<uint64_t>(llen) + 1ULL + 3ULL) & ~3ULL);
                    }
                }
            }
        }
    }

    if (left != 0 && left != off) walk_prop_bt(w, left, depth + 1);
    if (right != 0 && right != off) walk_prop_bt(w, right, depth + 1);
    if (children != 0 && children != off) walk_prop_bt(w, children, depth + 1);
}

static void audit_all_prop_areas_live(int *out_areas, int *out_empty_leaves,
                                      int *out_tombstone_areas, int *out_order_anom,
                                      char *ev, size_t ev_sz) noexcept {
    *out_areas = 0;
    *out_empty_leaves = 0;
    *out_tombstone_areas = 0;
    *out_order_anom = 0;

    ScopedCAlloc mbuf;
    if (hb_raw_read_file("/proc/self/maps", &mbuf.ptr, &mbuf.len, nullptr) != 0 || !mbuf) return;

    hb::OwnedArray<uint8_t> copy_buf;
    if (!copy_buf.alloc_zeroed(256u * 1024u)) return;

    char *line = mbuf.ptr;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        unsigned long long s = 0, e = 0, off = 0, ino = 0;
        unsigned int dmaj = 0, dmin = 0;
        char perm[8] = "", mpath[256] = "";
        int m = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %255[^\n]",
                       &s, &e, perm, &off, &dmaj, &dmin, &ino, mpath);
        if (m >= 8 && perm[0] == 'r' && e > s) {
            char *mp = mpath;
            while (*mp == ' ' || *mp == '\t') mp++;
            if (strncmp(mp, "/dev/__properties__/u:object_r:", 31) == 0) {
                uint64_t sz64 = e - s;
                if (sz64 >= 256ULL && sz64 <= 256ULL * 1024ULL) {
                    size_t sz = static_cast<size_t>(sz64);
                    uint8_t hdr[16];
                    if (hb_safe_copy_from_self(reinterpret_cast<const void *>(static_cast<uintptr_t>(s)),
                                               hdr, sizeof(hdr)) == 0) {
                        hb::CheckedSpan hspan(hdr, sizeof(hdr));
                        uint32_t bytes_used = 0, magic = 0, ver = 0;
                        (void)hspan.read<uint32_t>(0, &bytes_used);
                        (void)hspan.read<uint32_t>(8, &magic);
                        (void)hspan.read<uint32_t>(12, &ver);
                        uint32_t data_sz = static_cast<uint32_t>(sz - 128u);
                        if (magic == 0x504f5250U && ver == 0xfc6ed0abU &&
                            bytes_used > 0 && bytes_used <= data_sz &&
                            hb_safe_copy_from_self(
                                reinterpret_cast<const void *>(static_cast<uintptr_t>(s) + 128u),
                                copy_buf.data(), bytes_used) == 0) {
                            (*out_areas)++;
                            pa_walk_t w;
                            memset(&w, 0, sizeof(w));
                            w.span = hb::CheckedSpan(copy_buf.data(), bytes_used);
                            walk_prop_bt(&w, 0, 0);

                            if (w.empty_leaves > 0 &&
                                data_sz > 4096u && bytes_used < data_sz - 4096u) {
                                *out_empty_leaves += w.empty_leaves;
                                if (ev[0] == '\0') {
                                    snprintf(ev, ev_sz,
                                             "resetprop --delete empty leaf in %s (empty=%d used=%u acct=%llu)",
                                             mp + 20, w.empty_leaves, bytes_used,
                                             static_cast<unsigned long long>(w.accounted_bytes));
                                }
                            }
                            if (w.order_anom > 0) {
                                *out_order_anom += w.order_anom;
                                if (ev[0] == '\0') {
                                    snprintf(ev, ev_sz, "%s (%s)", w.order_ev, mp + 20);
                                }
                            }
                            if (data_sz > 4096u && bytes_used < data_sz - 4096u &&
                                static_cast<uint64_t>(bytes_used) > w.accounted_bytes + 96ULL) {
                                (*out_tombstone_areas)++;
                            }
                        }
                    }
                }
            }
        }
        line = nl ? (nl + 1) : nullptr;
    }
}

static void ro_serial_read_cb(void *cookie, const char *name, const char *value, uint32_t ser) {
    ro_serial_ctx_t *rc = static_cast<ro_serial_ctx_t *>(cookie);
    if (!name || strncmp(name, "ro.", 3) != 0) return;
    rc->ro_total++;
    uint32_t upd_cnt = (ser >> 1) & 0x7fffU;
    if (upd_cnt > 0 && strncmp(name, "ro.boottime.", 12) != 0) {
        if (is_security_immutable_ro_prop(name)) {
            rc->ro_sec_modified++;
            if (rc->first_mod[0] == '\0') {
                snprintf(rc->first_mod, sizeof(rc->first_mod),
                         "%s='%s' (ser=0x%x upd=%u)", name, value ? value : "", ser, upd_cnt);
            }
        } else {
            rc->ro_other_modified++;
        }
    }
}

static void ro_serial_cb(const prop_info *pi, void *cookie) {
    __system_property_read_callback(pi, ro_serial_read_cb, cookie);
}

} // namespace

extern "C" {

/* ============================================================================
 * [C2] Phase 3B Disposable fork() Child: mmap()->maps + mincore + faccessat(W_OK)
 * 100% async-signal-safe child (ZERO snprintf/sscanf/malloc in child!).
 * ============================================================================ */
void hb_probe_c2_vfs_mmap_w_ok(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096u;

    if (w->c2_cand_count == 0) {
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "No RO candidate files collected for C2",
                          "Phase 1 produced 0 readable RO samples", nullptr);
        return;
    }

    size_t shm_len = (sizeof(c2_child_res_t) + pg - 1u) & ~(pg - 1u);
    hb::ScopedMmap shm_map = hb::ScopedMmap::map(nullptr, shm_len, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!shm_map) {
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "mmap failed before isolated C2 fork()",
                          "shared mmap allocation failed", nullptr);
        return;
    }

    c2_child_res_t *shm = shm_map.as<c2_child_res_t>();
    memset(shm, 0, sizeof(*shm));

    pid_t pid = fork();
    if (pid == 0) {
        /* 100% async-signal-safe child: raw syscalls + pure integer parsers ONLY. */
        for (int i = 0; i < w->c2_cand_count; i++) {
            const char *path = w->c2_candidates[i];
            shm->checked++;

            /* 1. faccessat(W_OK) error-precedence oracle: RO partition MUST return -EROFS (-30) */
            long wr = hb::sys::faccessat(AT_FDCWD, path, W_OK);
            if (wr == -EACCES || wr == 0) {
                shm->w_ok_eacces++;
                if (shm->ev_kind == C2_EV_NONE) {
                    shm->ev_kind = C2_EV_W_OK;
                    shm->ev_cand_idx = i;
                    shm->ev_err = wr;
                }
            }

            /* 2. open(O_RDONLY) + fstatfs + lgetxattr vs fgetxattr + flistxattr + mmap()->maps */
            long fd_r = hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
            if (fd_r < 0) continue;
            hb::ScopedFd fd(static_cast<int>(fd_r));

            struct statfs fsfs;
            memset(&fsfs, 0, sizeof(fsfs));
            if (fstatfs(fd.get(), &fsfs) == 0) {
                if (w->c2_cand_is_erofs[i] &&
                    static_cast<unsigned long>(fsfs.f_type) != EROFS_SUPER_MAGIC_V1) {
                    shm->fstatfs_mismatch++;
                    if (shm->ev_kind == C2_EV_NONE) {
                        shm->ev_kind = C2_EV_FSTATFS_TYPE;
                        shm->ev_cand_idx = i;
                        shm->ev_f_type = static_cast<uint64_t>(fsfs.f_type);
                        shm->ev_f_flags = static_cast<uint64_t>(fsfs.f_flags);
                    }
                }
                if (!(fsfs.f_flags & ST_RDONLY)) {
                    shm->fstatfs_mismatch++;
                    if (shm->ev_kind == C2_EV_NONE) {
                        shm->ev_kind = C2_EV_FSTATFS_RDONLY;
                        shm->ev_cand_idx = i;
                        shm->ev_f_type = static_cast<uint64_t>(fsfs.f_type);
                        shm->ev_f_flags = static_cast<uint64_t>(fsfs.f_flags);
                    }
                }
            }

            /* lgetxattr vs fgetxattr (security.selinux ONLY) */
            char lx[128], fx[128];
            lx[0] = '\0';
            fx[0] = '\0';
            long lxl = hb::sys::raw6(__NR_lgetxattr, ptr_arg(path),
                                     ptr_arg("security.selinux"), ptr_arg(lx),
                                     static_cast<long>(sizeof(lx) - 1));
            long fxl = hb::sys::raw6(__NR_fgetxattr, fd.get(),
                                     ptr_arg("security.selinux"), ptr_arg(fx),
                                     static_cast<long>(sizeof(fx) - 1));
            if (lxl > 0 && fxl > 0) {
                size_t ulxl = (static_cast<size_t>(lxl) < sizeof(lx))
                                  ? static_cast<size_t>(lxl) : (sizeof(lx) - 1);
                size_t ufxl = (static_cast<size_t>(fxl) < sizeof(fx))
                                  ? static_cast<size_t>(fxl) : (sizeof(fx) - 1);
                lx[ulxl] = '\0';
                fx[ufxl] = '\0';
                if (!as_streq(lx, fx)) {
                    shm->xattr_mismatch++;
                    if (shm->ev_kind == C2_EV_NONE) {
                        shm->ev_kind = C2_EV_XATTR_SPLIT;
                        shm->ev_cand_idx = i;
                        as_copy_bounded(shm->ev_str1, sizeof(shm->ev_str1), lx, ulxl);
                        as_copy_bounded(shm->ev_str2, sizeof(shm->ev_str2), fx, ufxl);
                    }
                }
            }

            /* flistxattr for leaked *.overlay.* xattr on pure EROFS (strict NUL + strnlen bounds!) */
            if (w->c2_cand_is_erofs[i]) {
                char xlist[512];
                long xll = hb::sys::raw6(__NR_flistxattr, fd.get(), ptr_arg(xlist),
                                         static_cast<long>(sizeof(xlist) - 1));
                if (xll > 0) {
                    size_t uxll = (static_cast<size_t>(xll) < sizeof(xlist))
                                      ? static_cast<size_t>(xll) : (sizeof(xlist) - 1);
                    xlist[uxll] = '\0';
                    for (size_t k = 0; k < uxll; ) {
                        const char *xn = xlist + k;
                        size_t xn_len = strnlen(xn, uxll - k);
                        if (as_contains_n(xn, xn_len, ".overlay.", 9u)) {
                            shm->xattr_mismatch++;
                            if (shm->ev_kind == C2_EV_NONE) {
                                shm->ev_kind = C2_EV_XATTR_OVERLAY;
                                shm->ev_cand_idx = i;
                                as_copy_bounded(shm->ev_str1, sizeof(shm->ev_str1), xn, xn_len);
                            }
                            break;
                        }
                        k += xn_len + 1u;
                    }
                }
            }

            /* Active mmap(PROT_READ) inside child -> stream child /proc/self/maps + mincore
             * AUD-02: Unbounded line-by-line streaming via 8 KiB stack buffer (zero 1 MiB truncation,
             * zero malloc, 100% async-signal-safe); only report mincore_hole on clean EOF! */
            hb::ScopedMmap pmap = hb::ScopedMmap::map(nullptr, pg, PROT_READ, MAP_PRIVATE, fd.get(), 0);
            if (pmap) {
                unsigned char mc = 0;
                long mc_rc = hb::sys::mincore(pmap.data(), pg, &mc);

                int found_vma = 0;
                bool maps_eof_ok = false;
                long mfd_r = hb::sys::openat(AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
                if (mfd_r >= 0) {
                    hb::ScopedFd mfd(static_cast<int>(mfd_r));
                    uint64_t target_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pmap.data()));
                    char rbuf[8192];
                    size_t carry = 0;
                    bool discard_rest_of_line = false;
                    long last_read_rc = -1;

                    auto check_maps_line = [&](const char *line_str) {
                        uint64_t ms = 0, me = 0, mino = 0;
                        uint32_t dmaj = 0, dmin = 0;
                        char mpath[256];
                        bool has_path = false;
                        if (as_parse_maps_line(line_str, &ms, &me, &dmaj, &dmin, &mino,
                                               mpath, sizeof(mpath), &has_path) &&
                            target_addr >= ms && target_addr < me) {
                            found_vma = 1;
                            if (dmaj != w->c2_cand_major[i] || dmin != w->c2_cand_minor[i] ||
                                mino != w->c2_cand_ino[i] || (has_path && !as_streq(mpath, path))) {
                                shm->mmap_dev_ino_split++;
                                if (shm->ev_kind == C2_EV_NONE) {
                                    shm->ev_kind = C2_EV_MMAP_SPLIT;
                                    shm->ev_cand_idx = i;
                                    shm->ev_maps_maj = dmaj;
                                    shm->ev_maps_min = dmin;
                                    shm->ev_maps_ino = mino;
                                    as_copy_bounded(shm->ev_str1, sizeof(shm->ev_str1),
                                                    mpath, strnlen(mpath, sizeof(mpath)));
                                }
                            }
                        }
                    };

                    for (;;) {
                        size_t avail = sizeof(rbuf) - 1u - carry;
                        long mr;
                        do {
                            mr = hb::sys::read(mfd.get(), rbuf + carry, avail);
                        } while (mr == -EINTR);
                        last_read_rc = mr;
                        if (mr < 0) break;

                        if (mr == 0) {
                            if (carry > 0 && !discard_rest_of_line) {
                                rbuf[carry] = '\0';
                                check_maps_line(rbuf);
                            }
                            break;
                        }

                        size_t total = carry + static_cast<size_t>(mr);
                        size_t line_start = 0;
                        for (size_t pos = 0; pos < total; pos++) {
                            if (rbuf[pos] == '\n') {
                                rbuf[pos] = '\0';
                                if (!discard_rest_of_line) {
                                    check_maps_line(rbuf + line_start);
                                    if (found_vma) break;
                                }
                                discard_rest_of_line = false;
                                line_start = pos + 1u;
                            }
                        }
                        if (found_vma) break;

                        size_t rem = total - line_start;
                        if (rem >= sizeof(rbuf) - 1u) {
                            if (!discard_rest_of_line) {
                                rbuf[sizeof(rbuf) - 1u] = '\0';
                                check_maps_line(rbuf);
                                if (found_vma) break;
                            }
                            discard_rest_of_line = true;
                            carry = 0;
                        } else if (rem > 0) {
                            if (line_start > 0) {
                                for (size_t k = 0; k < rem; k++) {
                                    rbuf[k] = rbuf[line_start + k];
                                }
                            }
                            carry = rem;
                        } else {
                            carry = 0;
                        }
                    }

                    maps_eof_ok = (last_read_rc == 0);
                }

                if (maps_eof_ok && mc_rc == 0 && !found_vma) {
                    shm->mmap_mincore_hole++;
                    if (shm->ev_kind == C2_EV_NONE) {
                        shm->ev_kind = C2_EV_MINCORE_HOLE;
                        shm->ev_cand_idx = i;
                    }
                }
            }
        }
        shm->child_done = 1;
        hb::sys::raw6(__NR_exit_group, 0);
        __builtin_unreachable();
    }

    if (pid < 0) {
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "fork() failed for isolated C2 probe",
                          "unable to spawn disposable child process", nullptr);
        return;
    }

    int wst = 0;
    pid_t wr = hb::sys::waitpid_timeout_ms(pid, &wst, 4000u);
    uint64_t dur = hb_monotonic_us() - t0;

    if (wr < 0 || !WIFEXITED(wst) || !shm->child_done) {
        char uev[220];
        if (wr > 0 && WIFSIGNALED(wst)) {
            snprintf(uev, sizeof(uev), "isolated C2 child terminated by signal %d", WTERMSIG(wst));
        } else {
            snprintf(uev, sizeof(uev), "isolated C2 child did not complete (wr=%d wst=0x%x)",
                     static_cast<int>(wr), wst);
        }
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "Isolated C2 child terminated abnormally; degraded cleanly",
                          uev, nullptr);
        return;
    }

    /* Format evidence string in parent from structured binary child results */
    char ev[350] = "";
    int cidx = (shm->ev_cand_idx >= 0 && shm->ev_cand_idx < w->c2_cand_count) ? shm->ev_cand_idx : 0;
    const char *ev_path = w->c2_candidates[cidx];
    switch (shm->ev_kind) {
        case C2_EV_W_OK:
            snprintf(ev, sizeof(ev),
                     "faccessat(W_OK, %s)=%ld (exp -EROFS/-30; redirected to writable FS!)",
                     ev_path, shm->ev_err);
            break;
        case C2_EV_FSTATFS_TYPE:
            snprintf(ev, sizeof(ev), "fstatfs(%s) f_type=0x%llx != EROFS",
                     ev_path, static_cast<unsigned long long>(shm->ev_f_type));
            break;
        case C2_EV_FSTATFS_RDONLY:
            snprintf(ev, sizeof(ev), "fstatfs(%s) missing ST_RDONLY (flags=0x%llx)!",
                     ev_path, static_cast<unsigned long long>(shm->ev_f_flags));
            break;
        case C2_EV_XATTR_SPLIT:
            snprintf(ev, sizeof(ev), "%s: lgetxattr='%s' != fgetxattr='%s'",
                     ev_path, shm->ev_str1, shm->ev_str2);
            break;
        case C2_EV_XATTR_OVERLAY:
            snprintf(ev, sizeof(ev), "%s: leaked overlay xattr '%s' on EROFS",
                     ev_path, shm->ev_str1);
            break;
        case C2_EV_MMAP_SPLIT:
            snprintf(ev, sizeof(ev),
                     "mmap %s: maps=(%u:%u ino=%llu '%s') != statx=(%u:%u ino=%llu)",
                     ev_path, shm->ev_maps_maj, shm->ev_maps_min,
                     static_cast<unsigned long long>(shm->ev_maps_ino), shm->ev_str1,
                     w->c2_cand_major[cidx], w->c2_cand_minor[cidx],
                     static_cast<unsigned long long>(w->c2_cand_ino[cidx]));
            break;
        case C2_EV_MINCORE_HOLE:
            snprintf(ev, sizeof(ev),
                     "maps hiding hole on %s: mincore==0 yet VMA absent in /proc/self/maps",
                     ev_path);
            break;
        default:
            break;
    }

    int total_hits = shm->w_ok_eacces + shm->mmap_dev_ino_split + shm->mmap_mincore_hole +
                     shm->fstatfs_mismatch + shm->xattr_mismatch;
    rep->mmap_w_ok_hits = total_hits;

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("samplesChecked", shm->checked);
        jw.kv_i64("wOkEacces", shm->w_ok_eacces, true);
        jw.kv_i64("mmapDevInoSplit", shm->mmap_dev_ino_split, true);
        jw.kv_i64("mmapMincoreHole", shm->mmap_mincore_hole, true);
        jw.kv_i64("fstatfsMismatch", shm->fstatfs_mismatch, true);
        jw.kv_i64("xattrMismatch", shm->xattr_mismatch, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    if (total_hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Isolated mmap/W_OK break: W_OK=%d mmap_split=%d mincore_hole=%d fstatfs=%d xattr=%d",
                 shm->w_ok_eacces, shm->mmap_dev_ino_split, shm->mmap_mincore_hole,
                 shm->fstatfs_mismatch, shm->xattr_mismatch);
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 65, 3, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d RO samples verified in isolated fork() child (W_OK=-EROFS, mmap/maps/xattr intact)",
                 shm->checked);
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, dur, HB_VERDICT_CLEAN, sum,
                          "zero parent maps pollution; all samples matched EROFS/statx invariants",
                          raw_ptr);
    }
}

/* ============================================================================
 * [C4] renameat2 Cross-vfsmount Oracle + tmpfs Skeleton + Ext Storage Isolation
 * ============================================================================ */
void hb_probe_c4_renameat2_tmpfs(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int exdev_hits = 0, writable_hits = 0, pairs_tested = 0;
    int ext_storage_tmpfs = 0;
    char ev[350] = "";

    /* P0-3: Skip raw __NR_renameat2 when Seccomp blocks it on API 28-29 (avoids SIGSYS!) */
    bool rename_avail = (snap->has_renameat2 != 0);
    if (rename_avail) {
        for (int i = 0; i < w->c4_pair_count; i++) {
            char a[320], b[320], c_a[320], c_b[320];
            snprintf(a, sizeof(a), "%s/._hb_r_a", w->c4_children[i]);
            snprintf(b, sizeof(b), "%s/._hb_r_b", w->c4_parents[i]);
            snprintf(c_a, sizeof(c_a), "%s/._hb_r_c", w->c4_children[i]);
            snprintf(c_b, sizeof(c_b), "%s/._hb_r_d", w->c4_children[i]);

            long r_cross = hb::sys::renameat2(AT_FDCWD, a, AT_FDCWD, b, 0);
            long r_same  = hb::sys::renameat2(AT_FDCWD, c_a, AT_FDCWD, c_b, 0);
            pairs_tested++;

            if (r_cross == -EXDEV) {
                exdev_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "renameat2(%s -> %s) returned -EXDEV(-18) instead of -EROFS(-30)",
                             w->c4_children[i], w->c4_parents[i]);
                }
            }
            if (r_same != -EROFS && r_same != -EXDEV && r_same != -ENOSYS) {
                if (r_same == -ENOENT) {
                    writable_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "renameat2 same-dir %s returned -ENOENT(-2) (writable mount!)",
                                 w->c4_children[i]);
                    }
                }
            }
        }
    }

    /* 2. External storage Android/{data,obb} tmpfs isolation (exempt GrapheneOS/CalyxOS) */
    char flavor[PROP_VALUE_MAX] = "", disp[PROP_VALUE_MAX] = "";
    __system_property_get("ro.build.flavor", flavor);
    __system_property_get("ro.build.display.id", disp);
    int is_privacy_rom = (strcasestr(flavor, "graphene") != nullptr || strcasestr(disp, "graphene") != nullptr ||
                          strcasestr(flavor, "calyx") != nullptr || strcasestr(disp, "calyx") != nullptr);

    if (!is_privacy_rom) {
        for (int i = 0; i < snap->mnt_count; i++) {
            const hb_mnt_t *m = &snap->mnts[i];
            if (strcmp(m->fs_type, "tmpfs") == 0 &&
                (strstr(m->mp, "/Android/data") != nullptr || strstr(m->mp, "/Android/obb") != nullptr)) {
                ext_storage_tmpfs++;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "external storage tmpfs isolation at %s", m->mp);
            }
        }
    }

    int skel_hits = w->c4_tmpfs_skeleton_hits;
    if (skel_hits > 0 && ev[0] == '\0') snprintf(ev, sizeof(ev), "%s", w->c4_skel_ev);

    rep->renameat2_hits = exdev_hits + writable_hits + skel_hits;

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_bool("renameAvail", rename_avail);
        jw.kv_i64("pairsTested", pairs_tested, true);
        jw.kv_i64("exdevHits", exdev_hits, true);
        jw.kv_i64("writableHits", writable_hits, true);
        jw.kv_i64("tmpfsSkeletonHits", skel_hits, true);
        jw.kv_i64("extStorageTmpfs", ext_storage_tmpfs, true);
        jw.kv_bool("privacyRom", is_privacy_rom != 0, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (exdev_hits > 0 || writable_hits > 0 || skel_hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "vfsmount/tmpfs boundary break: EXDEV=%d writable=%d tmpfs_skel=%d (%d dir pairs)",
                 exdev_hits, writable_hits, skel_hits, pairs_tested);
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          1, 65, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (ext_storage_tmpfs > 0) {
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          2, 25, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          "External Android/{data,obb} tmpfs isolation detected",
                          ev, raw_ptr);
    } else if (!rename_avail && w->total_dirs == 0 && snap->mnt_count == 0) {
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "renameat2 blocked by Seccomp (API<30) and no dirs/mounts available",
                          "renameAvail=false; 0 dirs & 0 mounts inspected", raw_ptr);
    } else if (!rename_avail) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "renameat2 skipped (Seccomp API<30); 0 tmpfs skeletons & 0 ext-storage tmpfs (%d dirs/%d mounts)",
                 w->total_dirs, snap->mnt_count);
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "renameAvail=false (API 28-29 Seccomp); tmpfs skeleton & external storage checks clean",
                          raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO parent->child pairs returned -EROFS; 0 tmpfs skeletons", pairs_tested);
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "renameat2 verified single vfsmount per RO partition",
                          raw_ptr);
    }
}

/* ============================================================================
 * [B6] getpriority / setpriority(-20) Profile-Aware Consistency &
 *      SECCOMP_RET_USER_NOTIF Voluntary Context-Switch Lockstep Oracle
 * Uses hb::sys::getpriority / hb::sys::setpriority (3-ABI safe!).
 * ============================================================================ */
void hb_probe_b6_priority_inline(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    long my_uid = static_cast<long>(getuid());
    long my_user_id = my_uid / 100000L;
    long my_appid = my_uid % 100000L;
    long app_base = my_user_id * 100000L + 10000L;

    const long mandatory[] = { 0, 1000, my_uid };
    int mand_hidden = 0, gp_sp_mis = 0;
    char pev[350] = "";

    /* Pass niceval = -20 (NEVER +10) so setpriority fails with -EACCES after find_user() */
    for (size_t i = 0; i < sizeof(mandatory) / sizeof(mandatory[0]); i++) {
        long u = mandatory[i];
        long gp = hb::sys::getpriority(PRIO_USER, static_cast<int>(u));
        long sp = hb::sys::setpriority(PRIO_USER, static_cast<int>(u), -20);
        if (gp == -ESRCH) {
            mand_hidden++;
            snprintf(pev, sizeof(pev), "mandatory uid=%ld hidden (getprio=-ESRCH setprio=%ld)", u, sp);
        } else if ((gp >= 1 && sp == -ESRCH) || (gp == -ESRCH && sp != -ESRCH)) {
            gp_sp_mis++;
            snprintf(pev, sizeof(pev), "uid=%ld getprio=%ld != setprio(-20)=%ld", u, gp, sp);
        }
    }

    /* Zero-noise SECCOMP_RET_USER_NOTIF lockstep oracle */
    constexpr int kNotifN = 32;
    int notif_avail = 0, notif_hit = 0;
    long notif_ctrl[2] = { -1, -1 };
    long notif_gplo[2] = { -1, -1 };
    long notif_gphi[2] = { -1, -1 };
    long notif_sphi[2] = { -1, -1 };
    long u_lo = hb_b6_pick_absent_uid(9998L, 9900L);
    long u_hi = hb_b6_pick_absent_uid(19998L, 19900L);
    long v_probe = 0;
    if (u_lo > 0 && u_hi > 0 && hb_b6_read_thread_vol_ctx(&v_probe) == 0) {
        notif_avail = 1;
        int ok_rounds = 0;
        for (int r = 0; r < 2; r++) {
            long v0 = 0, v1 = 0;
            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < kNotifN; k++) (void)hb::sys::raw6(__NR_getpid);
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_ctrl[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < kNotifN; k++) (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(u_lo));
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_gplo[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < kNotifN; k++) (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(u_hi));
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_gphi[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < kNotifN; k++) (void)hb::sys::setpriority(PRIO_USER, static_cast<int>(u_hi), -20);
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_sphi[r] = v1 - v0;

            ok_rounds++;
        }
        if (notif_avail && ok_rounds == 2 &&
            notif_ctrl[0] >= 0 && notif_ctrl[0] <= 2 &&
            notif_ctrl[1] >= 0 && notif_ctrl[1] <= 2) {
            int gplo_lock = (notif_gplo[0] >= 28 && notif_gplo[1] >= 28);
            int gphi_lock = (notif_gphi[0] >= 28 && notif_gphi[1] >= 28);
            int sphi_lock = (notif_sphi[0] >= 28 && notif_sphi[1] >= 28);
            if (gplo_lock || gphi_lock || sphi_lock) {
                notif_hit = 1;
                if (pev[0] == '\0') {
                    snprintf(pev, sizeof(pev),
                             "userspace syscall notif lockstep (vol_ctx/32): ctrl=%ld/%ld gp_lo=%ld/%ld gp_hi=%ld/%ld sp_hi=%ld/%ld",
                             notif_ctrl[0], notif_ctrl[1], notif_gplo[0], notif_gplo[1],
                             notif_gphi[0], notif_gphi[1], notif_sphi[0], notif_sphi[1]);
                }
            }
        }
    }

    int sys_vis = 0, app_vis = 0;
    for (long u = 1000; u <= 2000; u++) {
        if (hb::sys::getpriority(PRIO_USER, static_cast<int>(u)) != -ESRCH) sys_vis++;
    }
    for (long u = app_base; u <= app_base + 999L; u++) {
        long gp = hb::sys::getpriority(PRIO_USER, static_cast<int>(u));
        long sp = hb::sys::setpriority(PRIO_USER, static_cast<int>(u), -20);
        if (gp != -ESRCH) app_vis++;
        if ((gp == -ESRCH) != (sp == -ESRCH)) {
            long gp2 = hb::sys::getpriority(PRIO_USER, static_cast<int>(u));
            long sp2 = hb::sys::setpriority(PRIO_USER, static_cast<int>(u), -20);
            if ((gp2 == -ESRCH) != (sp2 == -ESRCH)) {
                gp_sp_mis++;
                if (pev[0] == '\0') {
                    snprintf(pev, sizeof(pev), "app uid=%ld getprio=%ld vs setprio(-20)=%ld", u, gp2, sp2);
                }
            }
        }
    }

    rep->prio_sys_visible = sys_vis;
    rep->prio_app_visible = app_vis;

    int app_uids_wiped = (my_user_id == 0 && my_appid >= 10000L && my_appid < 20000L &&
                          sys_vis >= 10 && app_vis <= 1);

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        auto append_pair = [&](const char *k, const long a[2]) {
            jw.key(k, true);
            jw.begin_arr();
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "%ld,%ld", a[0], a[1]);
            jw.raw_cstr(tmp);
            jw.end_arr();
        };
        jw.begin_obj();
        jw.kv_i64("myUid", my_uid);
        jw.kv_i64("userId", my_user_id, true);
        jw.kv_i64("scanBase", app_base, true);
        jw.kv_i64("sysVisible", sys_vis, true);
        jw.kv_i64("appVisible", app_vis, true);
        jw.kv_i64("mandHidden", mand_hidden, true);
        jw.kv_i64("gpSpMismatch", gp_sp_mis, true);
        jw.kv_bool("notifCtxAvail", notif_avail != 0, true);
        jw.kv_bool("notifCtxHit", notif_hit != 0, true);
        append_pair("notifCtrl", notif_ctrl);
        append_pair("notifGpLo", notif_gplo);
        append_pair("notifGpHi", notif_gphi);
        append_pair("notifSpHi", notif_sphi);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (mand_hidden > 0 || gp_sp_mis > 0 || notif_hit) {
        char sum[240];
        if (notif_hit && (mand_hidden > 0 || gp_sp_mis > 0)) {
            snprintf(sum, sizeof(sum),
                     "getpriority/setpriority(-20) ABI contradiction (mis=%d) + SECCOMP_RET_USER_NOTIF blocking interception (vol_ctx=%ld/%ld vs ctrl=%ld/%ld)",
                     gp_sp_mis, notif_gphi[0], notif_gphi[1], notif_ctrl[0], notif_ctrl[1]);
            snprintf(pev, sizeof(pev),
                     "gpSpMis=%d mandHid=%d | notif(vol_ctx/32): ctrl=%ld/%ld gp_lo=%ld/%ld gp_hi=%ld/%ld sp_hi=%ld/%ld",
                     gp_sp_mis, mand_hidden, notif_ctrl[0], notif_ctrl[1],
                     notif_gplo[0], notif_gplo[1], notif_gphi[0], notif_gphi[1],
                     notif_sphi[0], notif_sphi[1]);
        } else if (notif_hit) {
            snprintf(sum, sizeof(sum),
                     "SECCOMP_RET_USER_NOTIF blocking interception on priority syscall (vol_ctx/32: gp_lo=%ld/%ld gp_hi=%ld/%ld vs ctrl=%ld/%ld)",
                     notif_gplo[0], notif_gplo[1], notif_gphi[0], notif_gphi[1], notif_ctrl[0], notif_ctrl[1]);
        } else {
            snprintf(sum, sizeof(sum),
                     "getpriority/setpriority(-20) find_user ABI contradiction detected");
        }
        hb_add_finding_ex(rep, "B6", "ksu_priority_inline", "ksu_abi",
                          "用户进程优先级系统调用双向一致性",
                          1, 60, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, pev, raw_ptr);
    } else if (app_uids_wiped) {
        snprintf(pev, sizeof(pev),
                 "getpriority(PRIO_USER) sees %d system UIDs [1000..2000] yet ONLY %d app UID (self=%ld) in [%ld..%ld]",
                 sys_vis, app_vis, my_uid, app_base, app_base + 999L);
        hb_add_finding_ex(rep, "B6", "ksu_priority_inline", "ksu_abi",
                          "用户进程优先级系统调用双向一致性",
                          1, 60, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "TIF_SECCOMP-gated find_user() inline hook stripped all sibling app UIDs",
                          pev, raw_ptr);
    } else {
        snprintf(pev, sizeof(pev),
                 "userId=%ld sys_visible=%d app_visible=%d mismatch=0 notif_vol_ctx(ctrl=%ld/%ld gp_hi=%ld/%ld)",
                 my_user_id, sys_vis, app_vis, notif_ctrl[0], notif_ctrl[1], notif_gphi[0], notif_gphi[1]);
        hb_add_finding_ex(rep, "B6", "ksu_priority_inline", "ksu_abi",
                          "用户进程优先级系统调用双向一致性",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "Priority syscalls consistent across system & app UIDs",
                          pev, raw_ptr);
    }
}

/* ============================================================================
 * [D2S] Active SELinux Enforcement & status read() vs mmap(g_pg) Split-Brain
 * ============================================================================ */
void hb_probe_d2s_selinux_active(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096u;

    int is_untrusted = (rep->uid >= 10000 && strstr(rep->selinux_ctx, "untrusted_app") != nullptr);

    long fe_r = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC, 0);
    int enf_rd_err = (fe_r >= 0) ? 0 : static_cast<int>(-fe_r);
    int enf_byte = -1;
    if (fe_r >= 0) {
        hb::ScopedFd fe_rd(static_cast<int>(fe_r));
        char c = 0;
        if (hb::sys::read(fe_rd.get(), &c, 1) == 1) enf_byte = static_cast<unsigned char>(c);
    }

    long fpv_r = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/policyvers", O_RDONLY | O_CLOEXEC, 0);
    int pv_rd_err = (fpv_r >= 0) ? 0 : static_cast<int>(-fpv_r);
    if (fpv_r >= 0) {
        hb::ScopedFd fpv(static_cast<int>(fpv_r));
    }

    long fmod_r = hb::sys::openat(AT_FDCWD, "/proc/modules", O_RDONLY | O_CLOEXEC, 0);
    int mod_rd_err = (fmod_r >= 0) ? 0 : static_cast<int>(-fmod_r);
    if (fmod_r >= 0) {
        hb::ScopedFd fmod(static_cast<int>(fmod_r));
    }

    long sfd_r = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/status", O_RDONLY | O_CLOEXEC, 0);
    int se_err = (sfd_r >= 0) ? 0 : static_cast<int>(-sfd_r);
    int rd_ok = 0, mm_ok = 0, mm_err = 0;
    hb_se_status_t rs, ms;
    memset(&rs, 0, sizeof(rs));
    memset(&ms, 0, sizeof(ms));

    if (sfd_r >= 0) {
        hb::ScopedFd sfd(static_cast<int>(sfd_r));
        if (hb::sys::read(sfd.get(), &rs, sizeof(rs)) == static_cast<long>(sizeof(rs))) {
            rd_ok = 1;
        }
        long mr = hb::sys::mmap(nullptr, pg, PROT_READ, MAP_SHARED, sfd.get(), 0);
        if (mr < 0 && mr > -4096) {
            mm_err = static_cast<int>(-mr);
        } else {
            hb::ScopedMmap sm(reinterpret_cast<void *>(static_cast<uintptr_t>(mr)), pg);
            if (sm && sm.size() >= sizeof(ms)) {
                memcpy(&ms, sm.data(), sizeof(ms));
                mm_ok = 1;
            }
        }
    }

    int mac_bypass_cnt = 0;
    if (is_untrusted) {
        if (enf_rd_err == 0) mac_bypass_cnt++;
        if (se_err == 0) mac_bypass_cnt++;
        if (pv_rd_err == 0) mac_bypass_cnt++;
    }
    int permissive_val = (enf_byte == '0') || (rd_ok && rs.enforcing == 0) || (mm_ok && ms.enforcing == 0);
    /* AUD-10: Require positive proof of Enforcing MAC (at least one selinuxfs EACCES denial OR
     * readable enforcing==1) before reporting CLEAN; all-ENOENT/unreadable degrades to UNAVAILABLE! */
    const bool any_selinux_eacces = (enf_rd_err == EACCES || se_err == EACCES || pv_rd_err == EACCES);
    const bool enforcing_read_ok = (enf_byte == '1') || (rd_ok && rs.enforcing == 1) || (mm_ok && ms.enforcing == 1);
    const bool enforcing_verified = (mac_bypass_cnt == 0 && !permissive_val) &&
                                    (any_selinux_eacces || enforcing_read_ok);
    rep->selinux_enforcing_verified = enforcing_verified ? 1 : 0;

    char sev[340];
    snprintf(sev, sizeof(sev),
             "ro_open(enf=%d[b=%d],status=%d,pv=%d,mods=%d) macBypass=%d rd=%d(seq=%u enf=%u pl=%u) mm=%d(seq=%u enf=%u pl=%u) ctx=%s",
             enf_rd_err, enf_byte, se_err, pv_rd_err, mod_rd_err, mac_bypass_cnt,
             rd_ok, rs.sequence, rs.enforcing, rs.policyload,
             mm_ok, ms.sequence, ms.enforcing, ms.policyload,
             rep->selinux_ctx[0] ? rep->selinux_ctx : "?");

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_bool("isUntrusted", is_untrusted != 0);
        jw.kv_i64("enforceRdErr", enf_rd_err, true);
        jw.kv_i64("enforceByte", enf_byte, true);
        jw.kv_i64("statusOpenErr", se_err, true);
        jw.kv_i64("policyversRdErr", pv_rd_err, true);
        jw.kv_i64("procModulesRdErr", mod_rd_err, true);
        jw.kv_i64("macBypassCount", mac_bypass_cnt, true);
        jw.kv_u64("pageSize", pg, true);
        jw.kv_i64("rdOk", rd_ok, true);
        jw.kv_u64("rdSeq", rs.sequence, true);
        jw.kv_u64("rdEnf", rs.enforcing, true);
        jw.kv_u64("rdPl", rs.policyload, true);
        jw.kv_i64("mmOk", mm_ok, true);
        jw.kv_i64("mmErr", mm_err, true);
        jw.kv_u64("mmSeq", ms.sequence, true);
        jw.kv_u64("mmEnf", ms.enforcing, true);
        jw.kv_u64("mmPl", ms.policyload, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (mac_bypass_cnt > 0 || permissive_val) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 70, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "SELinux Permissive / MAC bypass detected (untrusted_app opened selinuxfs!)",
                          sev, raw_ptr);
    } else if (rd_ok && mm_ok &&
               (rs.sequence != ms.sequence || rs.policyload != ms.policyload || rs.enforcing != ms.enforcing)) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 60, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "selinux_hide split-brain: status read() != mmap()",
                          sev, raw_ptr);
    } else if ((rd_ok && rs.policyload > 2) || (mm_ok && ms.policyload > 2)) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          2, 30, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          "Runtime SELinux policy reloads > 2 detected",
                          sev, raw_ptr);
    } else if (!enforcing_verified) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "selinuxfs nodes unavailable (no EACCES denial or enforcing=1 observed)",
                          sev, raw_ptr);
    } else {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          any_selinux_eacces
                              ? "SELinux Enforcing MAC verified (all world-readable selinuxfs nodes denied EACCES)"
                              : "SELinux Enforcing verified via selinuxfs status/enforce (enforcing=1)",
                          sev, raw_ptr);
    }
}

/* ============================================================================
 * [D3] /dev/__properties__/property_info vs Disk *_property_contexts + ro.* serial
 * ============================================================================ */
void hb_probe_d3_prop_integrity(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    ctx_set_t mem_ctx;
    ctx_set_t disk_ctx;
    (void)mem_ctx.items.reserve(256u);
    (void)disk_ctx.items.reserve(256u);

    int diff_hits = 0, disk_files = 0, diff_valid = 0;
    uint32_t pi_ver = 0;
    char ev[350] = "";

    int mrc = parse_property_info_contexts(&mem_ctx, &pi_ver);
    int drc = parse_disk_property_contexts(&disk_ctx, &disk_files);
    if (mrc == 0 && drc == 0 && !mem_ctx.oom && !disk_ctx.oom &&
        !mem_ctx.items.empty() && !disk_ctx.items.empty()) {
        diff_valid = 1;
        for (size_t i = 0; i < mem_ctx.items.size(); i++) {
            if (!ctx_set_has(&disk_ctx, mem_ctx.items[i].val)) {
                diff_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "injected property context not on RO disk: %s",
                             mem_ctx.items[i].val);
                }
            }
        }
    }

    ro_serial_ctx_t rsc;
    memset(&rsc, 0, sizeof(rsc));
    __system_property_foreach(ro_serial_cb, &rsc);

    char ro_dbg[PROP_VALUE_MAX] = "", ro_sec[PROP_VALUE_MAX] = "", ro_fdbg[PROP_VALUE_MAX] = "";
    char adb_root[PROP_VALUE_MAX] = "", adb_sec[PROP_VALUE_MAX] = "";
    char ro_btype[PROP_VALUE_MAX] = "", ro_bsel[PROP_VALUE_MAX] = "";
    __system_property_get("ro.debuggable", ro_dbg);
    __system_property_get("ro.secure", ro_sec);
    __system_property_get("ro.force.debuggable", ro_fdbg);
    __system_property_get("service.adb.root", adb_root);
    __system_property_get("ro.adb.secure", adb_sec);
    __system_property_get("ro.build.type", ro_btype);
    __system_property_get("ro.boot.selinux", ro_bsel);
    int adb_root_hit = (strcmp(ro_dbg, "0") == 0 && strcmp(ro_sec, "1") == 0 &&
                        (strcmp(adb_root, "1") == 0 || strcmp(adb_sec, "0") == 0));
    int boot_selinux_perm = (strcmp(ro_btype, "user") == 0 && strcasecmp(ro_bsel, "permissive") == 0);
    int force_debuggable_hit = (strcmp(ro_btype, "user") == 0 && strcmp(ro_fdbg, "1") == 0);

    // Audit /dev/__properties__/* VMAs for unlinked/rebuilt prop_area files (deleted or inode mismatch)
    int prop_area_unlinked = 0;
    {
        char last_pv[256] = "";
        for (int i = 0; i < ctx->snap.vma_count; i++) {
            const hb_vma_t *v = &ctx->snap.vmas[i];
            if (strncmp(v->path, "/dev/__properties__/", 20) != 0) continue;
            if (strcmp(v->path, last_pv) == 0) continue;
            snprintf(last_pv, sizeof(last_pv), "%s", v->path);
            if (strstr(v->path, "(deleted)") != nullptr) {
                prop_area_unlinked++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "unlinked/rebuilt property area mapping: %s", v->path);
                }
                continue;
            }
            struct stat pst;
            if (stat(v->path, &pst) == 0 &&
                (static_cast<unsigned int>(major(pst.st_dev)) != v->dev_major ||
                 static_cast<unsigned int>(minor(pst.st_dev)) != v->dev_minor ||
                 static_cast<uint64_t>(pst.st_ino) != v->inode)) {
                prop_area_unlinked++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "property area inode replaced: %s (maps=%llu != disk=%llu)",
                             v->path, static_cast<unsigned long long>(v->inode),
                             static_cast<unsigned long long>(pst.st_ino));
                }
            }
        }
    }

    /* Audit properties_serial ctime lag relative to property_info (RTC-jump safe, calibrated on Snapdragon) */
    int64_t pi_ctime = -1, ps_ctime = -1, ps_ctime_delta = 0;
    int prop_serial_ctime_lag = 0;
    {
        struct stat st_pi, st_ps;
        if (stat("/dev/__properties__/property_info", &st_pi) == 0) {
            pi_ctime = static_cast<int64_t>(st_pi.st_ctim.tv_sec);
        }
        if (stat("/dev/__properties__/properties_serial", &st_ps) == 0) {
            ps_ctime = static_cast<int64_t>(st_ps.st_ctim.tv_sec);
        }
        if (pi_ctime > 0 && ps_ctime > 0) {
            ps_ctime_delta = ps_ctime - pi_ctime;
            struct timespec rt = { 0, 0 }, bt = { 0, 0 };
            int64_t boot_ep = (clock_gettime(CLOCK_REALTIME, &rt) == 0 &&
                               clock_gettime(CLOCK_BOOTTIME, &bt) == 0)
                                  ? (static_cast<int64_t>(rt.tv_sec) - static_cast<int64_t>(bt.tv_sec))
                                  : 0;
            if (ps_ctime > 1577836800LL && boot_ep > 1577836800LL &&
                ps_ctime_delta > 120LL && (ps_ctime - boot_ep) > 30LL) {
                prop_serial_ctime_lag = 1;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev),
                             "properties_serial ctime=%lld lags property_info=%lld (+%llds, +%llds post-boot)",
                             static_cast<long long>(ps_ctime), static_cast<long long>(pi_ctime),
                             static_cast<long long>(ps_ctime_delta),
                             static_cast<long long>(ps_ctime - boot_ep));
                }
            }
        }
    }

    int pa_areas = 0, pa_empty_leaves = 0, pa_tombstone_areas = 0, pa_order_anom = 0;
    audit_all_prop_areas_live(&pa_areas, &pa_empty_leaves, &pa_tombstone_areas, &pa_order_anom, ev, sizeof(ev));

    if (boot_selinux_perm && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "ro.build.type=user yet ro.boot.selinux='%s' (permissive boot prop)", ro_bsel);
    }
    if (force_debuggable_hit && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "ro.build.type=user yet ro.force.debuggable='1' (ramdisk debug residue)");
    }
    if (adb_root_hit && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "ro.debuggable=0 & ro.secure=1 yet service.adb.root='%s' ro.adb.secure='%s'",
                 adb_root, adb_sec);
    }
    if (rsc.ro_sec_modified > 0 && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "security ro.* serial_upd>0: %s", rsc.first_mod);
    }

    rep->prop_diff_hits = diff_hits + rsc.ro_sec_modified + adb_root_hit + boot_selinux_perm +
                          force_debuggable_hit + prop_area_unlinked + pa_empty_leaves;

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_u64("propInfoVer", pi_ver);
        jw.kv_i64("memContexts", static_cast<int64_t>(mem_ctx.items.size()), true);
        jw.kv_i64("diskContexts", static_cast<int64_t>(disk_ctx.items.size()), true);
        jw.kv_i64("diskFiles", disk_files, true);
        jw.kv_bool("diffValid", diff_valid != 0, true);
        jw.kv_i64("diffHits", diff_hits, true);
        jw.kv_i64("roTotal", rsc.ro_total, true);
        jw.kv_i64("roSecSerialMod", rsc.ro_sec_modified, true);
        jw.kv_i64("roOtherSerialMod", rsc.ro_other_modified, true);
        jw.kv_i64("adbRootHit", adb_root_hit, true);
        jw.kv_i64("forceDebuggableHit", force_debuggable_hit, true);
        jw.kv_str("roBootSelinux", ro_bsel, true);
        jw.kv_i64("bootSelinuxPerm", boot_selinux_perm, true);
        jw.kv_i64("propAreaUnlinked", prop_area_unlinked, true);
        jw.kv_i64("propInfoCtime", pi_ctime, true);
        jw.kv_i64("propSerialCtime", ps_ctime, true);
        jw.kv_i64("propSerialCtimeDelta", ps_ctime_delta, true);
        jw.kv_i64("propSerialCtimeLag", prop_serial_ctime_lag, true);
        jw.kv_i64("propAreasChecked", pa_areas, true);
        jw.kv_i64("paEmptyLeaves", pa_empty_leaves, true);
        jw.kv_i64("paTombstoneAreas", pa_tombstone_areas, true);
        jw.kv_i64("paOrderAnom", pa_order_anom, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    const int hard = diff_hits + rsc.ro_sec_modified + adb_root_hit + boot_selinux_perm +
                     force_debuggable_hit + prop_area_unlinked + pa_empty_leaves;
    const int soft = pa_order_anom + prop_serial_ctime_lag;
    if (hard > 0) {
        char sum[240];
        snprintf(sum, sizeof(sum),
                 "Property integrity break: ctx_diff=%d ro_sec_mod=%d adb_root=%d fdbg=%d boot_sel=%d unlinked=%d del_leaf=%d (%d ro.*)",
                 diff_hits, rsc.ro_sec_modified, adb_root_hit, force_debuggable_hit, boot_selinux_perm,
                 prop_area_unlinked, pa_empty_leaves, rsc.ro_total);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          1, 60, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (soft > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Property metadata anomaly: order_anom=%d serial_ctime_lag=%d across %d prop_areas",
                 pa_order_anom, prop_serial_ctime_lag, pa_areas);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          2, 30, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw_ptr);
    } else if (diff_valid == 0 && pa_areas == 0 && rsc.ro_total == 0) {
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "Property contexts, prop_areas & ro.* enumeration all unavailable",
                          "gracefully degraded to UNAVAILABLE (diffValid=0, propAreas=0, roTotal=0)",
                          raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Property trie, %d prop_areas & security ro.* serials intact (0 ctx_diff, 0 resetprop)",
                 pa_areas);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "property_info matches disk *_property_contexts & all security ro.* serial_upd==0",
                          raw_ptr);
    }
}

} // extern "C"

namespace {

/* ============================================================================
 * D4 Helpers: 32/64-bit ELF vDSO .note.Linux Parser & Main Exe Finder
 * ============================================================================ */
static int read_vdso_linux_version(uintptr_t vdso_base, size_t vdso_len, uint32_t *out_ver) noexcept {
    if (vdso_base == 0 || vdso_len < sizeof(ElfW(Ehdr)) || !out_ver) return -1;
    hb::CheckedSpan vdso(reinterpret_cast<const void *>(vdso_base), vdso_len);

    ElfW(Ehdr) eh;
    if (!vdso.read(0, &eh)) return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != HB_ARCH_ELF_CLASS ||
        eh.e_phentsize != sizeof(ElfW(Phdr)) ||
        eh.e_phnum == 0 || eh.e_phnum > 32) {
        return -1;
    }

    if (static_cast<uint64_t>(eh.e_phoff) > static_cast<uint64_t>(vdso_len)) return -1;
    size_t phoff = static_cast<size_t>(eh.e_phoff);
    size_t ph_bytes = static_cast<size_t>(eh.e_phnum) * sizeof(ElfW(Phdr));
    if (!vdso.in_bounds(phoff, ph_bytes)) return -1;

    /* Determine lowest PT_LOAD vaddr bias (0 on modern PIE vDSO, non-zero on some ARM32 kernels) */
    ElfW(Addr) load_vaddr = 0;
    bool have_load = false;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!vdso.read(phoff + static_cast<size_t>(i) * sizeof(ElfW(Phdr)), &ph)) continue;
        if (ph.p_type == PT_LOAD) {
            if (!have_load || ph.p_vaddr < load_vaddr) {
                load_vaddr = ph.p_vaddr;
                have_load = true;
            }
        }
    }

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!vdso.read(phoff + static_cast<size_t>(i) * sizeof(ElfW(Phdr)), &ph)) continue;
        if (ph.p_type != PT_NOTE) continue;
        if (ph.p_memsz < sizeof(ElfW(Nhdr)) + 4u || ph.p_memsz > 4096u) continue;
        if (have_load && ph.p_vaddr < load_vaddr) continue;

        uint64_t rel_off64 = have_load
                                 ? static_cast<uint64_t>(ph.p_vaddr - load_vaddr)
                                 : static_cast<uint64_t>(ph.p_vaddr);
        if (rel_off64 > static_cast<uint64_t>(vdso_len)) continue;
        size_t note_off = static_cast<size_t>(rel_off64);
        size_t note_len = static_cast<size_t>(ph.p_memsz);
        if (!vdso.in_bounds(note_off, note_len)) continue;

        hb::CheckedSpan note = vdso.subspan(note_off, note_len);
        size_t pos = 0;
        while (note.in_bounds(pos, sizeof(ElfW(Nhdr)))) {
            ElfW(Nhdr) nh;
            if (!note.read(pos, &nh)) break;
            /* Overflow-safe 4-byte note alignment */
            if (static_cast<uint64_t>(nh.n_namesz) > note.size() ||
                static_cast<uint64_t>(nh.n_descsz) > note.size()) {
                break;
            }
            size_t name_aligned = (static_cast<size_t>(nh.n_namesz) + 3u) & ~static_cast<size_t>(3u);
            size_t desc_aligned = (static_cast<size_t>(nh.n_descsz) + 3u) & ~static_cast<size_t>(3u);
            size_t noff = pos + sizeof(ElfW(Nhdr));
            size_t doff = 0;
            size_t next = 0;
            if (__builtin_add_overflow(noff, name_aligned, &doff) ||
                __builtin_add_overflow(doff, desc_aligned, &next) ||
                next > note.size() || next <= pos) {
                break;
            }
            if (nh.n_type == 0 && nh.n_namesz == 6 && nh.n_descsz == 4 &&
                note.in_bounds(noff, 6u) && note.in_bounds(doff, 4u) &&
                memcmp(note.data() + noff, "Linux", 6) == 0) {
                (void)note.read<uint32_t>(doff, out_ver);
                return 0;
            }
            pos = next;
        }
    }
    return -1;
}

struct main_exe_t {
    uintptr_t at_phdr;
    char exe_path[256];
    uintptr_t app_base;
    char app_path[256];
};

static int find_main_exe_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    main_exe_t *me = static_cast<main_exe_t *>(data);
    if (me->at_phdr != 0 && reinterpret_cast<uintptr_t>(info->dlpi_phdr) == me->at_phdr) {
        me->app_base = static_cast<uintptr_t>(info->dlpi_addr);
        if (info->dlpi_name && info->dlpi_name[0] == '/') {
            snprintf(me->app_path, sizeof(me->app_path), "%s", info->dlpi_name);
        } else if (me->exe_path[0] == '/') {
            snprintf(me->app_path, sizeof(me->app_path), "%s", me->exe_path);
        }
        return 1;
    }
    if (me->app_base == 0 && me->exe_path[0] == '/' &&
        info->dlpi_name && strcmp(info->dlpi_name, me->exe_path) == 0) {
        me->app_base = static_cast<uintptr_t>(info->dlpi_addr);
        snprintf(me->app_path, sizeof(me->app_path), "%s", info->dlpi_name);
    }
    return 0;
}

/* ============================================================================
 * D5 Helpers (AArch64 only — 100% Async-Signal-Safe Shell/Insertion Sort)
 * ============================================================================ */
#if defined(__aarch64__)
struct d5_res_t {
    volatile int child_done;
    volatile int sigsys;
    int lazy_fault_hits;
    long lazy_minflt_delta;
    long lazy_first_len;
    long lazy_first_ret;
    unsigned char lazy_mc_before;
    unsigned char lazy_mc_after;
    int cold_runs_hit;
    double r3_med[3];
    double delta_ns[3];
    int big_cpu;
};

/* AUD-11: Raw SIGSYS handler for D5 fork() child (prevents debuggerd/libsigchain tombstones) */
static volatile d5_res_t *g_d5_shm = nullptr;

static void d5_fork_sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    if (g_d5_shm) g_d5_shm->sigsys = 1;
    hb::sys::raw6(__NR_exit_group, 99);
}

/* Stack-only iterative Shell-insertion sort (zero qsort/malloc/recursion; async-signal-safe) */
static void d5_shell_insertion_sort_u64(uint64_t *arr, size_t n) noexcept {
    static constexpr size_t kGaps[] = { 701u, 301u, 132u, 57u, 23u, 10u, 4u, 1u };
    for (size_t g = 0; g < sizeof(kGaps) / sizeof(kGaps[0]); g++) {
        size_t gap = kGaps[g];
        for (size_t i = gap; i < n; i++) {
            uint64_t key = arr[i];
            size_t j = i;
            while (j >= gap && arr[j - gap] > key) {
                arr[j] = arr[j - gap];
                j -= gap;
            }
            arr[j] = key;
        }
    }
}
#endif /* __aarch64__ */

/* ============================================================================
 * D6 Helpers (Official __system_property_read_callback + 3-ABI Safe Stat)
 * ============================================================================ */
struct d6_prop_cb_ctx_t {
    char *val_out;
    size_t val_cap;
    uint32_t raw_ser;
    uint32_t cnt;
    int ok;
};

static void d6_prop_read_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    (void)name;
    d6_prop_cb_ctx_t *c = static_cast<d6_prop_cb_ctx_t *>(cookie);
    c->raw_ser = serial;
    c->cnt = (serial >> 1) & 0x7fffu;
    c->ok = 1;
    if (c->val_out && c->val_cap > 0) {
        if (value) {
            snprintf(c->val_out, c->val_cap, "%s", value);
        } else {
            c->val_out[0] = '\0';
        }
    }
}

static int d6_read_prop_meta(const char *name, char *val_out, size_t val_cap,
                             uint32_t *raw_ser_out, uint32_t *cnt_out) noexcept {
    if (val_out && val_cap > 0) val_out[0] = '\0';
    if (raw_ser_out) *raw_ser_out = 0;
    if (cnt_out) *cnt_out = 0;

    const prop_info *pi = __system_property_find(name);
    if (!pi) return 0;

    d6_prop_cb_ctx_t cb_ctx;
    memset(&cb_ctx, 0, sizeof(cb_ctx));
    cb_ctx.val_out = val_out;
    cb_ctx.val_cap = val_cap;
    __system_property_read_callback(pi, d6_prop_read_cb, &cb_ctx);
    if (!cb_ctx.ok) return 0;

    if (raw_ser_out) *raw_ser_out = cb_ctx.raw_ser;
    if (cnt_out) *cnt_out = cb_ctx.cnt;
    return 1;
}

static int d6_raw_stat(const hb_proc_snap_t *snap, const char *path,
                       int64_t *out_mtime, int64_t *out_ctime) noexcept {
    int64_t mt = -1, ct = -1;
    if (ksu_stat_basic(snap, path, 0, nullptr, nullptr, nullptr, nullptr, &mt, &ct) == 0) {
        if (out_mtime) *out_mtime = mt;
        if (out_ctime) *out_ctime = ct;
        return 1;
    }
    if (out_mtime) *out_mtime = -1;
    if (out_ctime) *out_ctime = -1;
    return 0;
}

/* ============================================================================
 * B14 Helpers (Tosya find_user <10000 ABBA Step Oracle)
 * ============================================================================ */
struct hb_b14_round_t {
    double d_clo;
    double d_chi;
    double base_x1;
    double d_x1;
    double pct_x1;
    double base_x2;
    double d_x2;
    double pct_x2;
    int pass;
};

struct hb_b14_res_t {
    int ok;
    int blanket_blocked;
    int slow_intercept_aborted;
    int timed_out;
    int pinned_cpu;
    int other_app_vis;
    double cal_ns_per_call;
    long u_lo0;
    long u_lo1;
    long u_lo2;
    long u_hi1;
    long u_hi2;
    int pass_rounds;
    hb_b14_round_t rounds[3];
};

static inline double hb_b14_fabs(double v) noexcept {
    return v < 0.0 ? -v : v;
}

static inline uint64_t hb_b14_mono_raw_ns(void) noexcept {
    struct timespec ts = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static void hb_b14_sort_ll(long long *arr, int n) noexcept {
    for (int i = 1; i < n; i++) {
        long long key = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static long hb_b14_pick_absent_uid(long start_u, long min_u, long skip1, long skip2) noexcept {
    for (long u = start_u; u >= min_u; u--) {
        if (u == 9999L || u == skip1 || u == skip2) continue;
        if (hb::sys::getpriority(PRIO_USER, static_cast<int>(u)) == -ESRCH) {
            return u;
        }
    }
    return -1L;
}

static int hb_b14_measure_abba(long uA, long uB, uint64_t deadline_ns,
                               double *out_p50_a, double *out_p50_diff) noexcept {
    constexpr int kIters = 160;
    constexpr int kBatch = 32;
    long long ta[kIters];
    long long df[kIters];
    for (int i = 0; i < kIters; i++) {
        if ((i & 15) == 0 && hb_b14_mono_raw_ns() > deadline_ns) {
            return -1;
        }
        uint64_t t0 = hb_b14_mono_raw_ns();
        for (int k = 0; k < kBatch; k++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(uA));
        }
        uint64_t t1 = hb_b14_mono_raw_ns();
        for (int k = 0; k < kBatch; k++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(uB));
        }
        uint64_t t2 = hb_b14_mono_raw_ns();
        for (int k = 0; k < kBatch; k++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(uB));
        }
        uint64_t t3 = hb_b14_mono_raw_ns();
        for (int k = 0; k < kBatch; k++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(uA));
        }
        uint64_t t4 = hb_b14_mono_raw_ns();

        long long dA = static_cast<long long>((t1 - t0) + (t4 - t3));
        long long dB = static_cast<long long>((t2 - t1) + (t3 - t2));
        ta[i] = dA;
        df[i] = dB - dA;
    }
    hb_b14_sort_ll(ta, kIters);
    hb_b14_sort_ll(df, kIters);
    const double denom = static_cast<double>(2 * kBatch);
    *out_p50_a = static_cast<double>(ta[kIters / 2]) / denom;
    *out_p50_diff = static_cast<double>(df[kIters / 2]) / denom;
    return 0;
}

static void jw_b14_round(hb::SafeJsonWriter &jw, const char *key,
                         const hb_b14_round_t &r) noexcept {
    jw.key(key, true);
    jw.begin_obj();
    jw.kv_double("ctrlLoNs", r.d_clo, 2);
    jw.kv_double("ctrlHiNs", r.d_chi, 2, true);
    jw.kv_double("baseX1Ns", r.base_x1, 2, true);
    jw.kv_double("dX1Ns", r.d_x1, 2, true);
    jw.kv_double("pctX1", r.pct_x1, 2, true);
    jw.kv_double("baseX2Ns", r.base_x2, 2, true);
    jw.kv_double("dX2Ns", r.d_x2, 2, true);
    jw.kv_double("pctX2", r.pct_x2, 2, true);
    jw.kv_i64("pass", r.pass, true);
    jw.end_obj();
}

} // namespace

extern "C" {

/* ============================================================================
 * [D4] Kernel Anchor: auxv AT_ENTRY + [vdso] .note.Linux + /proc/version + MIDR_EL1
 * ============================================================================ */
void hb_probe_d4_kernel_anchor(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int auxv_mismatch = 0, vdso_mismatch = 0, uname_pv_mismatch = 0, dirty_sig = 0;
    int cpu_spoof_mismatch = 0;
    char ev[350] = "";

    /* 1. auxv AT_ENTRY 3-source invariant (YukiZygisk kernel execve AT_ENTRY hijack) */
    uintptr_t ga_entry = static_cast<uintptr_t>(getauxval(AT_ENTRY));
    uintptr_t file_entry = snap->auxv.at_entry;
    uintptr_t expected_entry = 0;

    main_exe_t me;
    memset(&me, 0, sizeof(me));
    me.at_phdr = snap->auxv.at_phdr ? snap->auxv.at_phdr : static_cast<uintptr_t>(getauxval(AT_PHDR));
    long rl_exe = hb::sys::readlinkat(AT_FDCWD, "/proc/self/exe", me.exe_path, sizeof(me.exe_path) - 1);
    if (rl_exe > 0) me.exe_path[static_cast<size_t>(rl_exe)] = '\0';
    dl_iterate_phdr(find_main_exe_cb, &me);
    if (me.app_path[0] == '\0' && me.exe_path[0] == '/') {
        snprintf(me.app_path, sizeof(me.app_path), "%s", me.exe_path);
    }
    if (me.app_base != 0 && me.app_path[0] == '/') {
        long fd_r = hb::sys::openat(AT_FDCWD, me.app_path, O_RDONLY | O_CLOEXEC, 0);
        if (fd_r >= 0) {
            hb::ScopedFd fd(static_cast<int>(fd_r));
            ElfW(Ehdr) eh;
            if (hb::sys::pread64(fd.get(), &eh, sizeof(eh), 0) == static_cast<long>(sizeof(eh)) &&
                memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
                eh.e_ident[EI_CLASS] == HB_ARCH_ELF_CLASS &&
                eh.e_phentsize == sizeof(ElfW(Phdr))) {
                expected_entry = me.app_base + static_cast<uintptr_t>(eh.e_entry);
            }
        }
    }

    if (snap->auxv.auxv_file_ok && ga_entry != 0 && file_entry != 0 && ga_entry != file_entry) {
        auxv_mismatch++;
        snprintf(ev, sizeof(ev), "AT_ENTRY split: getauxval=0x%lx != /proc/self/auxv=0x%lx",
                 static_cast<unsigned long>(ga_entry), static_cast<unsigned long>(file_entry));
    } else if (expected_entry != 0 && ga_entry != 0 && ga_entry != expected_entry) {
        auxv_mismatch++;
        snprintf(ev, sizeof(ev), "AT_ENTRY hijack: getauxval=0x%lx != base+e_entry=0x%lx (%s)",
                 static_cast<unsigned long>(ga_entry), static_cast<unsigned long>(expected_entry), me.app_path);
    }

    /* 2. [vdso] .note.Linux binary LINUX_VERSION_CODE vs uname().release (major.minor.patch) */
    uint32_t vdso_ver = 0;
    int vdso_ok = 0;
    int u_maj = 0, u_min = 0, u_pat = -1;
    if (sscanf(rep->uname_release, "%d.%d.%d", &u_maj, &u_min, &u_pat) < 3) u_pat = -1;
    uintptr_t vdso_base = snap->auxv.at_sysinfo_ehdr
                              ? snap->auxv.at_sysinfo_ehdr
                              : static_cast<uintptr_t>(getauxval(AT_SYSINFO_EHDR));
    const hb_vma_t *vdso_vma = vdso_base ? hb_find_vma(snap, vdso_base, 0) : nullptr;
    size_t vdso_len = (vdso_vma && vdso_vma->r && vdso_vma->end > vdso_base)
                          ? static_cast<size_t>(vdso_vma->end - vdso_base) : 0u;
    if (vdso_base != 0 && vdso_len >= sizeof(ElfW(Ehdr))) {
        if (read_vdso_linux_version(vdso_base, vdso_len, &vdso_ver) == 0) {
            vdso_ok = 1;
            int vmaj = static_cast<int>((vdso_ver >> 16) & 0xffU);
            int vmin = static_cast<int>((vdso_ver >> 8) & 0xffU);
            int vpat = static_cast<int>(vdso_ver & 0xffU);
            int exp_pat = (u_pat > 255) ? 255 : u_pat;
            int pat_mis = (exp_pat >= 0 && vpat != exp_pat);
            if (snap->kernel_major > 0 && (vmaj != snap->kernel_major || vmin != snap->kernel_minor || pat_mis)) {
                vdso_mismatch++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "[vdso] .note.Linux=%d.%d.%d != uname=%s (kernel version_spoof!)",
                             vmaj, vmin, vpat, rep->uname_release);
                }
            }
        }
    }

    /* 3. uname() vs readable /proc/version (OEM-safe: NO -ab requirement!) */
    {
        ScopedCAlloc pv;
        if (hb_raw_read_file("/proc/version", &pv.ptr, &pv.len, nullptr) == 0 && pv && pv.ptr[0]) {
            size_t l = strlen(pv.ptr);
            while (l > 0 && (pv.ptr[l - 1] == '\n' || pv.ptr[l - 1] == '\r')) pv.ptr[--l] = '\0';
            if (rep->uname_release[0] && strstr(pv.ptr, rep->uname_release) == nullptr) {
                uname_pv_mismatch++;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "uname='%s' != /proc/version", rep->uname_release);
            }
        }
    }
    if (strstr(rep->uname_release, "ksu") || strstr(rep->uname_release, "suki") ||
        strstr(rep->uname_release, "apatch") || strstr(rep->uname_release, "-dirty")) {
        dirty_sig = 1;
    }

    /* 4. Disposable fork() child: EL0 MRS MIDR_EL1 vs /proc/cpuinfo CPU part
     * Strictly AArch64 only! Skipped cleanly on ARM32/x86_64 (ZERO SIGILL!). */
    uint64_t midr_cpu0 = 0;
    unsigned int hw_impl = 0, hw_part = 0;
    unsigned int ci_impl = 0, ci_part = 0;
    int ci_parsed = 0;

#if defined(__aarch64__)
    constexpr bool midr_supported = true;
    size_t pg = snap->page_size ? snap->page_size : 4096u;
    hb::ScopedMmap mshm_map = hb::ScopedMmap::map(nullptr, pg, PROT_READ | PROT_WRITE,
                                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mshm_map) {
        uint64_t *mshm = mshm_map.as<uint64_t>();
        mshm[0] = 0;
        pid_t pid = fork();
        if (pid == 0) {
            cpu_set_t cs;
            CPU_ZERO(&cs);
            CPU_SET(0, &cs);
            if (sched_setaffinity(0, sizeof(cs), &cs) == 0) {
                mshm[0] = hb::arch::read_midr_el1();
            }
            hb::sys::raw6(__NR_exit_group, 0);
            __builtin_unreachable();
        } else if (pid > 0) {
            int wst = 0;
            (void)hb::sys::waitpid_timeout_ms(pid, &wst, 2000u);
            midr_cpu0 = mshm[0];
        }
    }

    hw_impl = static_cast<unsigned int>((midr_cpu0 >> 24) & 0xffU);
    hw_part = static_cast<unsigned int>((midr_cpu0 >> 4) & 0xfffU);
    {
        ScopedCAlloc ci;
        if (midr_cpu0 != 0 && hb_raw_read_file("/proc/cpuinfo", &ci.ptr, &ci.len, nullptr) == 0 && ci) {
            char *line = ci.ptr;
            int in_cpu0 = 0;
            while (line && *line) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                if (strncmp(line, "processor", 9) == 0) {
                    char *col = strchr(line, ':');
                    in_cpu0 = (col && atoi(col + 1) == 0);
                } else if (in_cpu0 && strncmp(line, "CPU implementer", 15) == 0) {
                    char *col = strchr(line, ':');
                    if (col) ci_impl = static_cast<unsigned int>(strtoul(col + 1, nullptr, 0));
                } else if (in_cpu0 && strncmp(line, "CPU part", 8) == 0) {
                    char *col = strchr(line, ':');
                    if (col) {
                        ci_part = static_cast<unsigned int>(strtoul(col + 1, nullptr, 0));
                        ci_parsed = 1;
                        break;
                    }
                }
                line = nl ? (nl + 1) : nullptr;
            }
        }
    }
    if (ci_parsed && (ci_impl != hw_impl || ci_part != hw_part)) {
        cpu_spoof_mismatch = 1;
        if (ev[0] == '\0') {
            snprintf(ev, sizeof(ev), "cpu_spoof: MRS MIDR_EL1(impl=0x%x part=0x%x) != /proc/cpuinfo(0x%x/0x%x)",
                     hw_impl, hw_part, ci_impl, ci_part);
        }
    }
#else
    constexpr bool midr_supported = false;
#endif

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        char buf_ga[32], buf_fi[32], buf_ex[32], buf_vver[32], buf_uver[48];
        char buf_midr[32], buf_impl[24], buf_part[24];
        snprintf(buf_ga, sizeof(buf_ga), "0x%lx", static_cast<unsigned long>(ga_entry));
        snprintf(buf_fi, sizeof(buf_fi), "0x%lx", static_cast<unsigned long>(file_entry));
        snprintf(buf_ex, sizeof(buf_ex), "0x%lx", static_cast<unsigned long>(expected_entry));
        snprintf(buf_vver, sizeof(buf_vver), "%u.%u.%u",
                 (vdso_ver >> 16) & 0xffU, (vdso_ver >> 8) & 0xffU, vdso_ver & 0xffU);
        snprintf(buf_uver, sizeof(buf_uver), "%d.%d.%d", u_maj, u_min, u_pat);
        snprintf(buf_midr, sizeof(buf_midr), "0x%llx", static_cast<unsigned long long>(midr_cpu0));
        snprintf(buf_impl, sizeof(buf_impl), "0x%x", ci_impl);
        snprintf(buf_part, sizeof(buf_part), "0x%x", ci_part);

        jw.begin_obj();
        jw.kv_str("atEntryGetauxval", buf_ga);
        jw.kv_str("atEntryFile", buf_fi, true);
        jw.kv_str("atEntryExpected", buf_ex, true);
        jw.kv_str("mainExe", me.app_path, true);
        jw.kv_bool("vdsoOk", vdso_ok != 0, true);
        jw.kv_str("vdsoVer", buf_vver, true);
        jw.kv_str("unameVer", buf_uver, true);
        jw.kv_bool("midrSupported", midr_supported, true);
        jw.kv_str("midrCpu0", buf_midr, true);
        jw.kv_bool("cpuinfoParsed", ci_parsed != 0, true);
        jw.kv_str("cpuinfoImpl", buf_impl, true);
        jw.kv_str("cpuinfoPart", buf_part, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (auxv_mismatch > 0 || vdso_mismatch > 0 || uname_pv_mismatch > 0 || cpu_spoof_mismatch > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Kernel/CPU anchor break: auxv=%d vdso=%d uname_pv=%d cpu_spoof=%d",
                 auxv_mismatch, vdso_mismatch, uname_pv_mismatch, cpu_spoof_mismatch);
        hb_add_finding_ex(rep, "D4", "ksu_kernel_anchor", "ksu_abi",
                          "进程入口锚点、内核版本与芯片标识一致",
                          1, 60, 4, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (dirty_sig) {
        hb_add_finding_ex(rep, "D4", "ksu_kernel_anchor", "ksu_abi",
                          "进程入口锚点、内核版本与芯片标识一致",
                          2, 30, 4, HB_ISO_FORK, dur, HB_VERDICT_SUSPICIOUS,
                          "Custom root/dirty keyword in uname release", rep->uname_release,
                          raw_ptr);
    } else {
        char sum[220];
        if (midr_supported) {
            snprintf(sum, sizeof(sum),
                     "AT_ENTRY, [vdso] (%u.%u.%u) & MIDR_EL1 (0x%x/0x%x) all consistent",
                     (vdso_ver >> 16) & 0xffU, (vdso_ver >> 8) & 0xffU, vdso_ver & 0xffU, hw_impl, hw_part);
        } else {
            snprintf(sum, sizeof(sum),
                     "AT_ENTRY & [vdso] (%u.%u.%u) consistent (MIDR_EL1 skipped on %s)",
                     (vdso_ver >> 16) & 0xffU, (vdso_ver >> 8) & 0xffU, vdso_ver & 0xffU,
                     hb::arch::kAbiName);
        }
        hb_add_finding_ex(rep, "D4", "ksu_kernel_anchor", "ksu_abi",
                          "进程入口锚点、内核版本与芯片标识一致",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN, sum,
                          rep->uname_release, raw_ptr);
    }
}

/* ============================================================================
 * [D1A] Phase 4B Disposable fork() Guard-Page ABI Oracles (3-ABI safe!)
 * ============================================================================ */
void hb_probe_d1a_abi_oracle(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096u;

    hb::ScopedMmap guard = hb::ScopedMmap::map(nullptr, pg * 2u, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const char *edge = reinterpret_cast<const char *>(static_cast<uintptr_t>(0x1u));
    if (guard) {
        char *gbase = static_cast<char *>(guard.data());
        (void)mprotect(gbase + pg, pg, PROT_NONE);
        char *e = gbase + pg - 15;
        memcpy(e, "/system/bin/suX", 15);
        edge = e;
    }

    int anomalies = 0, fork_errs = 0;
    char ev[350] = "";
    long r_fa = 0, r_fs = 0, r_sx = 0, r_pr = 0, r_rb = 0, r_ex = 0;
    int s_fa = 0, s_fs = 0, s_sx = 0, s_pr = 0, s_rb = 0, s_ex = 0;

    s_fa = hb_fork_safe_syscall(pg, __NR_faccessat, -1, ptr_arg(edge), 0x7fffffffL, 0, 0, 0, &r_fa);
    if (s_fa < 0) fork_errs++;
    else if (s_fa == 0 && r_fa != -EINVAL) {
        anomalies++;
        snprintf(ev, sizeof(ev), "faccessat(guard,bad_mode)=%ld", r_fa);
    }

    long fstatat_nr = hb_sys_fstatat_nr();
    if (fstatat_nr >= 0) {
        s_fs = hb_fork_safe_syscall(pg, fstatat_nr, -1, ptr_arg(edge), 0x1L, 0x7fffffffL, 0, 0, &r_fs);
        if (s_fs < 0) fork_errs++;
        else if (s_fs == 0 && r_fs != -EINVAL) {
            anomalies++;
            if (!ev[0]) snprintf(ev, sizeof(ev), "fstatat(guard,bad_flags)=%ld", r_fs);
        }
    }

    s_sx = hb_fork_safe_syscall(pg, __NR_statx, -1, ptr_arg(edge), 0x7fffffffL, 0, 0x1L, 0, &r_sx);
    if (s_sx < 0) fork_errs++;
    else if (s_sx == 0 && r_sx != -EINVAL && r_sx != -ENOSYS) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "statx(guard,bad_flags)=%ld", r_sx);
    }

    s_pr = hb_fork_safe_syscall(pg, __NR_prctl, 0x5f5f5f51L, 1, 1, 1, 1, 0, &r_pr);
    if (s_pr < 0) fork_errs++;
    else if (s_pr == 0 && r_pr != -EINVAL) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "prctl(0x5f5f5f51)=%ld", r_pr);
    }

    int rb_fd_injected = 0;
    int rb_fd_val = -1;
    char rb_fd_target[96] = "";
    if (rep->uid != 0) {
        s_rb = hb_fork_safe_syscall(pg, __NR_reboot, 0x11111111L, 0x22222222L, 0, 0x1L, 0, 0, &r_rb);
        if (s_rb < 0) fork_errs++;
        else if (s_rb == 0 && r_rb != -EPERM) {
            anomalies++;
            if (!ev[0]) snprintf(ev, sizeof(ev), "reboot(bad_magic)=%ld", r_rb);
        }
        /* Zero-auth reboot FD-injection probe: run ONLY when Seccomp permitted __NR_reboot (s_rb == 0) */
        if (s_rb == 0) {
            int pfd[2] = { -1, -1 };
            if (hb::sys::pipe2(pfd, O_CLOEXEC) == 0) {
                hb::ScopedFd pr(pfd[0]);
                hb::ScopedFd pw(pfd[1]);
                struct {
                    int fd;
                    long ret;
                    char target[96];
                } pkt;
                memset(&pkt, 0, sizeof(pkt));
                pkt.fd = -1;
                pid_t cpid = fork();
                if (cpid == 0) {
                    (void)hb::sys::close(pfd[0]);
                    int kfd = -1;
                    long rc = hb_raw_syscall6(__NR_reboot,
                                              static_cast<long>(static_cast<int32_t>(0xDEADBEEFu)),
                                              static_cast<long>(static_cast<int32_t>(0xCAFEBABEu)),
                                              0L, ptr_arg(&kfd), 0L, 0L);
                    pkt.fd = kfd;
                    pkt.ret = rc;
                    if (kfd >= 0) {
                        /* Async-signal-safe path formatting for /proc/self/fd/<kfd> */
                        char fp[40] = "/proc/self/fd/";
                        size_t pos = 14u;
                        char digs[16];
                        size_t nd = 0;
                        unsigned int u = static_cast<unsigned int>(kfd);
                        do {
                            digs[nd++] = static_cast<char>('0' + (u % 10u));
                            u /= 10u;
                        } while (u > 0u && nd < sizeof(digs));
                        while (nd > 0u && pos + 1u < sizeof(fp)) {
                            fp[pos++] = digs[--nd];
                        }
                        fp[pos] = '\0';
                        long rl = hb::sys::readlinkat(AT_FDCWD, fp, pkt.target, sizeof(pkt.target) - 1u);
                        if (rl > 0) pkt.target[rl] = '\0';
                        (void)hb::sys::close(kfd);
                    }
                    (void)hb::sys::write_full_eintr(pfd[1], &pkt, sizeof(pkt));
                    (void)hb::sys::close(pfd[1]);
                    _exit(0);
                } else if (cpid > 0) {
                    pw.reset();
                    ssize_t nr = hb::sys::read_full_timeout_ms(pr.get(), &pkt, sizeof(pkt), 2000u);
                    int wst = 0;
                    (void)hb::sys::waitpid_timeout_ms(cpid, &wst, 1000u);
                    if (nr == static_cast<ssize_t>(sizeof(pkt)) && pkt.fd >= 0) {
                        rb_fd_injected = 1;
                        rb_fd_val = pkt.fd;
                        pkt.target[sizeof(pkt.target) - 1u] = '\0';
                        snprintf(rb_fd_target, sizeof(rb_fd_target), "%s", pkt.target);
                        anomalies++;
                        if (!ev[0]) {
                            snprintf(ev, sizeof(ev),
                                     "reboot(magic) installed kernel driver fd=%d (%s, rc=%ld)",
                                     rb_fd_val, rb_fd_target[0] ? rb_fd_target : "anon", pkt.ret);
                        }
                    }
                }
            }
        }
    }

    static constexpr char k_exec_path[] = "/system/bin/_hb_exec_0";
    s_ex = hb_fork_safe_syscall(pg, __NR_execveat, AT_FDCWD, ptr_arg(k_exec_path),
                                0, 0, 0x7fffffffL, 0, &r_ex);
    if (s_ex < 0) fork_errs++;
    else if (s_ex == 0 && r_ex != -EINVAL && r_ex != -ENOSYS) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "execveat(valid_path,bad_flags)=%ld (exp -22)", r_ex);
    }

    /* /system/bin/su semantic bait parity */
    long r_su = hb::sys::faccessat(AT_FDCWD, "/system/bin/su", 0);
    long r_ct = hb::sys::faccessat(AT_FDCWD, "/system/bin/_hb_ctrl_99", 0);
    if (r_su == 0 || (r_su != r_ct && r_ct == -ENOENT)) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "faccessat(/system/bin/su)=%ld != ctrl=%ld", r_su, r_ct);
    }

    rep->abi_oracle_anomalies = anomalies;
    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        auto append_pair = [&](const char *k, long a, long b, bool comma) {
            jw.key(k, comma);
            jw.begin_arr();
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "%ld,%ld", a, b);
            jw.raw_cstr(tmp);
            jw.end_arr();
        };
        jw.begin_obj();
        append_pair("faccessat", s_fa, r_fa, false);
        append_pair("newfstatat", s_fs, r_fs, true);
        append_pair("statx", s_sx, r_sx, true);
        append_pair("prctl", s_pr, r_pr, true);
        append_pair("reboot", s_rb, r_rb, true);
        jw.kv_i64("rebootFdInjected", rb_fd_injected, true);
        jw.kv_i64("rebootFdVal", rb_fd_val, true);
        jw.kv_str("rebootFdTarget", rb_fd_target, true);
        append_pair("execveat", s_ex, r_ex, true);
        append_pair("suBait", r_su, r_ct, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (anomalies > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d Linux syscall ABI precedence / bait violation(s)", anomalies);
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 60, 4, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (fork_errs > 0) {
        char uev[160];
        snprintf(uev, sizeof(uev),
                 "degraded cleanly without false positive (fork_errs=%d)", fork_errs);
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "Disposable fork() failed/incomplete during syscall ABI oracle",
                          uev, raw_ptr);
    } else {
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "All 7 syscall ABI precedence checks (incl. execveat) match clean Linux",
                          "faccessat/newfstatat/statx/prctl/reboot/execveat/su-bait OK",
                          raw_ptr);
    }
}

/* ============================================================================
 * [D5] Phase 4C Disposable fork() Child: APatch __NR_truncate(45) Dual-Mode Oracle
 *   - P0-2 ARM32 Fix: Strictly AArch64 only (non-AArch64 emits UNAVAILABLE!).
 *   - Child is 100% async-signal-safe (ZERO qsort/snprintf/malloc in child).
 *   - Severity Audit: Mode A (<6.7 mincore 0->1) = Tier 1 (+65 DETECTED);
 *                     Mode B (>=6.7 timing channel) = Tier 2 (+30 SUSPICIOUS).
 * ============================================================================ */
void hb_probe_d5_apatch_truncate(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

#if !defined(__aarch64__)
    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_bool("supported", false);
        jw.kv_str("abi", hb::arch::kAbiName, true);
        jw.kv_str("reason", "apatch_kernelpatch_aarch64_only", true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }
    char uev[180];
    snprintf(uev, sizeof(uev),
             "APatch KernelPatch __NR_truncate oracle applies only to AArch64 kernels (current ABI: %s)",
             hb::arch::kAbiName);
    hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                      "负长度截断系统调用边界行为异常",
                      1, 0, 4, HB_ISO_FORK, hb_monotonic_us() - t0, HB_VERDICT_UNAVAILABLE,
                      "APatch KernelPatch __NR_truncate oracle skipped on non-AArch64 ABI",
                      uev, raw_ptr);
    return;
#else
    hb_proc_snap_t *snap = &ctx->snap;
    size_t pg = snap->page_size ? snap->page_size : 4096u;
    size_t shm_len = (sizeof(d5_res_t) + pg - 1u) & ~(pg - 1u);

    hb::ScopedMmap shm_map = hb::ScopedMmap::map(nullptr, shm_len, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!shm_map) {
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, hb_monotonic_us() - t0, HB_VERDICT_UNAVAILABLE,
                          "mmap failed before isolated D5 fork()",
                          "shared page allocation failed; degraded cleanly", nullptr);
        return;
    }

    d5_res_t *shm = shm_map.as<d5_res_t>();
    memset(shm, 0, sizeof(*shm));

    pid_t pid = fork();
    if (pid == 0) {
        /* 100% async-signal-safe child: ZERO qsort/snprintf/malloc!
         * AUD-11: Install raw SIGSYS handler via rt_sigaction_raw so Seccomp-blocked
         * __NR_truncate exits cleanly (code 99) without debuggerd/libsigchain tombstones. */
        g_d5_shm = shm;
        hb_kernel_sigaction_t ksa;
        memset(&ksa, 0, sizeof(ksa));
        ksa.sa_handler_fn = reinterpret_cast<void *>(&d5_fork_sigsys_handler);
        ksa.sa_flags = SA_SIGINFO;
        (void)hb::sys::rt_sigaction_raw(SIGSYS, &ksa, nullptr);

        static constexpr long k_neg_lens[3] = {
            static_cast<long>(0x8000000011581000LL),
            static_cast<long>(0xFFFFFFFF11581000LL),
            -1L
        };

        /* 1. Mode D5-A: Untouched lazy anon pages (deterministic on <6.7) */
        for (int k = 0; k < 3; k++) {
            hb::ScopedMmap pmap = hb::ScopedMmap::map(nullptr, pg, PROT_READ | PROT_WRITE,
                                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (!pmap) continue;
            void *p = pmap.data();
            unsigned char mc_before = 0, mc_after = 0;
            struct rusage ru0, ru1;
            memset(&ru0, 0, sizeof(ru0));
            memset(&ru1, 0, sizeof(ru1));
            (void)hb::sys::mincore(p, pg, &mc_before);
            (void)getrusage(RUSAGE_SELF, &ru0);
            long tr = hb::sys::raw6(__NR_truncate, ptr_arg(p), k_neg_lens[k]);
            (void)getrusage(RUSAGE_SELF, &ru1);
            (void)hb::sys::mincore(p, pg, &mc_after);
            long dflt = ru1.ru_minflt - ru0.ru_minflt;
            if ((mc_before & 1u) == 0 && (mc_after & 1u) != 0) {
                if (shm->lazy_fault_hits == 0) {
                    shm->lazy_first_len = k_neg_lens[k];
                    shm->lazy_first_ret = tr;
                    shm->lazy_mc_before = static_cast<unsigned char>(mc_before & 1u);
                    shm->lazy_mc_after = static_cast<unsigned char>(mc_after & 1u);
                    shm->lazy_minflt_delta = dflt;
                }
                shm->lazy_fault_hits++;
            }
        }

        /* 2. Mode D5-B (GKI >= 6.7): 32MB resident cold-page TLB/DRAM amplification */
        int is_ge_67 = (snap->kernel_major > 6 || (snap->kernel_major == 6 && snap->kernel_minor >= 7));
        if (is_ge_67 && shm->lazy_fault_hits == 0) {
            cpu_set_t avail;
            CPU_ZERO(&avail);
            int target_cpu = 0;
            if (sched_getaffinity(0, sizeof(avail), &avail) == 0) {
                for (int c = CPU_SETSIZE - 1; c >= 0; c--) {
                    if (CPU_ISSET(c, &avail)) { target_cpu = c; break; }
                }
            }
            shm->big_cpu = target_cpu;
            cpu_set_t pin;
            CPU_ZERO(&pin);
            CPU_SET(target_cpu, &pin);
            (void)sched_setaffinity(0, sizeof(pin), &pin);

            const size_t cold_sz = 32u * 1024u * 1024u;
            const size_t n_pages = cold_sz / pg;
            hb::ScopedMmap cold_map = hb::ScopedMmap::map(nullptr, cold_sz, PROT_READ | PROT_WRITE,
                                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            hb::ScopedMmap hot_map = hb::ScopedMmap::map(nullptr, pg, PROT_READ | PROT_WRITE,
                                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (cold_map && hot_map) {
                uint8_t *cold = static_cast<uint8_t *>(cold_map.data());
                char *hot_empty = static_cast<char *>(hot_map.data());
                for (size_t i = 0; i < n_pages; i++) {
                    memset(cold + i * pg, 'A', 127);
                    cold[i * pg + 127] = '\0';
                }
                hot_empty[0] = '\0';

                uint64_t freq = hb::arch::read_cntfrq();
                if (freq == 0) freq = 19200000ULL;
                constexpr int kN = 1500;
                const size_t tbuf_sz = (static_cast<size_t>(kN) * 2u * sizeof(uint64_t) + pg - 1u) & ~(pg - 1u);
                hb::ScopedMmap tbuf_map = hb::ScopedMmap::map(nullptr, tbuf_sz, PROT_READ | PROT_WRITE,
                                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (tbuf_map) {
                    uint64_t *ta = tbuf_map.as<uint64_t>();
                    uint64_t *tb = ta + kN;
                    constexpr long kMagicX1 = static_cast<long>(0x8000000011581000LL);
                    for (int run = 0; run < 3; run++) {
                        for (int i = 0; i < kN; i++) {
                            uint64_t s0 = hb::arch::read_cntvct();
                            (void)hb::sys::raw6(__NR_truncate, ptr_arg(hot_empty), kMagicX1);
                            uint64_t s1 = hb::arch::read_cntvct();
                            ta[i] = s1 - s0;

                            size_t pidx = (static_cast<size_t>(run * kN + i) * 131ULL) % n_pages;
                            void *cp = cold + pidx * pg;
                            uint64_t s2 = hb::arch::read_cntvct();
                            (void)hb::sys::raw6(__NR_truncate, ptr_arg(cp), kMagicX1);
                            uint64_t s3 = hb::arch::read_cntvct();
                            tb[i] = s3 - s2;
                        }
                        d5_shell_insertion_sort_u64(ta, static_cast<size_t>(kN));
                        d5_shell_insertion_sort_u64(tb, static_cast<size_t>(kN));
                        uint64_t ma = ta[kN / 2], mb = tb[kN / 2];
                        double ratio = (ma > 0) ? (static_cast<double>(mb) / static_cast<double>(ma)) : 1.0;
                        double dns = (static_cast<double>(static_cast<int64_t>(mb) - static_cast<int64_t>(ma)) * 1e9)
                                     / static_cast<double>(freq);
                        shm->r3_med[run] = ratio;
                        shm->delta_ns[run] = dns;
                        if (ratio >= 1.45 && dns >= 45.0) shm->cold_runs_hit++;
                    }
                }
            }
        }

        hb::arch::mem_barrier();
        shm->child_done = 1;
        hb::sys::raw6(__NR_exit_group, 0);
        __builtin_unreachable();
    }

    if (pid < 0) {
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, hb_monotonic_us() - t0, HB_VERDICT_UNAVAILABLE,
                          "fork() failed for isolated D5 probe",
                          "unable to spawn disposable child process", nullptr);
        return;
    }

    int wst = 0;
    pid_t wr = hb::sys::waitpid_timeout_ms(pid, &wst, 5000u);
    hb::arch::mem_barrier();
    if (wr == pid && WIFSIGNALED(wst) && WTERMSIG(wst) == SIGSYS) {
        shm->sigsys = 1;
    }

    uint64_t dur = hb_monotonic_us() - t0;

    if (!shm->sigsys && (wr != pid || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0 || !shm->child_done)) {
        char uev[220];
        if (wr > 0 && WIFSIGNALED(wst)) {
            snprintf(uev, sizeof(uev), "isolated D5 child terminated by signal %d", WTERMSIG(wst));
        } else {
            snprintf(uev, sizeof(uev), "isolated D5 child incomplete (wr=%d wst=0x%x)",
                     static_cast<int>(wr), wst);
        }
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "Isolated D5 child terminated abnormally; degraded cleanly",
                          uev, nullptr);
        return;
    }

    double r3_0 = finite_or_zero(shm->r3_med[0]);
    double r3_1 = finite_or_zero(shm->r3_med[1]);
    double r3_2 = finite_or_zero(shm->r3_med[2]);
    double dn_0 = finite_or_zero(shm->delta_ns[0]);
    double dn_1 = finite_or_zero(shm->delta_ns[1]);
    double dn_2 = finite_or_zero(shm->delta_ns[2]);

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        char kver[32];
        snprintf(kver, sizeof(kver), "%d.%d", snap->kernel_major, snap->kernel_minor);
        jw.begin_obj();
        jw.kv_bool("supported", true);
        jw.kv_str("abi", hb::arch::kAbiName, true);
        jw.kv_i64("sigsys", shm->sigsys, true);
        jw.kv_str("kernel", kver, true);
        jw.kv_i64("lazyFaultHits", shm->lazy_fault_hits, true);
        jw.kv_i64("lazyMinfltDelta", shm->lazy_minflt_delta, true);
        jw.kv_i64("bigCpu", shm->big_cpu, true);
        jw.kv_i64("coldRunsHit", shm->cold_runs_hit, true);
        jw.key("r3", true);
        jw.begin_arr();
        jw_append_double(jw, r3_0, 3); jw.comma();
        jw_append_double(jw, r3_1, 3); jw.comma();
        jw_append_double(jw, r3_2, 3);
        jw.end_arr();
        jw.key("deltaNs", true);
        jw.begin_arr();
        jw_append_double(jw, dn_0, 1); jw.comma();
        jw_append_double(jw, dn_1, 1); jw.comma();
        jw_append_double(jw, dn_2, 1);
        jw.end_arr();
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    if (shm->sigsys) {
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "__NR_truncate blocked by Seccomp (SIGSYS) in isolated child",
                          "gracefully degraded; parent unaffected", raw_ptr);
    } else if (shm->lazy_fault_hits > 0) {
        /* Mode A (<6.7 deterministic mincore 0->1): strictly Tier 1 (+65) */
        char sum[220];
        char ev[320];
        snprintf(sum, sizeof(sum),
                 "Negative-length __NR_truncate(45) deterministic lazy-page fault (lazy=%d)",
                 shm->lazy_fault_hits);
        snprintf(ev, sizeof(ev),
                 "truncate(lazy_page, 0x%lx)=%ld faulted page! mincore:%u->%u dminflt=%ld",
                 static_cast<unsigned long>(shm->lazy_first_len), shm->lazy_first_ret,
                 static_cast<unsigned>(shm->lazy_mc_before),
                 static_cast<unsigned>(shm->lazy_mc_after), shm->lazy_minflt_delta);
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 65, 4, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (shm->cold_runs_hit == 3) {
        /* Mode B (>=6.7 timing channel): demoted to Tier 2 SUSPICIOUS (+30) */
        char sum[220];
        char ev[320];
        snprintf(sum, sizeof(sum),
                 "Negative-length __NR_truncate(45) cold-page timing anomaly (%d/3 runs; Tier-2 heuristic)",
                 shm->cold_runs_hit);
        snprintf(ev, sizeof(ev),
                 "3/3 cold-page TLB/DRAM runs hit on cpu%d: R3=%.2f/%.2f/%.2f d=%.0f/%.0f/%.0fns",
                 shm->big_cpu, r3_0, r3_1, r3_2, dn_0, dn_1, dn_2);
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          2, 30, 4, HB_ISO_FORK, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw_ptr);
    } else {
        char cev[220];
        snprintf(cev, sizeof(cev),
                 "lazy_fault=0; GKI %d.%d 32MB cold-page R3=%.2f/%.2f/%.2f (d=%.0f/%.0f/%.0fns) on cpu%d",
                 snap->kernel_major, snap->kernel_minor,
                 r3_0, r3_1, r3_2, dn_0, dn_1, dn_2, shm->big_cpu);
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "__NR_truncate(45) short-circuits cleanly on length < 0",
                          cev, raw_ptr);
    }
#endif /* __aarch64__ */
}

/* ============================================================================
 * [D6] KSU Jailbreak Mode Chronometer & Soft-Reboot Generation Oracle (J6 / J7)
 * ============================================================================ */
void hb_probe_d6_jailbreak_chronometer(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    /* J6: 3-ABI safe statx/fstatat timestamps on selinuxfs & properties_serial */
    int64_t enf_m = -1, enf_c = -1;
    int64_t cls_m = -1, cls_c = -1;
    int64_t bool_m = -1, bool_c = -1;
    int64_t pol_m = -1, pol_c = -1;
    int64_t pser_m = -1, pser_c = -1;

    int enf_ok  = d6_raw_stat(snap, "/sys/fs/selinux/enforce", &enf_m, &enf_c);
    int cls_ok  = d6_raw_stat(snap, "/sys/fs/selinux/class", &cls_m, &cls_c);
    int bool_ok = d6_raw_stat(snap, "/sys/fs/selinux/booleans", &bool_m, &bool_c);
    int pol_ok  = d6_raw_stat(snap, "/sys/fs/selinux/policy", &pol_m, &pol_c);
    int pser_ok = d6_raw_stat(snap, "/dev/__properties__/properties_serial", &pser_m, &pser_c);
    (void)cls_ok; (void)bool_ok; (void)pol_ok; (void)pser_ok; (void)pol_m; (void)pser_c;

    struct timespec ts_rt = { 0, 0 }, ts_bt = { 0, 0 };
    bool rt_ok = (clock_gettime(CLOCK_REALTIME, &ts_rt) == 0);
    bool bt_ok = (clock_gettime(CLOCK_BOOTTIME, &ts_bt) == 0);
    int64_t boot_epoch = (rt_ok && bt_ok)
                             ? (static_cast<int64_t>(ts_rt.tv_sec) - static_cast<int64_t>(ts_bt.tv_sec))
                             : 0;

    int64_t policy_ref = 0;
    if (cls_m > policy_ref) policy_ref = cls_m;
    if (bool_m > policy_ref) policy_ref = bool_m;
    if (pol_c > policy_ref) policy_ref = pol_c;

    int64_t delta_vs_policy = (enf_ok && enf_m > 0 && policy_ref > 0) ? (enf_m - policy_ref) : 0;
    int64_t delta_vs_boot   = (enf_ok && enf_m > 0 && boot_epoch > 1577836800LL) ? (enf_m - boot_epoch) : 0;

    bool j6_avail = (enf_ok != 0);
    int j6_hit = 0;
    if (j6_avail && enf_m > 1577836800LL && policy_ref > 0 && delta_vs_policy > 300LL &&
        (boot_epoch <= 1577836800LL || delta_vs_boot > 120LL)) {
        j6_hit = 1;
    }

    /* J7: Official __system_property_read_callback serial counters (zero prop_info layout assumptions!) */
    char zyg_val[PROP_VALUE_MAX] = "", sf_val[PROP_VALUE_MAX] = "", bc_val[PROP_VALUE_MAX] = "";
    char last_pid[PROP_VALUE_MAX] = "", start_pid[PROP_VALUE_MAX] = "";
    char rbc_val[PROP_VALUE_MAX] = "", sdk_str[PROP_VALUE_MAX] = "";
    uint32_t zyg_ser = 0, zyg_cnt = 0;
    uint32_t sf_ser = 0, sf_cnt = 0;
    uint32_t bc_ser = 0, bc_cnt = 0;
    uint32_t statsd_cnt = 0, tomb_cnt = 0, adbd_cnt = 0, mdrm_cnt = 0;
    uint32_t start_pid_cnt = 0, rbc_cnt = 0;

    int zyg_ok    = d6_read_prop_meta("init.svc.zygote", zyg_val, sizeof(zyg_val), &zyg_ser, &zyg_cnt);
    int sf_ok     = d6_read_prop_meta("init.svc.surfaceflinger", sf_val, sizeof(sf_val), &sf_ser, &sf_cnt);
    int bc_ok     = d6_read_prop_meta("sys.boot_completed", bc_val, sizeof(bc_val), &bc_ser, &bc_cnt);
    int statsd_ok = d6_read_prop_meta("init.svc.statsd", nullptr, 0, nullptr, &statsd_cnt);
    int tomb_ok   = d6_read_prop_meta("init.svc.tombstoned", nullptr, 0, nullptr, &tomb_cnt);
    int adbd_ok   = d6_read_prop_meta("init.svc.adbd", nullptr, 0, nullptr, &adbd_cnt);
    int mdrm_ok   = d6_read_prop_meta("init.svc.mediadrm", nullptr, 0, nullptr, &mdrm_cnt);
    int rbc_ok    = d6_read_prop_meta("crashrecovery.rescue_boot_count", rbc_val, sizeof(rbc_val), nullptr, &rbc_cnt);
    __system_property_get("ro.build.version.sdk", sdk_str);
    int api_lvl = atoi(sdk_str);
    (void)d6_read_prop_meta("persist.sys.zygote.last_pid", last_pid, sizeof(last_pid), nullptr, nullptr);
    (void)d6_read_prop_meta("persist.sys.zygote.start_pid", start_pid, sizeof(start_pid), nullptr, &start_pid_cnt);
    (void)adbd_ok; (void)mdrm_ok;

    bool rescue_zero = (rbc_ok && strcmp(rbc_val, "0") == 0);
    bool j7_avail = (zyg_ok != 0 && sf_ok != 0);
    int core_stable = ((statsd_ok && statsd_cnt == 0) || (tomb_ok && tomb_cnt == 0));
    int j7_hard = (j7_avail &&
                   ((zyg_cnt >= 3 && sf_cnt >= 3 && bc_ok && bc_cnt >= 1 && core_stable) ||
                    (rescue_zero && (bc_cnt >= 1 || zyg_cnt >= 2 || sf_cnt >= 2)))) ? 1 : 0;
    int j7_soft = (!j7_hard &&
                   ((j7_avail && zyg_cnt >= 3 && sf_cnt >= 3 && core_stable) ||
                    (rescue_zero && api_lvl > 0 && api_lvl < 35))) ? 1 : 0;

    char ev[350] = "";
    size_t elen = 0;
    if (j6_hit) {
        elen = hb_sb_appendf(ev, sizeof(ev), elen,
            "J6 /sys/fs/selinux/enforce mtime=%lld (+%llds vs policy=%lld, +%llds vs boot=%lld); ",
            static_cast<long long>(enf_m), static_cast<long long>(delta_vs_policy),
            static_cast<long long>(policy_ref), static_cast<long long>(delta_vs_boot),
            static_cast<long long>(boot_epoch));
    }
    if (j7_hard || j7_soft) {
        elen = hb_sb_appendf(ev, sizeof(ev), elen,
            "J7 soft_reboot prop serials: zygote=%u sf=%u boot_completed=%u (statsd=%u tomb=%u ppid=%d); ",
            zyg_cnt, sf_cnt, bc_cnt, statsd_cnt, tomb_cnt, rep->ppid);
    }
    if (elen == 0) {
        snprintf(ev, sizeof(ev),
            "enforce(ok=%d,m=%lld,ref=%lld,dPol=%lld,dBoot=%lld) svcCnt(zyg=%u,sf=%u,bc=%u,st=%u,tb=%u)",
            enf_ok, static_cast<long long>(enf_m), static_cast<long long>(policy_ref),
            static_cast<long long>(delta_vs_policy), static_cast<long long>(delta_vs_boot),
            zyg_cnt, sf_cnt, bc_cnt, statsd_cnt, tomb_cnt);
    }

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_bool("j6Avail", j6_avail);
        jw.kv_bool("j7Avail", j7_avail, true);
        jw.kv_bool("j6Hit", j6_hit != 0, true);
        jw.kv_bool("j7Hard", j7_hard != 0, true);
        jw.kv_bool("j7Soft", j7_soft != 0, true);
        jw.kv_bool("enforceStatOk", enf_ok != 0, true);
        jw.kv_i64("enforceMtime", enf_m, true);
        jw.kv_i64("enforceCtime", enf_c, true);
        jw.kv_i64("classMtime", cls_m, true);
        jw.kv_i64("booleansMtime", bool_m, true);
        jw.kv_i64("policyCtime", pol_c, true);
        jw.kv_i64("propSerialMtime", pser_m, true);
        jw.kv_i64("bootEpoch", boot_epoch, true);
        jw.kv_i64("deltaVsPolicySec", delta_vs_policy, true);
        jw.kv_i64("deltaVsBootSec", delta_vs_boot, true);
        jw.kv_str("zygoteVal", zyg_val, true);
        jw.kv_u64("zygoteCnt", zyg_cnt, true);
        jw.kv_str("sfVal", sf_val, true);
        jw.kv_u64("sfCnt", sf_cnt, true);
        jw.kv_str("bootCompVal", bc_val, true);
        jw.kv_u64("bootCompCnt", bc_cnt, true);
        jw.kv_u64("statsdCnt", statsd_cnt, true);
        jw.kv_u64("tombstonedCnt", tomb_cnt, true);
        jw.kv_u64("adbdCnt", adbd_cnt, true);
        jw.kv_u64("mediadrmCnt", mdrm_cnt, true);
        jw.kv_bool("coreStable", core_stable != 0, true);
        jw.kv_i64("ppid", rep->ppid, true);
        jw.kv_str("miuiZygoteLastPid", last_pid, true);
        jw.kv_str("miuiZygoteStartPid", start_pid, true);
        jw.kv_u64("miuiZygoteStartCnt", start_pid_cnt, true);
        jw.kv_str("rescueBootCntVal", rbc_val, true);
        jw.kv_u64("rescueBootCntSer", rbc_cnt, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (j6_hit) {
        char sum[220];
        if (j7_hard || j7_soft) {
            snprintf(sum, sizeof(sum),
                "Policy timestamp cliff + soft-reboot generation anomaly: enforce.mtime +%llds after policy (zygote=%u, sf=%u, bc=%u)",
                static_cast<long long>(delta_vs_policy), zyg_cnt, sf_cnt, bc_cnt);
        } else {
            snprintf(sum, sizeof(sum),
                "Policy node late-modification cliff: /sys/fs/selinux/enforce mtime +%llds after policy (+%llds after boot)",
                static_cast<long long>(delta_vs_policy), static_cast<long long>(delta_vs_boot));
        }
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else if (j7_hard || j7_soft) {
        char sum[220];
        snprintf(sum, sizeof(sum),
            "Suspicious soft-reboot pattern (J7): init.svc.zygote(cnt=%u) & surfaceflinger(cnt=%u) boot_completed(cnt=%u)",
            zyg_cnt, sf_cnt, bc_cnt);
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          2, 35, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw_ptr);
    } else if (!j6_avail && !j7_avail) {
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "J6 (/sys/fs/selinux/enforce stat) 与 J7 (init.svc.* 属性) 均不可用，跳过策略断层与软重启判定",
                          ev, raw_ptr);
    } else {
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "selinux/enforce 时间戳与 init.svc.zygote/surfaceflinger 启动代际均符合原生冷启动",
                          ev, raw_ptr);
    }
}

/* ============================================================================
 * [B14] TSY-H1: Tosya find_user <10000 Threshold Step-Function Oracle (Tier 2)
 * ============================================================================ */
void hb_probe_b14_tosya_find_user_step(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    int pfd[2] = { -1, -1 };
    if (hb::sys::pipe2(pfd, O_CLOEXEC) != 0) {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, hb_monotonic_us() - t0, HB_VERDICT_UNAVAILABLE,
                          "pipe2 失败，跳过优先级边界阶跃校验", "pipe2 failed", nullptr);
        return;
    }

    hb::ScopedFd read_fd(pfd[0]);
    hb::ScopedFd write_fd(pfd[1]);

    int my_uid = rep->uid;
    int user_id = rep->user_id;
    pid_t pid = fork();
    if (pid == 0) {
        /* Disposable child: ZERO malloc/free/stdio calls! Stack + raw syscalls only. */
        int wfd = write_fd.release();
        read_fd.reset();

        hb_b14_res_t res;
        memset(&res, 0, sizeof(res));
        res.pinned_cpu = -1;

        cpu_set_t avail_set;
        CPU_ZERO(&avail_set);
        if (sched_getaffinity(0, sizeof(avail_set), &avail_set) == 0) {
            for (int c = 0; c < CPU_SETSIZE && c < 128; c++) {
                if (CPU_ISSET(c, &avail_set)) {
                    cpu_set_t pin;
                    CPU_ZERO(&pin);
                    CPU_SET(c, &pin);
                    if (sched_setaffinity(0, sizeof(pin), &pin) == 0) {
                        res.pinned_cpu = c;
                        break;
                    }
                }
            }
        }
        if (res.pinned_cpu < 0) res.pinned_cpu = sched_getcpu();

        /* Gate 1 (Anti-fgetpriority): count visible sibling third-party app UIDs */
        long u_base = static_cast<long>(user_id) * 100000L + 10000L;
        for (long u = u_base; u < u_base + 600L; u++) {
            if (u == static_cast<long>(my_uid)) continue;
            if (hb::sys::getpriority(PRIO_USER, static_cast<int>(u)) >= 0) {
                res.other_app_vis++;
            }
        }
        if (res.other_app_vis < 2) {
            res.ok = 1;
            res.blanket_blocked = 1;
            (void)hb::sys::write_full_eintr(wfd, &res, sizeof(res));
            (void)hb::sys::close(wfd);
            hb::sys::raw6(__NR_exit_group, 0);
            __builtin_unreachable();
        }

        /* Gate 2: pick 5 dynamically verified non-existent (-ESRCH) UIDs */
        res.u_lo0 = hb_b14_pick_absent_uid(8998L, 8000L, -1L, -1L);
        res.u_lo1 = hb_b14_pick_absent_uid(9998L, 9100L, res.u_lo0, -1L);
        res.u_lo2 = hb_b14_pick_absent_uid(res.u_lo1 > 9100L ? res.u_lo1 - 1L : 9997L, 9100L, res.u_lo0, res.u_lo1);
        res.u_hi1 = hb_b14_pick_absent_uid(19998L, 19000L, -1L, -1L);
        res.u_hi2 = hb_b14_pick_absent_uid(res.u_hi1 > 19000L ? res.u_hi1 - 1L : 19997L, 19000L, res.u_hi1, -1L);

        if (res.u_lo0 < 0 || res.u_lo1 < 0 || res.u_lo2 < 0 || res.u_hi1 < 0 || res.u_hi2 < 0) {
            res.ok = 0;
            (void)hb::sys::write_full_eintr(wfd, &res, sizeof(res));
            (void)hb::sys::close(wfd);
            hb::sys::raw6(__NR_exit_group, 0);
            __builtin_unreachable();
        }

        /* Pre-calibration: measure 64 getpriority calls to detect slow userspace interception */
        uint64_t cal_t0 = hb_b14_mono_raw_ns();
        for (int c = 0; c < 64; c++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(res.u_lo0));
        }
        uint64_t cal_t1 = hb_b14_mono_raw_ns();
        res.cal_ns_per_call = static_cast<double>(cal_t1 - cal_t0) / 64.0;
        if (res.cal_ns_per_call > 8000.0) {
            res.slow_intercept_aborted = 1;
            res.ok = 1;
            (void)hb::sys::write_full_eintr(wfd, &res, sizeof(res));
            (void)hb::sys::close(wfd);
            hb::sys::raw6(__NR_exit_group, 0);
            __builtin_unreachable();
        }

        /* Stabilize DVFS frequency and warm icache/dcache */
        for (int w = 0; w < 1500; w++) {
            (void)hb::sys::getpriority(PRIO_USER, static_cast<int>(res.u_lo0));
        }

        /* 3 independent consecutive rounds of 4-pair ABBA step detection (1.5s wall-clock cap) */
        uint64_t deadline_ns = hb_b14_mono_raw_ns() + 1500000000ULL;
        for (int r = 0; r < 3; r++) {
            double a_clo = 0.0, a_chi = 0.0;
            hb_b14_round_t *rd = &res.rounds[r];
            if (hb_b14_measure_abba(res.u_lo0, res.u_lo1, deadline_ns, &a_clo, &rd->d_clo) != 0 ||
                hb_b14_measure_abba(res.u_hi2, res.u_hi1, deadline_ns, &a_chi, &rd->d_chi) != 0 ||
                hb_b14_measure_abba(res.u_lo1, res.u_hi1, deadline_ns, &rd->base_x1, &rd->d_x1) != 0 ||
                hb_b14_measure_abba(res.u_lo2, res.u_hi2, deadline_ns, &rd->base_x2, &rd->d_x2) != 0) {
                res.timed_out = 1;
                break;
            }

            rd->pct_x1 = (rd->base_x1 > 1.0) ? (rd->d_x1 * 100.0 / rd->base_x1) : 0.0;
            rd->pct_x2 = (rd->base_x2 > 1.0) ? (rd->d_x2 * 100.0 / rd->base_x2) : 0.0;

            double base_avg = (rd->base_x1 + rd->base_x2) * 0.5;
            double ctrl_lim = base_avg * 0.03;
            if (ctrl_lim < 8.0) ctrl_lim = 8.0;
            double abs_clo = hb_b14_fabs(rd->d_clo);
            double abs_chi = hb_b14_fabs(rd->d_chi);
            double ctrl_max = (abs_clo > abs_chi) ? abs_clo : abs_chi;
            double min_x = (rd->d_x1 < rd->d_x2) ? rd->d_x1 : rd->d_x2;
            double max_x = (rd->d_x1 > rd->d_x2) ? rd->d_x1 : rd->d_x2;
            double snr_floor = (ctrl_max > 2.0 ? ctrl_max : 2.0) * 3.5;

            rd->pass = (abs_clo < ctrl_lim && abs_chi < ctrl_lim &&
                        rd->d_x1 >= 8.0 && rd->pct_x1 >= 5.0 &&
                        rd->d_x2 >= 8.0 && rd->pct_x2 >= 5.0 &&
                        min_x >= snr_floor &&
                        max_x <= min_x * 2.5) ? 1 : 0;
            if (rd->pass) res.pass_rounds++;
        }

        res.ok = 1;
        (void)hb::sys::write_full_eintr(wfd, &res, sizeof(res));
        (void)hb::sys::close(wfd);
        hb::sys::raw6(__NR_exit_group, 0);
        __builtin_unreachable();
    }

    write_fd.reset();
    hb_b14_res_t res;
    memset(&res, 0, sizeof(res));
    ssize_t got = 0;
    if (pid > 0) {
        got = hb::sys::read_full_timeout_ms(read_fd.get(), &res, sizeof(res), 3500u);
        int st = 0;
        (void)hb::sys::waitpid_timeout_ms(pid, &st, 1000u);
    }
    read_fd.reset();
    uint64_t dur = hb_monotonic_us() - t0;

    if (pid < 0 || got != static_cast<ssize_t>(sizeof(res)) || !res.ok) {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "隔离子进程未完成采样，跳过优先级边界阶跃校验",
                          "fork/pipe incomplete", nullptr);
        return;
    }

    double med_clo = finite_or_zero(res.rounds[1].d_clo);
    double med_chi = finite_or_zero(res.rounds[1].d_chi);
    double med_x1 = finite_or_zero(res.rounds[1].d_x1);
    double med_p1 = finite_or_zero(res.rounds[1].pct_x1);
    double med_x2 = finite_or_zero(res.rounds[1].d_x2);
    double med_p2 = finite_or_zero(res.rounds[1].pct_x2);
    double cal_ns = finite_or_zero(res.cal_ns_per_call);
    if (!res.blanket_blocked) {
        double x1s[3] = { finite_or_zero(res.rounds[0].d_x1), finite_or_zero(res.rounds[1].d_x1), finite_or_zero(res.rounds[2].d_x1) };
        double p1s[3] = { finite_or_zero(res.rounds[0].pct_x1), finite_or_zero(res.rounds[1].pct_x1), finite_or_zero(res.rounds[2].pct_x1) };
        double x2s[3] = { finite_or_zero(res.rounds[0].d_x2), finite_or_zero(res.rounds[1].d_x2), finite_or_zero(res.rounds[2].d_x2) };
        double p2s[3] = { finite_or_zero(res.rounds[0].pct_x2), finite_or_zero(res.rounds[1].pct_x2), finite_or_zero(res.rounds[2].pct_x2) };
        for (int a = 0; a < 2; a++) {
            for (int b = a + 1; b < 3; b++) {
                if (x1s[a] > x1s[b]) {
                    double t = x1s[a]; x1s[a] = x1s[b]; x1s[b] = t;
                    t = p1s[a]; p1s[a] = p1s[b]; p1s[b] = t;
                }
                if (x2s[a] > x2s[b]) {
                    double t = x2s[a]; x2s[a] = x2s[b]; x2s[b] = t;
                    t = p2s[a]; p2s[a] = p2s[b]; p2s[b] = t;
                }
            }
        }
        med_x1 = x1s[1]; med_p1 = p1s[1];
        med_x2 = x2s[1]; med_p2 = p2s[1];
    }

    char ev[356];
    if (res.blanket_blocked) {
        snprintf(ev, sizeof(ev),
                 "cpu=%d otherAppVis=%d (<2: blanket sibling UID block active; covered by B6)",
                 res.pinned_cpu, res.other_app_vis);
    } else if (res.slow_intercept_aborted || res.timed_out) {
        snprintf(ev, sizeof(ev),
                 "cpu=%d otherVis=%d cal=%.1fns/call (aborted=%d timeout=%d; slow interception covered by B6)",
                 res.pinned_cpu, res.other_app_vis, cal_ns,
                 res.slow_intercept_aborted, res.timed_out);
    } else {
        snprintf(ev, sizeof(ev),
                 "cpu=%d otherVis=%d cal=%.1fns pass=%d/3 | ctrl(lo=%+.1fns,hi=%+.1fns) | X1(%ld->%ld:%+.1fns/%+.1f%%) X2(%ld->%ld:%+.1fns/%+.1f%%)",
                 res.pinned_cpu, res.other_app_vis, cal_ns, res.pass_rounds,
                 med_clo, med_chi,
                 res.u_lo1, res.u_hi1, med_x1, med_p1,
                 res.u_lo2, res.u_hi2, med_x2, med_p2);
    }

    hb::SafeJsonWriter jw;
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("pinnedCpu", res.pinned_cpu);
        jw.kv_i64("otherAppVisible", res.other_app_vis, true);
        jw.kv_bool("blanketGateBlocked", res.blanket_blocked != 0, true);
        jw.kv_double("calNsPerCall", res.cal_ns_per_call, 2, true);
        jw.kv_bool("slowInterceptAborted", res.slow_intercept_aborted != 0, true);
        jw.kv_bool("timedOut", res.timed_out != 0, true);
        jw.kv_i64("passRounds", res.pass_rounds, true);
        jw.key("uids", true);
        jw.begin_arr();
        {
            char ubuf[128];
            snprintf(ubuf, sizeof(ubuf), "%ld,%ld,%ld,%ld,%ld",
                     res.u_lo0, res.u_lo1, res.u_lo2, res.u_hi1, res.u_hi2);
            jw.raw_cstr(ubuf);
        }
        jw.end_arr();
        jw_b14_round(jw, "r1", res.rounds[0]);
        jw_b14_round(jw, "r2", res.rounds[1]);
        jw_b14_round(jw, "r3", res.rounds[2]);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    if (res.blanket_blocked) {
        char sum[216];
        snprintf(sum, sizeof(sum),
                 "全局同级应用 UID 不可见 (otherAppVis=%d)，属全局优先级拦截（已由 B6 检出）或空沙盒，跳过选择性阶跃判定",
                 res.other_app_vis);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          sum, ev, raw_ptr);
    } else if (res.timed_out) {
        char sum[224];
        snprintf(sum, sizeof(sum),
                 "跨阈值阶跃测量超时（cal=%.1f us/call），未完成 3 轮采样，降级为不可用",
                 cal_ns / 1000.0);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          sum, ev, raw_ptr);
    } else if (res.slow_intercept_aborted) {
        char sum[224];
        snprintf(sum, sizeof(sum),
                 "单次 getpriority 延迟过高 (%.1f us/call)，超出纳秒级跨阈值阶跃测量区间并触发耗时保护（相关拦截交由 B6 判定）",
                 cal_ns / 1000.0);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          sum, ev, raw_ptr);
    } else if (res.pass_rounds == 3) {
        char sum[216];
        snprintf(sum, sizeof(sum),
                 "getpriority 在 UID 10000 边界出现选择性正向响应阶跃 (3/3 轮): X1 %+.1fns (%+.1f%%), X2 %+.1fns (%+.1f%%), 可见同级 UID=%d",
                 med_x1, med_p1, med_x2, med_p2, res.other_app_vis);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 35, 4, HB_ISO_FORK, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw_ptr);
    } else {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "getpriority(-ESRCH) 在 UID 10000 边界无选择性正向响应阶跃异常",
                          ev, raw_ptr);
    }
}

} // extern "C"
