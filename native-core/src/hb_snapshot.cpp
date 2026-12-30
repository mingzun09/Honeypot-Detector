#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hb_internal.h"
#include "hb_raii.hpp"

#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif
#include <sys/un.h>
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
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif

/* ARM64-only HWCAP bit definitions (must NOT be interpreted on ARM32/x86_64) */
#if defined(__aarch64__)
#ifndef HWCAP_PACA
#define HWCAP_PACA (1UL << 30)
#endif
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1UL << 17)
#endif
#ifndef HWCAP2_MTE
#define HWCAP2_MTE (1UL << 18)
#endif
#ifndef HWCAP2_MTE3
#define HWCAP2_MTE3 (1UL << 22)
#endif
#endif /* __aarch64__ */

namespace {

constexpr size_t kMaxRawReadBytes  = 32u * 1024u * 1024u;
constexpr size_t kDirentNameOff    = offsetof(hb_dirent64_t, d_name);
constexpr uint64_t kErofsReqMask   = HB_STATX_ATTR_COMPRESSED | HB_STATX_ATTR_IMMUTABLE; /* 0x14 */
constexpr uint64_t kErofsForbidMask = 0x000008E0ULL; /* ENCRYPTED | APPEND | NODUMP | NOATIME */

struct DecodedDirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[256];
};

struct HbSubdirPath {
    char path[320];
};

class ScopedMallocChar {
public:
    ScopedMallocChar() noexcept = default;
    ~ScopedMallocChar() noexcept { free(ptr_); }
    ScopedMallocChar(const ScopedMallocChar &) = delete;
    ScopedMallocChar &operator=(const ScopedMallocChar &) = delete;

    char **addr() noexcept { return &ptr_; }
    char *get() noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    char *ptr_ = nullptr;
};

/* Alignment-safe, bounds-checked linux_dirent64 decoder (eliminates unaligned cast UB). */
bool decode_dirent64(const hb::CheckedSpan &span, size_t pos, DecodedDirent64 *out) noexcept {
    if (!out) return false;
    uint64_t ino = 0;
    int64_t off = 0;
    uint16_t reclen = 0;
    uint8_t type = 0;

    if (!span.read<uint64_t>(pos + offsetof(hb_dirent64_t, d_ino), &ino) ||
        !span.read<int64_t>(pos + offsetof(hb_dirent64_t, d_off), &off) ||
        !span.read<uint16_t>(pos + offsetof(hb_dirent64_t, d_reclen), &reclen) ||
        !span.read<uint8_t>(pos + offsetof(hb_dirent64_t, d_type), &type)) {
        return false;
    }
    if (reclen < kDirentNameOff + 1u || !span.in_bounds(pos, reclen)) {
        return false;
    }

    const size_t max_name = static_cast<size_t>(reclen) - kDirentNameOff;
    const char *raw_name = reinterpret_cast<const char *>(span.data() + pos + kDirentNameOff);
    const size_t nlen = strnlen(raw_name, max_name);
    if (nlen >= max_name) return false;

    out->d_ino = ino;
    out->d_off = off;
    out->d_reclen = reclen;
    out->d_type = type;
    const size_t copy_n = (nlen < sizeof(out->d_name) - 1u) ? nlen : (sizeof(out->d_name) - 1u);
    memcpy(out->d_name, raw_name, copy_n);
    out->d_name[copy_n] = '\0';
    return true;
}

#if defined(__ANDROID__)
struct SyspropCopyCtx {
    char *dst;
    size_t cap;
};

void sysprop_copy_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    (void)name;
    (void)serial;
    auto *ctx = static_cast<SyspropCopyCtx *>(cookie);
    if (!ctx || !ctx->dst || ctx->cap == 0) return;
    snprintf(ctx->dst, ctx->cap, "%s", value ? value : "");
}
#endif

void read_sysprop_str(const char *key, char *dst, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!key || !key[0]) return;
#if defined(__ANDROID__)
    const prop_info *pi = __system_property_find(key);
    if (!pi) return;
    SyspropCopyCtx ctx{dst, cap};
    __system_property_read_callback(pi, sysprop_copy_cb, &ctx);
#else
    (void)key;
#endif
}

/* ============================================================================
 * P0-3: Process-Global Seccomp Syscall Probe (API 28-29 SIGSYS Prevention)
 * ============================================================================ */
pthread_once_t g_seccomp_probe_once = PTHREAD_ONCE_INIT;
int g_statx_allowed = 0;
int g_renameat2_allowed = 0;

void probe_seccomp_syscalls_once(void) {
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? static_cast<size_t>(pg_l) : 4096u;

    hb_statx_t stx_probe;
    memset(&stx_probe, 0, sizeof(stx_probe));
    long stx_ret = 0;
    int stx_sigsys = hb_fork_safe_syscall(
        pg, __NR_statx,
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("/proc/self")),
        static_cast<long>(AT_SYMLINK_NOFOLLOW),
        static_cast<long>(HB_STATX_BASIC_STATS),
        static_cast<long>(reinterpret_cast<uintptr_t>(&stx_probe)),
        0,
        &stx_ret
    );
    g_statx_allowed = (stx_sigsys == 0 && stx_ret != -ENOSYS) ? 1 : 0;

    long ren_ret = 0;
    int ren_sigsys = hb_fork_safe_syscall(
        pg, __NR_renameat2,
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("")),
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("")),
        0, 0,
        &ren_ret
    );
    g_renameat2_allowed = (ren_sigsys == 0 && ren_ret != -ENOSYS) ? 1 : 0;
}

long hb_statx_fallback_fstatat(int dirfd, const char *path, int flags, hb_statx_t *stx) noexcept {
    struct stat st;
    memset(&st, 0, sizeof(st));
    int at_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0;
#ifdef AT_EMPTY_PATH
    if (flags & AT_EMPTY_PATH) at_flags |= AT_EMPTY_PATH;
#endif
    if (fstatat(dirfd, path, &st, at_flags) != 0) {
        return -static_cast<long>(errno ? errno : EIO);
    }
    stx->stx_mask = HB_STATX_BASIC_STATS;
    stx->stx_blksize = static_cast<uint32_t>(st.st_blksize);
    stx->stx_attributes = 0;
    stx->stx_attributes_mask = 0;
    stx->stx_nlink = static_cast<uint32_t>(st.st_nlink);
    stx->stx_uid = static_cast<uint32_t>(st.st_uid);
    stx->stx_gid = static_cast<uint32_t>(st.st_gid);
    stx->stx_mode = static_cast<uint16_t>(st.st_mode);
    stx->stx_ino = static_cast<uint64_t>(st.st_ino);
    stx->stx_size = static_cast<uint64_t>(st.st_size);
    stx->stx_blocks = static_cast<uint64_t>(st.st_blocks);
    stx->stx_atime.tv_sec = static_cast<int64_t>(st.st_atim.tv_sec);
    stx->stx_atime.tv_nsec = static_cast<uint32_t>(st.st_atim.tv_nsec);
    stx->stx_ctime.tv_sec = static_cast<int64_t>(st.st_ctim.tv_sec);
    stx->stx_ctime.tv_nsec = static_cast<uint32_t>(st.st_ctim.tv_nsec);
    stx->stx_mtime.tv_sec = static_cast<int64_t>(st.st_mtim.tv_sec);
    stx->stx_mtime.tv_nsec = static_cast<uint32_t>(st.st_mtim.tv_nsec);
    stx->stx_dev_major = static_cast<uint32_t>(major(st.st_dev));
    stx->stx_dev_minor = static_cast<uint32_t>(minor(st.st_dev));
    stx->stx_rdev_major = static_cast<uint32_t>(major(st.st_rdev));
    stx->stx_rdev_minor = static_cast<uint32_t>(minor(st.st_rdev));
    return 0;
}

/* ============================================================================
 * OEM Structural Overlay Whitelist Helpers
 * ============================================================================ */
int hb_is_ro_oem_prefix(const char *p) noexcept {
    if (!p || !p[0]) return 0;
    /* Normalize relative OEM lowerdir segments (e.g. HyperOS 3 "product/etc/precust_theme"),
     * strictly rejecting any path traversal ("..")! */
    char norm[256];
    const char *s = p;
    if (p[0] != '/') {
        if (strstr(p, "..") != nullptr) return 0;
        snprintf(norm, sizeof(norm), "/%s", p);
        s = norm;
    }
    static constexpr const char *kPrefixes[] = {
        "/system", "/system_ext", "/vendor", "/product", "/odm",
        "/vendor_dlkm", "/system_dlkm", "/my_", "/mnt/vendor/my_",
        "/mnt/vendor/mi_", "/mi_", "/mnt/opex", "/mnt/product",
        "/mnt/vendor/cust", "/mnt/vendor/oem", "/mnt/vendor/preload",
        "/prism", "/optics", "/carrier", "/omr", "/spu",
        "/vgc", "/oem", "/cust", "/hw_product", "/version",
        "/preas", "/preload", "/odm_ext", "/fsg", "/idd", "/xrom"
    };
    for (size_t i = 0; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); i++) {
        size_t len = strlen(kPrefixes[i]);
        if (strncmp(s, kPrefixes[i], len) != 0) continue;
        /* Prefixes ending in '_' match OEM family names; all other partition prefixes require
         * an exact path boundary so /system_ksu cannot bypass! */
        if (kPrefixes[i][len - 1] == '_' || s[len] == '\0' || s[len] == '/') return 1;
    }
    return 0;
}

int hb_path_matches_mp(const char *path, const char *mp) noexcept {
    size_t mplen = strlen(mp);
    if (mplen == 1 && mp[0] == '/') return path[0] == '/';
    if (strncmp(path, mp, mplen) != 0) return 0;
    return (path[mplen] == '\0' || path[mplen] == '/');
}

/* ============================================================================
 * Phase 0a Frozen Process Snapshot Builders
 * ============================================================================ */
void parse_smaps_buffer(hb_proc_snap_t *snap, char *buf, int is_smaps) noexcept {
    snap->vma_cap = 4096;
    snap->vmas = static_cast<hb_vma_t *>(calloc(static_cast<size_t>(snap->vma_cap), sizeof(hb_vma_t)));
    snap->vma_count = 0;
    if (!snap->vmas || !buf) return;

    hb_vma_t *cur = nullptr;
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        /* Detect VMA header line: starts with hex addr and contains '-' and ':' */
        if (isxdigit(static_cast<unsigned char>(line[0])) &&
            strchr(line, '-') != nullptr && strchr(line, ':') != nullptr) {
            /* AUD-14: Always reset cur before parsing / HB_MAX_VMAS / realloc so
             * overflowing VMA #32769+ attribute lines can never clobber VMA #32768! */
            cur = nullptr;
            unsigned long long s = 0, e = 0, off = 0, ino = 0;
            unsigned int dmaj = 0, dmin = 0;
            char perm[8] = "", path[256] = "";
            int m = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %255[^\n]",
                           &s, &e, perm, &off, &dmaj, &dmin, &ino, path);
            if (m >= 7 && e >= s && snap->vma_count < HB_MAX_VMAS) {
                if (snap->vma_count >= snap->vma_cap) {
                    int ncap = snap->vma_cap * 2;
                    if (ncap > HB_MAX_VMAS) ncap = HB_MAX_VMAS;
                    hb_vma_t *nv = static_cast<hb_vma_t *>(
                        realloc(snap->vmas, static_cast<size_t>(ncap) * sizeof(hb_vma_t)));
                    if (!nv) break;
                    snap->vmas = nv;
                    snap->vma_cap = ncap;
                }
                cur = &snap->vmas[snap->vma_count++];
                memset(cur, 0, sizeof(*cur));
                cur->start = static_cast<uintptr_t>(s);
                cur->end = static_cast<uintptr_t>(e);
                cur->offset = static_cast<uint64_t>(off);
                cur->dev_major = dmaj;
                cur->dev_minor = dmin;
                cur->inode = static_cast<uint64_t>(ino);
                cur->r = (perm[0] == 'r') ? 1 : 0;
                cur->w = (perm[1] == 'w') ? 1 : 0;
                cur->x = (perm[2] == 'x') ? 1 : 0;
                cur->p = (perm[3] == 'p') ? 1 : 0;
                cur->s = (perm[3] == 's') ? 1 : 0;
                cur->size_kb = static_cast<long>((e - s) / 1024ULL);
                if (m >= 8) {
                    char *p = path;
                    while (*p == ' ' || *p == '\t') p++;
                    snprintf(cur->path, sizeof(cur->path), "%s", p);
                }
                if (cur->path[0]) {
                    /* P1-10: Include GPU/WebView/AVD/NativeBridge runtimes so B4 won't FP */
                    if (strstr(cur->path, "adreno") || strstr(cur->path, "libGLES_mali") ||
                        strstr(cur->path, "libvulkan_") || strstr(cur->path, "libIMGegl") ||
                        strstr(cur->path, "libxclipse") || strstr(cur->path, "webviewchromium") ||
                        strstr(cur->path, "monochrome") || strstr(cur->path, "trichrome") ||
                        strstr(cur->path, "libxwebcore") || strstr(cur->path, "libflutter") ||
                        strstr(cur->path, "libGLESv2_emulation") ||
                        strstr(cur->path, "libEGL_emulation") ||
                        strstr(cur->path, "angle") || strstr(cur->path, "swiftshader") ||
                        strstr(cur->path, "ndk_translation") || strstr(cur->path, "houdini")) {
                        snap->has_gpu_or_webview = 1;
                    }
                }
            }
        } else if (is_smaps && cur) {
            if (strncmp(line, "Size:", 5) == 0) cur->size_kb = atol(line + 5);
            else if (strncmp(line, "Rss:", 4) == 0) cur->rss_kb = atol(line + 4);
            else if (strncmp(line, "Shared_Dirty:", 13) == 0) cur->shared_dirty_kb = atol(line + 13);
            else if (strncmp(line, "Private_Dirty:", 14) == 0) cur->private_dirty_kb = atol(line + 14);
            else if (strncmp(line, "Anonymous:", 10) == 0) cur->anon_kb = atol(line + 10);
            else if (strncmp(line, "Locked:", 7) == 0) cur->locked_kb = atol(line + 7);
            else if (strncmp(line, "VmFlags:", 8) == 0) {
                char *vf = line + 8;
                char *saveptr = nullptr;
                for (char *t = strtok_r(vf, " \t", &saveptr); t;
                     t = strtok_r(nullptr, " \t", &saveptr)) {
                    if (strcmp(t, "bt") == 0) cur->has_bt = 1;
                    else if (strcmp(t, "mt") == 0) cur->has_mt = 1;
                    else if (strcmp(t, "lo") == 0) cur->has_lo = 1;
                }
            }
        }
        line = nl ? (nl + 1) : nullptr;
    }

    /* Check libc.so BTI baseline */
    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        if (v->x && strstr(v->path, "/libc.so") != nullptr) {
            if (v->has_bt) snap->libc_has_bt = 1;
        }
    }
}

int count_buf_lines(const char *buf, const char *prefix) noexcept {
    if (!buf) return -1;
    int n = 0;
    size_t plen = prefix ? strlen(prefix) : 0;
    const char *p = buf;
    while (*p) {
        if (!prefix || strncmp(p, prefix, plen) == 0) n++;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return n;
}

void load_mounts_snapshot(hb_proc_snap_t *snap) noexcept {
    snap->mnt_count = 0;
    snap->mountinfo_lines = -1;
    snap->mounts_lines = -1;
    snap->mountstats_lines = -1;
    snap->mountstats_errno = 0;

    /* Detect Android AVD / QEMU emulator via system properties */
    char q1[32] = "", q2[32] = "";
    read_sysprop_str("ro.kernel.qemu", q1, sizeof(q1));
    read_sysprop_str("ro.boot.qemu", q2, sizeof(q2));
    if (strcmp(q1, "1") == 0 || strcmp(q2, "1") == 0) {
        snap->is_emulator = 1;
    }

    snap->mnts = static_cast<hb_mnt_t *>(calloc(HB_MAX_MOUNTS, sizeof(hb_mnt_t)));
    if (!snap->mnts) {
        snap->mountinfo_lines = -1;
        return;
    }

    int err = 0;
    {
        ScopedMallocChar mi_buf;
        if (hb_raw_read_file("/proc/self/mountinfo", mi_buf.addr(), nullptr, &err) == 0 && mi_buf) {
            snap->ro_mount_hash = hb_hash_ro_mountinfo_buf(
                mi_buf.get(), &snap->mountinfo_lines, &snap->ro_mount_lines, nullptr);
            char *line = mi_buf.get();
            while (line && *line && snap->mnt_count < HB_MAX_MOUNTS) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';

                hb_mnt_t *m = &snap->mnts[snap->mnt_count];
                memset(m, 0, sizeof(*m));
                if (sscanf(line, "%d %d %u:%u %159s %223s %191s",
                           &m->mnt_id, &m->parent_id, &m->major, &m->minor,
                           m->root, m->mp, m->opts) == 7) {
                    const size_t olen = strlen(m->opts);
                    m->is_ro = (strncmp(m->opts, "ro,", 3) == 0 || strcmp(m->opts, "ro") == 0 ||
                                strstr(m->opts, ",ro,") != nullptr ||
                                (olen >= 3 && strcmp(m->opts + olen - 3, ",ro") == 0)) ? 1 : 0;
                    char *sep = strstr(line, " - ");
                    if (sep) {
                        *sep = '\0';
                        const char *mp_tag = strstr(line, " master:");
                        if (mp_tag != nullptr) {
                            m->has_master = 1;
                            int mid = atoi(mp_tag + 8);
                            if (mid > 0) m->master_id = mid;
                        }
                        const char *sp_tag = strstr(line, " shared:");
                        if (sp_tag != nullptr) {
                            m->has_shared = 1;
                            int sid = atoi(sp_tag + 8);
                            if (sid > 0) m->shared_id = sid;
                        }
                        sscanf(sep + 3, "%39s %159s %1023[^\n]", m->fs_type, m->source, m->super_opts);
                        if (!m->is_ro && (strncmp(m->super_opts, "ro,", 3) == 0 ||
                                          strcmp(m->super_opts, "ro") == 0)) {
                            m->is_ro = 1;
                        }
                        m->is_oem_legit_ovl = hb_is_legit_oem_overlay(m);
                    }
                    snap->mnt_count++;
                }
                line = nl ? (nl + 1) : nullptr;
            }
        }
    }

    {
        ScopedMallocChar m_buf;
        if (hb_raw_read_file("/proc/self/mounts", m_buf.addr(), nullptr, &err) == 0 && m_buf) {
            snap->mounts_lines = count_buf_lines(m_buf.get(), nullptr);
        }
    }

    {
        ScopedMallocChar ms_buf;
        if (hb_raw_read_file("/proc/self/mountstats", ms_buf.addr(), nullptr, &snap->mountstats_errno) == 0 && ms_buf) {
            snap->mountstats_lines = count_buf_lines(ms_buf.get(), "device ");
        }
    }

    struct stat dst;
    if (lstat("/data", &dst) == 0) snap->data_dev = dst.st_dev;

    /* J5: Capture Linux 6.8+ monotonic 64-bit mnt_id_unique for /data (mounted after early RO partitions) */
    hb_statx_t data_stx64;
    if (hb_raw_statx(AT_FDCWD, "/data", AT_SYMLINK_NOFOLLOW, HB_STATX_MNT_ID_UNIQUE, &data_stx64) == 0 &&
        (data_stx64.stx_mask & HB_STATX_MNT_ID_UNIQUE)) {
        snap->data_mnt_id_unique = data_stx64.stx_mnt_id;
    } else {
        char cwd[256] = "";
        if (getcwd(cwd, sizeof(cwd)) != nullptr && strncmp(cwd, "/data/", 6) == 0 &&
            hb_raw_statx(AT_FDCWD, cwd, AT_SYMLINK_NOFOLLOW, HB_STATX_MNT_ID_UNIQUE, &data_stx64) == 0 &&
            (data_stx64.stx_mask & HB_STATX_MNT_ID_UNIQUE)) {
            snap->data_mnt_id_unique = data_stx64.stx_mnt_id;
        }
    }
}

/* P0-1: Decode /proc/self/auxv via uintptr_t pairs using CheckedSpan::read (ARM32/ARM64/x86_64 safe). */
void load_auxv_snapshot(hb_proc_snap_t *snap) noexcept {
    memset(&snap->auxv, 0, sizeof(snap->auxv));
    ScopedMallocChar buf;
    size_t len = 0;
    constexpr size_t kPairBytes = 2u * sizeof(uintptr_t);
    if (hb_raw_read_file("/proc/self/auxv", buf.addr(), &len, nullptr) == 0 && buf && len >= kPairBytes) {
        snap->auxv.auxv_file_ok = 1;
        hb::CheckedSpan span(buf.get(), len);
        for (size_t off = 0; span.in_bounds(off, kPairBytes); off += kPairBytes) {
            uintptr_t k = 0, v = 0;
            if (!span.read<uintptr_t>(off, &k) ||
                !span.read<uintptr_t>(off + sizeof(uintptr_t), &v)) {
                break;
            }
            if (k == 0) break;
            switch (k) {
                case AT_PHDR:         snap->auxv.at_phdr = v; break;
                case AT_PHENT:        snap->auxv.at_phent = v; break;
                case AT_PHNUM:        snap->auxv.at_phnum = v; break;
                case AT_BASE:         snap->auxv.at_base = v; break;
                case AT_ENTRY:        snap->auxv.at_entry = v; break;
                case AT_SYSINFO_EHDR: snap->auxv.at_sysinfo_ehdr = v; break;
                case AT_HWCAP:        snap->auxv.at_hwcap = v; break;
                case AT_HWCAP2:       snap->auxv.at_hwcap2 = v; break;
                default: break;
            }
        }
    }
}

int dl_collect_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *snap = static_cast<hb_proc_snap_t *>(data);
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_memsz == 0) continue;
        if (snap->dl_seg_count >= HB_MAX_DL_SEGS) break;
        if (snap->dl_seg_count >= snap->dl_seg_cap) {
            int ncap = snap->dl_seg_cap ? snap->dl_seg_cap * 2 : 512;
            if (ncap > HB_MAX_DL_SEGS) ncap = HB_MAX_DL_SEGS;
            auto *ns = static_cast<hb_dl_exec_seg_t *>(
                realloc(snap->dl_segs, static_cast<size_t>(ncap) * sizeof(hb_dl_exec_seg_t)));
            if (!ns) break;
            snap->dl_segs = ns;
            snap->dl_seg_cap = ncap;
        }
        hb_dl_exec_seg_t *seg = &snap->dl_segs[snap->dl_seg_count++];
        memset(seg, 0, sizeof(*seg));
        seg->base = static_cast<uintptr_t>(info->dlpi_addr);
        uintptr_t s = static_cast<uintptr_t>(info->dlpi_addr) + static_cast<uintptr_t>(ph->p_vaddr);
        uintptr_t e = s + static_cast<uintptr_t>(ph->p_memsz);
        size_t pg = snap->page_size ? snap->page_size : 4096u;
        seg->start = s & ~(pg - 1u);
        seg->end   = (e + pg - 1u) & ~(pg - 1u);
        snprintf(seg->name, sizeof(seg->name), "%s", info->dlpi_name ? info->dlpi_name : "");
    }
    return 0;
}

void load_fds_snapshot(hb_proc_snap_t *snap) noexcept {
    snap->fds = static_cast<hb_fd_entry_t *>(calloc(HB_MAX_FDS, sizeof(hb_fd_entry_t)));
    snap->fd_count = 0;
    if (!snap->fds) return;

    long dirfd_rc = hb::sys::openat(AT_FDCWD, "/proc/self/fd",
                                    O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dirfd_rc < 0) return;
    hb::ScopedFd dirfd(static_cast<int>(dirfd_rc));

    hb::OwnedArray<uint8_t> dbuf;
    if (!dbuf.alloc_zeroed(8192u)) return;

    for (;;) {
        long nread = hb::sys::getdents64(dirfd.get(), dbuf.data(), dbuf.size());
        if (nread <= 0) break;
        hb::CheckedSpan span(dbuf.data(), static_cast<size_t>(nread));
        size_t pos = 0;
        while (pos < span.size() && snap->fd_count < HB_MAX_FDS) {
            DecodedDirent64 de;
            if (!decode_dirent64(span, pos, &de)) break;
            pos += de.d_reclen;
            if (!isdigit(static_cast<unsigned char>(de.d_name[0]))) continue;
            int fdnum = atoi(de.d_name);
            if (fdnum == dirfd.get()) continue;

            char target[320];
            long rl = hb::sys::readlinkat(dirfd.get(), de.d_name, target, sizeof(target) - 1);
            if (rl <= 0) continue;
            target[rl] = '\0';

            hb_fd_entry_t *fe = &snap->fds[snap->fd_count++];
            memset(fe, 0, sizeof(*fe));
            fe->fd_num = fdnum;
            fe->seals = -1;
            fe->peer_uid = -1;
            fe->peer_pid = -1;
            snprintf(fe->target, sizeof(fe->target), "%s", target);

            if (strncmp(target, "/memfd:", 7) == 0 || strstr(target, "memfd:") != nullptr) {
                long s = hb::sys::raw6(__NR_fcntl, fdnum, F_GET_SEALS);
                if (s >= 0) fe->seals = static_cast<int>(s);
            } else if (strncmp(target, "socket:[", 8) == 0) {
                struct ucred uc = {};
                socklen_t ulen = sizeof(uc);
                if (getsockopt(fdnum, SOL_SOCKET, SO_PEERCRED, &uc, &ulen) == 0 &&
                    ulen == sizeof(uc)) {
                    fe->peer_uid = static_cast<int>(uc.uid);
                    fe->peer_pid = static_cast<int>(uc.pid);
                }
                struct sockaddr_storage ss = {};
                socklen_t slen = sizeof(ss);
                if (getpeername(fdnum, reinterpret_cast<struct sockaddr *>(&ss), &slen) == 0 &&
                    ss.ss_family == AF_UNIX) {
                    const auto *su = reinterpret_cast<const struct sockaddr_un *>(&ss);
                    const size_t slen_u = (slen > 0) ? static_cast<size_t>(slen) : 0u;
                    size_t plen = (slen_u > offsetof(struct sockaddr_un, sun_path))
                                      ? (slen_u - offsetof(struct sockaddr_un, sun_path))
                                      : 0u;
                    if (plen > 0) {
                        if (su->sun_path[0] == '\0' && plen > 1) {
                            size_t c = plen - 1u;
                            if (c >= sizeof(fe->peer_addr) - 2u) c = sizeof(fe->peer_addr) - 2u;
                            fe->peer_addr[0] = '@';
                            memcpy(fe->peer_addr + 1, su->sun_path + 1, c);
                            fe->peer_addr[c + 1] = '\0';
                        } else {
                            size_t c = plen;
                            if (c >= sizeof(fe->peer_addr) - 1u) c = sizeof(fe->peer_addr) - 1u;
                            memcpy(fe->peer_addr, su->sun_path, c);
                            fe->peer_addr[c] = '\0';
                        }
                    }
                }
            }
        }
    }
}

/* ============================================================================
 * Phase 1 Consolidated Bounded Read-Only VFS Walk Helpers
 * ============================================================================ */
int hb_mntid_in_mountinfo(const hb_proc_snap_t *snap, uint32_t mnt_id) noexcept {
    for (int i = 0; i < snap->mnt_count; i++) {
        if (static_cast<uint32_t>(snap->mnts[i].mnt_id) == mnt_id) return 1;
    }
    return 0;
}

unsigned long hb_expected_magic(const char *fs_type) noexcept {
    if (strcmp(fs_type, "erofs") == 0) return EROFS_SUPER_MAGIC_V1;
    if (strcmp(fs_type, "ext4") == 0)  return EXT4_SUPER_MAGIC;
    if (strcmp(fs_type, "f2fs") == 0)  return F2FS_SUPER_MAGIC;
    if (strcmp(fs_type, "tmpfs") == 0) return TMPFS_MAGIC;
    if (strstr(fs_type, "overlay") != nullptr) return OVERLAYFS_SUPER_MAGIC;
    return 0;
}

int hb_check_cursor_sig(uint64_t uoff) noexcept {
    uint16_t hi16  = static_cast<uint16_t>((uoff >> 48) & 0xffffU);
    uint16_t mid16 = static_cast<uint16_t>((uoff >> 32) & 0xffffU);
    if (hi16 == 0x686dU || mid16 == 0x686dU) return 1; /* "hm" hybridmount */
    if (hi16 == 0x6e6dU || mid16 == 0x6e6dU) return 2; /* "nm" NoMount */
    if (uoff >= 0x1000000000000000ULL && uoff < 0x1000000000100000ULL) return 3; /* KASUMI_MAGIC_POS */
    return 0;
}

/* Kasumi API 19 hardcodes synthetic vnode inode numbers sequentially in [0xC0000000, 0xFFFFFF00). */
int hb_is_kasumi_synthetic_ino(uint64_t ino, const struct statfs *sfs) noexcept {
    if (ino < 0xC0000000ULL || ino >= 0xFFFFFF00ULL || !sfs) return 0;
    if (static_cast<unsigned long>(sfs->f_type) == EROFS_SUPER_MAGIC_V1) {
        if (sfs->f_blocks > 0 && sfs->f_bsize >= 4096) {
            uint64_t max_nid_safe = (static_cast<uint64_t>(sfs->f_blocks) *
                                     static_cast<uint64_t>(sfs->f_bsize)) / 16ULL;
            if (max_nid_safe > 0 && ino >= max_nid_safe) return 1;
        }
    } else if (static_cast<unsigned long>(sfs->f_type) == EXT4_SUPER_MAGIC) {
        if (sfs->f_files > 0 && ino > static_cast<uint64_t>(sfs->f_files)) return 1;
    }
    return 0;
}

/* P0-4 / AUD-09: Calibrate Linux 4.19 / <5.3 EROFS backport attribute mask support on libc.so.
 * Decoupled from !snap->has_statx (API 28-29 Seccomp fallback leaves erofs_legacy_attr_mode = 0),
 * and libc.so fs_mask==0 auto-calibration is strictly gated to Linux < 6.x so a Linux 6.x
 * rootkit zeroing statx cannot disarm C1! */
void calibrate_erofs_legacy_attr_mode(hb_proc_snap_t *snap) noexcept {
    snap->erofs_legacy_attr_mode = 0;
    if (!snap->has_statx) return;

    if (snap->kernel_major > 0 &&
        (snap->kernel_major < 5 || (snap->kernel_major == 5 && snap->kernel_minor < 3))) {
        snap->erofs_legacy_attr_mode = 1;
        return;
    }

    if (!(snap->kernel_major > 0 && snap->kernel_major < 6)) {
        return;
    }

    static constexpr const char *kCalPaths[] = {
        "/system/lib64/libc.so",
        "/system/lib/libc.so"
    };
    for (size_t i = 0; i < sizeof(kCalPaths) / sizeof(kCalPaths[0]); i++) {
        const char *p = kCalPaths[i];
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, p);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl) continue;
        if (strcmp(cov->fs_type, "erofs") != 0) continue;

        struct statfs sfs;
        if (statfs(p, &sfs) != 0) continue;
        if (static_cast<unsigned long>(sfs.f_type) != EROFS_SUPER_MAGIC_V1) continue;

        hb_statx_t stx;
        if (hb_raw_statx(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW,
                         HB_STATX_BASIC_STATS | HB_STATX_BTIME, &stx) != 0) {
            continue;
        }
        const uint64_t fs_mask = stx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
        const bool has_btime = (stx.stx_mask & HB_STATX_BTIME) != 0;
        const bool has_enc = (stx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0;
        if (fs_mask == 0 && !has_btime && !has_enc && !hb_is_kasumi_synthetic_ino(stx.stx_ino, &sfs)) {
            snap->erofs_legacy_attr_mode = 1;
            return;
        }
        return;
    }
}

void hb_record_c2_candidate(hb_vfs_walk_t *w, const char *path,
                            uint32_t maj, uint32_t min, uint64_t ino,
                            int is_erofs, int priority) noexcept {
    if (!priority && w->c2_cand_count >= HB_MAX_SAMPLES) return;
    for (int i = 0; i < w->c2_cand_count; i++) {
        if (strcmp(w->c2_candidates[i], path) == 0) return;
    }
    int slot = (w->c2_cand_count < HB_MAX_SAMPLES) ? w->c2_cand_count++ : (HB_MAX_SAMPLES - 1);
    snprintf(w->c2_candidates[slot], sizeof(w->c2_candidates[0]), "%s", path);
    w->c2_cand_major[slot] = maj;
    w->c2_cand_minor[slot] = min;
    w->c2_cand_ino[slot] = ino;
    w->c2_cand_is_erofs[slot] = is_erofs;
}

void hb_walk_ro_dir(
    hb_ctx_t *ctx,
    const hb_mnt_t *part_mnt,
    const char *dir_path,
    int depth,
    int max_depth,
    int *part_scanned,
    int part_limit
) noexcept {
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;

    if (depth > max_depth || *part_scanned >= part_limit) return;

    const hb_mnt_t *dir_cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, dir_path);
    if (!dir_cov) return;

    if (dir_cov != part_mnt) {
        if (dir_cov->is_oem_legit_ovl) return;
        return;
    }

    hb_statx_t dstx;
    if (hb_raw_statx(AT_FDCWD, dir_path, AT_SYMLINK_NOFOLLOW,
                     HB_STATX_BASIC_STATS | HB_STATX_BTIME | HB_STATX_MNT_ID, &dstx) != 0) {
        return;
    }
    if (!S_ISDIR(dstx.stx_mode)) return;

    struct statfs dsfs;
    if (statfs(dir_path, &dsfs) != 0) return;

    if (depth == 0 && w->c4_pair_count < HB_MAX_SAMPLES) {
        int idx = w->c4_pair_count++;
        snprintf(w->c4_parents[idx], sizeof(w->c4_parents[0]), "%s", part_mnt->mp);
        snprintf(w->c4_children[idx], sizeof(w->c4_children[0]), "%s", dir_path);
    }

    w->total_dirs++;

    const unsigned long exp_magic = hb_expected_magic(part_mnt->fs_type);
    const int dir_is_erofs = (static_cast<unsigned long>(dsfs.f_type) == EROFS_SUPER_MAGIC_V1 &&
                              exp_magic == EROFS_SUPER_MAGIC_V1) ? 1 : 0;

    if (exp_magic != 0 && static_cast<unsigned long>(dsfs.f_type) != exp_magic) {
        w->c5_hidden_dev_hits++;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: f_type=0x%lx != decl=%s(0x%lx) dev=%u:%u",
                     dir_path, static_cast<unsigned long>(dsfs.f_type), part_mnt->fs_type, exp_magic,
                     dstx.stx_dev_major, dstx.stx_dev_minor);
        }
    }
    const int is_soter_parent_dir = (strcmp(dir_path, "/system_ext/app") == 0 ||
                                     strcmp(dir_path, "/system/app") == 0 ||
                                     strcmp(dir_path, "/product/app") == 0 ||
                                     strcmp(dir_path, "/vendor/app") == 0) ? 1 : 0;
    const int is_soter_dir = (is_soter_parent_dir || strstr(dir_path, "/SoterService") != nullptr) ? 1 : 0;

    if ((dstx.stx_mask & HB_STATX_MNT_ID) &&
        static_cast<uint32_t>(dstx.stx_mnt_id) != static_cast<uint32_t>(part_mnt->mnt_id)) {
        if (!hb_mntid_in_mountinfo(snap, static_cast<uint32_t>(dstx.stx_mnt_id))) {
            w->c5_ghost_mntid_hits++;
        } else {
            w->c5_hidden_dev_hits++;
        }
        if (is_soter_dir) w->c3_soter_app_dir_anom = 1;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: stx_mnt_id=%llu != part_mnt_id=%d",
                     dir_path, static_cast<unsigned long long>(dstx.stx_mnt_id), part_mnt->mnt_id);
        }
    }
    if ((dstx.stx_attributes & HB_STATX_ATTR_MOUNT_ROOT) && strcmp(dir_path, part_mnt->mp) != 0) {
        w->c5_hidden_mnt_root_hits++;
        if (is_soter_dir) w->c3_soter_app_dir_anom = 1;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: hidden STATX_ATTR_MOUNT_ROOT set (decl part=%s)", dir_path, part_mnt->mp);
        }
    }

    /* Check 64-bit STATX_MNT_ID_UNIQUE on directory (+ J5 late-load time-arrow check) */
    hb_statx_t dstx64;
    uint64_t dir_uniq_id = 0;
    const int is_core_first_stage_part = (strcmp(part_mnt->mp, "/system") == 0 ||
                                          strcmp(part_mnt->mp, "/vendor") == 0 ||
                                          strcmp(part_mnt->mp, "/product") == 0 ||
                                          strcmp(part_mnt->mp, "/system_ext") == 0 ||
                                          strcmp(part_mnt->mp, "/odm") == 0) ? 1 : 0;
    if (hb_raw_statx(AT_FDCWD, dir_path, AT_SYMLINK_NOFOLLOW, HB_STATX_MNT_ID_UNIQUE, &dstx64) == 0 &&
        (dstx64.stx_mask & HB_STATX_MNT_ID_UNIQUE)) {
        w->c5_statx_unique_supported = 1;
        dir_uniq_id = dstx64.stx_mnt_id;
        if (is_core_first_stage_part && snap->data_mnt_id_unique > 0 &&
            dir_uniq_id > snap->data_mnt_id_unique &&
            strcmp(dir_path, "/vendor/firmware_mnt") != 0) {
            w->c5_late_mount_inv_hits++;
            if (w->c5_first_ev[0] == '\0') {
                snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                         "dir %s: late-mount mnt_id_unique=%llu > /data=%llu",
                         dir_path, static_cast<unsigned long long>(dir_uniq_id),
                         static_cast<unsigned long long>(snap->data_mnt_id_unique));
            }
        }
    }

    char dir_ctx[96] = "";
    long dcl = hb::sys::raw6(__NR_lgetxattr,
                             static_cast<long>(reinterpret_cast<uintptr_t>(dir_path)),
                             static_cast<long>(reinterpret_cast<uintptr_t>("security.selinux")),
                             static_cast<long>(reinterpret_cast<uintptr_t>(dir_ctx)),
                             static_cast<long>(sizeof(dir_ctx) - 1), 0, 0);
    if (dcl > 0) dir_ctx[dcl] = '\0';

    long dirfd_rc = hb::sys::openat(AT_FDCWD, dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dirfd_rc < 0) return;
    hb::ScopedFd dirfd(static_cast<int>(dirfd_rc));

    /* Stack-safe heap-backed buffers (avoids ~20.5KB/frame stack growth across recursion) */
    hb::OwnedArray<HbSubdirPath> subdirs;
    hb::OwnedArray<uint8_t> dbuf;
    if (!dbuf.alloc_zeroed(8192u)) return;

    int total_entries = 0;
    int visible_dt_dirs = 0;
    int dirent_eof_clean = 0;
    char prev_name[256] = "";

    /* V1: EROFS dirent byte accounting across complete getdents64 stream (O(1) memory) */
    const uint64_t erofs_bsz = (dsfs.f_bsize > 0) ? static_cast<uint64_t>(dsfs.f_bsize) : 4096ULL;
    uint64_t erofs_prev_pos = 0;
    uint64_t erofs_prev_doff = 0;
    uint64_t erofs_active_blk = 0;
    uint64_t erofs_last_blk_bytes = 0;
    uint64_t erofs_blk_ent_cnt = 0;
    int erofs_dialect = 0; /* 0=undetermined, 1=per_entry_12 (Linux 6.0+), 2=block_base_legacy (pre-6.0) */
    int erofs_i2_gaps = 0;
    int erofs_i2_bhead = 0;
    uint64_t dir_sample_doff[4] = {0, 0, 0, 0};
    int dir_sample_doff_cnt = 0;
    char erofs_gap_ev[160] = "";

    uint32_t seen_mnts[8];
    int seen_mnt_cnt = 0;
    if (dstx.stx_mask & HB_STATX_MNT_ID) {
        seen_mnts[seen_mnt_cnt++] = static_cast<uint32_t>(dstx.stx_mnt_id);
    }

    for (;;) {
        long nread = hb::sys::getdents64(dirfd.get(), dbuf.data(), dbuf.size());
        if (nread == 0) {
            dirent_eof_clean = 1;
            break;
        }
        if (nread < 0) break;

        hb::CheckedSpan dspan(dbuf.data(), static_cast<size_t>(nread));
        size_t pos = 0;
        int in_batch_idx = 0;
        while (pos < dspan.size()) {
            DecodedDirent64 de;
            if (!decode_dirent64(dspan, pos, &de)) break;
            pos += de.d_reclen;

            const int ent_idx = total_entries++;
            const int batch_idx = in_batch_idx++;

            if (dir_is_erofs) {
                const uint64_t cur_pos = (ent_idx == 0) ? 0ULL : erofs_prev_doff;
                const uint64_t cur_doff = static_cast<uint64_t>(de.d_off);
                if (dir_sample_doff_cnt < 4) {
                    dir_sample_doff[dir_sample_doff_cnt++] = cur_doff;
                }
                /* P1-14: Never skip V1 accounting on 0x7fffffffffffffff/0xffffffffffffffff;
                 * pure EROFS never emits synthetic LLONG_MAX EOF sentinels. */
                if (ent_idx > 0) {
                    const uint64_t pb = erofs_prev_pos / erofs_bsz;
                    const uint64_t cb = cur_pos / erofs_bsz;
                    /* Determine EROFS d_off dialect on entry 1 (immediately after '.'):
                     * - Linux 6.0+ (commit ecce9212d0fd, and backported GKI 5.10/5.15): d_off('.') == 12
                     * - Pre-6.0 legacy EROFS (4.19 backports, 5.4, unpatched 5.10/5.15): d_off('.') == 0 */
                    if (ent_idx == 1 && erofs_dialect == 0 && cb == pb) {
                        if (cur_pos == 12ULL) {
                            erofs_dialect = 1;
                        } else if (cur_pos == 0ULL) {
                            erofs_dialect = 2;
                        } else {
                            erofs_dialect = 1;
                        }
                    }
                    if (cur_pos < erofs_prev_pos) {
                        erofs_i2_gaps++;
                        if (erofs_gap_ev[0] == '\0') {
                            snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                     "back_pos=%llu<%llu before '%s'",
                                     static_cast<unsigned long long>(cur_pos),
                                     static_cast<unsigned long long>(erofs_prev_pos), de.d_name);
                        }
                    } else if (cb == pb) {
                        const uint64_t step = cur_pos - erofs_prev_pos;
                        if (erofs_dialect == 2) {
                            /* Legacy block-granularity EROFS:
                             * - Same getdents64 batch: ctx->pos stays at batch start (step == 0).
                             * - Across buffer-full refill (batch_idx == 0): ctx->pos == cb*bsz + cnt*12. */
                            const uint64_t expected_refill = cb * erofs_bsz + erofs_blk_ent_cnt * 12ULL;
                            const bool ok_legacy = (step == 0ULL) ||
                                                   (batch_idx == 0 && cur_pos == expected_refill);
                            if (!ok_legacy) {
                                erofs_i2_gaps++;
                                if (erofs_gap_ev[0] == '\0') {
                                    snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                             "legacy_step=%llu(bidx=%d,pos=%llu,exp=%llu) before '%s'",
                                             static_cast<unsigned long long>(step), batch_idx,
                                             static_cast<unsigned long long>(cur_pos),
                                             static_cast<unsigned long long>(expected_refill), de.d_name);
                                }
                            }
                        } else if (step != 12ULL) {
                            erofs_i2_gaps++;
                            if (erofs_gap_ev[0] == '\0') {
                                snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                         "step=%llu before '%s'",
                                         static_cast<unsigned long long>(step), de.d_name);
                            }
                        }
                    } else {
                        if ((cur_pos % erofs_bsz) != 0ULL) {
                            erofs_i2_bhead++;
                            if (erofs_gap_ev[0] == '\0') {
                                snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                         "blk_head_off=%llu before '%s'",
                                         static_cast<unsigned long long>(cur_pos % erofs_bsz), de.d_name);
                            }
                        } else if (cb != pb + 1ULL) {
                            erofs_i2_gaps++;
                            if (erofs_gap_ev[0] == '\0') {
                                snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                         "blk_skip=%llu->%llu before '%s'",
                                         static_cast<unsigned long long>(pb),
                                         static_cast<unsigned long long>(cb), de.d_name);
                            }
                        }
                    }
                }
                const uint64_t cur_blk = cur_pos / erofs_bsz;
                if (ent_idx == 0 || cur_blk != erofs_active_blk) {
                    erofs_active_blk = cur_blk;
                    erofs_last_blk_bytes = 0;
                    erofs_blk_ent_cnt = 0;
                }
                erofs_last_blk_bytes += 12ULL + static_cast<uint64_t>(strlen(de.d_name));
                erofs_blk_ent_cnt++;
                erofs_prev_pos = cur_pos;
                erofs_prev_doff = cur_doff;
            }

            const bool is_dot = (de.d_name[0] == '.' &&
                                 (de.d_name[1] == '\0' || (de.d_name[1] == '.' && de.d_name[2] == '\0')));

            /* C3: EROFS-strict getdents64 invariants (P1-14: flag 0x7fffffffffffffff/0xffffffffffffffff!) */
            if (dir_is_erofs) {
                const uint64_t uoff = static_cast<uint64_t>(de.d_off);
                if (uoff == 0x7fffffffffffffffULL || uoff == 0xffffffffffffffffULL) {
                    w->c3_doff_oob_hits++;
                    if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                    if (w->c3_first_ev[0] == '\0') {
                        snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                 "%s/%s: EROFS illegal EOF sentinel d_off=0x%llx (dir_sz=%llu)",
                                 dir_path, de.d_name,
                                 static_cast<unsigned long long>(uoff),
                                 static_cast<unsigned long long>(dstx.stx_size));
                    }
                } else if (!is_dot) {
                    const int csig = hb_check_cursor_sig(uoff);
                    const uint64_t max_erofs_off = ((dstx.stx_size + 4095ULL) & ~4095ULL) + 65536ULL;
                    if (csig != 0) {
                        w->c3_cursor_sig_hits++;
                        if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                        if (w->c3_first_ev[0] == '\0') {
                            const char *sig_nm = (csig == 1) ? "0x686D(hm)" :
                                                 (csig == 2) ? "0x6E6D(nm)" : "0x1000..00(ksm)";
                            snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                     "%s/%s: VFS cursor sig %s in d_off=0x%llx (dir_sz=%llu)",
                                     dir_path, de.d_name, sig_nm,
                                     static_cast<unsigned long long>(uoff),
                                     static_cast<unsigned long long>(dstx.stx_size));
                        }
                    } else if ((uoff >> 32) != 0 || uoff > max_erofs_off) {
                        w->c3_doff_oob_hits++;
                        if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                        if (w->c3_first_ev[0] == '\0') {
                            snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                     "%s/%s: EROFS d_off=0x%llx > dir_sz=%llu",
                                     dir_path, de.d_name, static_cast<unsigned long long>(uoff),
                                     static_cast<unsigned long long>(dstx.stx_size));
                        }
                    }
                }
                if (!is_dot) {
                    if (prev_name[0] != '\0' && strcmp(prev_name, de.d_name) >= 0) {
                        w->c3_lex_order_hits++;
                        if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                        if (w->c3_first_ev[0] == '\0') {
                            snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                     "%s: EROFS ASCII lex order break ('%s' >= '%s')",
                                     dir_path, prev_name, de.d_name);
                        }
                    }
                    snprintf(prev_name, sizeof(prev_name), "%s", de.d_name);
                }
            }

            if (is_dot) continue;

            char full[384];
            const int full_n = snprintf(full, sizeof(full), "%s/%s", dir_path, de.d_name);
            const bool full_truncated = (full_n < 0 || static_cast<size_t>(full_n) >= sizeof(full));

            const hb_mnt_t *cov = full_truncated
                                      ? part_mnt
                                      : hb_find_covering_mount(snap->mnts, snap->mnt_count, full);
            const bool is_declared_child_mnt = (cov && cov != part_mnt);

            if (de.d_type == DT_DIR) {
                visible_dt_dirs++;
            } else if (de.d_type == DT_UNKNOWN) {
                hb_statx_t tstx;
                if (hb_raw_statx(dirfd.get(), de.d_name, AT_SYMLINK_NOFOLLOW,
                                 HB_STATX_BASIC_STATS, &tstx) == 0 &&
                    S_ISDIR(tstx.stx_mode)) {
                    visible_dt_dirs++;
                }
            }

            if (is_declared_child_mnt) continue;
            if (*part_scanned >= part_limit) continue;

            hb_statx_t fstx;
            const long stx_rc = hb_raw_statx(dirfd.get(), de.d_name, AT_SYMLINK_NOFOLLOW,
                                             HB_STATX_BASIC_STATS | HB_STATX_BTIME | HB_STATX_MNT_ID, &fstx);
            if (stx_rc != 0) {
                if (dir_is_erofs && stx_rc == -ENOENT) {
                    w->c3_dirent_enoent_hits++;
                    if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                    if (w->c3_first_ev[0] == '\0') {
                        snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                 "%s: getdents64 listed entry yet statx(NOFOLLOW) returned -ENOENT on RO EROFS",
                                 full);
                    }
                }
                continue;
            }

            if ((fstx.stx_mask & HB_STATX_MNT_ID) && seen_mnt_cnt < 8) {
                uint32_t mid = static_cast<uint32_t>(fstx.stx_mnt_id);
                bool exists = false;
                for (int k = 0; k < seen_mnt_cnt; k++) {
                    if (seen_mnts[k] == mid) { exists = true; break; }
                }
                if (!exists) seen_mnts[seen_mnt_cnt++] = mid;
            }

            const bool entry_is_soter = (is_soter_dir || strstr(full, "/SoterService") != nullptr);
            if ((fstx.stx_mask & HB_STATX_MNT_ID) &&
                static_cast<uint32_t>(fstx.stx_mnt_id) != static_cast<uint32_t>(part_mnt->mnt_id)) {
                if (!hb_mntid_in_mountinfo(snap, static_cast<uint32_t>(fstx.stx_mnt_id))) {
                    w->c5_ghost_mntid_hits++;
                } else {
                    w->c5_hidden_dev_hits++;
                }
                if (entry_is_soter) w->c3_soter_app_dir_anom = 1;
                if (w->c5_first_ev[0] == '\0') {
                    snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                             "%s: stx_mnt_id=%llu != dir_mnt_id=%d",
                             full, static_cast<unsigned long long>(fstx.stx_mnt_id), part_mnt->mnt_id);
                }
            }
            if (fstx.stx_attributes & HB_STATX_ATTR_MOUNT_ROOT) {
                w->c5_hidden_mnt_root_hits++;
                if (entry_is_soter) w->c3_soter_app_dir_anom = 1;
                if (w->c5_first_ev[0] == '\0') {
                    snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                             "%s: unexpected STATX_ATTR_MOUNT_ROOT (not in mountinfo)", full);
                }
            }
            if (dir_uniq_id != 0 && (*part_scanned < 48 || S_ISDIR(fstx.stx_mode))) {
                hb_statx_t fstx64;
                if (hb_raw_statx(dirfd.get(), de.d_name, AT_SYMLINK_NOFOLLOW,
                                 HB_STATX_MNT_ID_UNIQUE, &fstx64) == 0 &&
                    (fstx64.stx_mask & HB_STATX_MNT_ID_UNIQUE) &&
                    fstx64.stx_mnt_id != dir_uniq_id) {
                    w->c5_mntid_32_64_split_hits++;
                    if (w->c5_first_ev[0] == '\0') {
                        snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                                 "%s: mnt_id_unique=%llu != dir_unique=%llu",
                                 full, static_cast<unsigned long long>(fstx64.stx_mnt_id),
                                 static_cast<unsigned long long>(dir_uniq_id));
                    }
                }
            }

            if (S_ISLNK(fstx.stx_mode)) {
                if (fstx.stx_dev_major == 0 && dstx.stx_dev_major != 0) {
                    w->c4_tmpfs_skeleton_hits++;
                    if (w->c4_skel_ev[0] == '\0') {
                        snprintf(w->c4_skel_ev, sizeof(w->c4_skel_ev),
                                 "symlink %s: anon dev=0:%u blk=%llu under block dev=%u:%u",
                                 full, fstx.stx_dev_minor,
                                 static_cast<unsigned long long>(fstx.stx_blocks),
                                 dstx.stx_dev_major, dstx.stx_dev_minor);
                    }
                }
                continue;
            }

            if (S_ISDIR(fstx.stx_mode)) {
                const int dir_ksm_ino = hb_is_kasumi_synthetic_ino(fstx.stx_ino, &dsfs);
                if (dir_ksm_ino) {
                    w->c1_kasumi_ino_hits++;
                    if (w->c1_first_ev[0] == '\0') {
                        snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                                 "dir %s: Kasumi synthetic ino=0x%llx (> FS physical bound)",
                                 full, static_cast<unsigned long long>(fstx.stx_ino));
                    }
                }
                if (dir_is_erofs && !full_truncated) {
                    const uint64_t dfsm = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
                    if (dir_ksm_ino || !snap->has_statx || snap->erofs_legacy_attr_mode || dfsm == 0 ||
                        (fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0) {
                        char xlbuf[256], sxbuf[96];
                        long xlr = hb::sys::raw6(
                            __NR_llistxattr,
                            static_cast<long>(reinterpret_cast<uintptr_t>(full)),
                            static_cast<long>(reinterpret_cast<uintptr_t>(xlbuf)),
                            static_cast<long>(sizeof(xlbuf)), 0, 0, 0);
                        long sxr = hb::sys::raw6(
                            __NR_lgetxattr,
                            static_cast<long>(reinterpret_cast<uintptr_t>(full)),
                            static_cast<long>(reinterpret_cast<uintptr_t>("security.selinux")),
                            static_cast<long>(reinterpret_cast<uintptr_t>(sxbuf)),
                            static_cast<long>(sizeof(sxbuf) - 1), 0, 0);
                        if (xlr == 0 && sxr > 0) {
                            w->c1_vdir_xattr_hits++;
                            if (w->c1_first_ev[0] == '\0') {
                                sxbuf[sxr] = '\0';
                                snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                                         "vdir %s: listxattr==0 yet security.selinux='%s' (ino=0x%llx mask=0x%llx)",
                                         full, sxbuf, static_cast<unsigned long long>(fstx.stx_ino),
                                         static_cast<unsigned long long>(dfsm));
                            }
                        }
                    }
                }
                if (depth < max_depth && !full_truncated && subdirs.size() < 32u) {
                    HbSubdirPath sp{};
                    int spn = snprintf(sp.path, sizeof(sp.path), "%s", full);
                    if (spn > 0 && static_cast<size_t>(spn) < sizeof(sp.path)) {
                        (void)subdirs.push_back(sp);
                    }
                }
                continue;
            }

            if (!S_ISREG(fstx.stx_mode)) continue;

            (*part_scanned)++;
            w->total_files++;
            if (dir_is_erofs) w->erofs_files++;
            else w->ext4_files++;

            const bool dev_diff = (fstx.stx_dev_major != dstx.stx_dev_major ||
                                   fstx.stx_dev_minor != dstx.stx_dev_minor);
            struct statfs fsfs;
            const bool has_sfs = (!full_truncated && statfs(full, &fsfs) == 0);
            const bool magic_diff = (has_sfs && exp_magic != 0 &&
                                     static_cast<unsigned long>(fsfs.f_type) != exp_magic);
            const bool rw_diff = (has_sfs && part_mnt->is_ro && !(fsfs.f_flags & ST_RDONLY));

            if (dev_diff || magic_diff || rw_diff) {
                w->c5_hidden_dev_hits++;
                if (w->c5_first_ev[0] == '\0') {
                    snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                             "%s: dev=%u:%u(dir=%u:%u) magic=0x%lx(decl=%s) ro=%d",
                             full, fstx.stx_dev_major, fstx.stx_dev_minor,
                             dstx.stx_dev_major, dstx.stx_dev_minor,
                             has_sfs ? static_cast<unsigned long>(fsfs.f_type) : 0UL,
                             part_mnt->fs_type,
                             has_sfs ? ((fsfs.f_flags & ST_RDONLY) ? 1 : 0) : -1);
                }
                if (!full_truncated) {
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, dir_is_erofs, 1);
                }
                continue;
            }

            if (dir_is_erofs && de.d_ino != 0 && de.d_ino != fstx.stx_ino) {
                w->c3_dino_mismatch_hits++;
                if (w->c3_first_ev[0] == '\0') {
                    snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                             "%s: getdents64 d_ino=%llu != statx stx_ino=%llu",
                             full, static_cast<unsigned long long>(de.d_ino),
                             static_cast<unsigned long long>(fstx.stx_ino));
                }
                if (!full_truncated) {
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, dir_is_erofs, 1);
                }
            }

            /* C3 + C7: O_PATH d_path leak + /proc/self/fdinfo/<pfd> <-> statx <-> fstatfs(f_fsid) */
            if (*part_scanned <= 120) {
                long pfd_rc = hb::sys::openat(dirfd.get(), de.d_name,
                                              O_PATH | O_NOFOLLOW | O_CLOEXEC, 0);
                if (pfd_rc >= 0) {
                    hb::ScopedFd pfd(static_cast<int>(pfd_rc));
                    char fdlink[64], resolved[384];
                    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", pfd.get());
                    long rl = hb::sys::readlinkat(AT_FDCWD, fdlink, resolved, sizeof(resolved) - 1);
                    if (rl > 0) {
                        resolved[rl] = '\0';
                        if (!full_truncated && strcmp(resolved, full) != 0) {
                            w->c3_dpath_leak_hits++;
                            if (w->c3_first_ev[0] == '\0') {
                                snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                         "%s -> O_PATH d_path=%s", full, resolved);
                            }
                        }
                    }

                    char fdi_path[64], fdi_buf[512];
                    snprintf(fdi_path, sizeof(fdi_path), "/proc/self/fdinfo/%d", pfd.get());
                    long ifd_rc = hb::sys::openat(AT_FDCWD, fdi_path, O_RDONLY | O_CLOEXEC, 0);
                    if (ifd_rc >= 0) {
                        long nr = 0;
                        {
                            hb::ScopedFd ifd(static_cast<int>(ifd_rc));
                            nr = hb::sys::read(ifd.get(), fdi_buf, sizeof(fdi_buf) - 1);
                        }
                        if (nr > 0) {
                            fdi_buf[nr] = '\0';
                            bool has_fd_mnt = false, has_fd_ino = false;
                            unsigned long long fd_mnt = 0, fd_ino = 0;
                            char *fl = fdi_buf;
                            while (fl && *fl) {
                                char *fnl = strchr(fl, '\n');
                                if (fnl) *fnl = '\0';
                                if (strncmp(fl, "mnt_id:", 7) == 0) {
                                    fd_mnt = strtoull(fl + 7, nullptr, 10);
                                    has_fd_mnt = true;
                                } else if (strncmp(fl, "ino:", 4) == 0) {
                                    fd_ino = strtoull(fl + 4, nullptr, 10);
                                    has_fd_ino = true;
                                }
                                fl = fnl ? (fnl + 1) : nullptr;
                            }
                            if (has_fd_mnt || has_fd_ino) {
                                w->c7_files_checked++;
                                if (has_fd_mnt && (fstx.stx_mask & HB_STATX_MNT_ID) &&
                                    (static_cast<uint32_t>(fd_mnt) != static_cast<uint32_t>(fstx.stx_mnt_id) ||
                                     static_cast<uint32_t>(fd_mnt) != static_cast<uint32_t>(part_mnt->mnt_id))) {
                                    w->c7_mntid_mismatch_hits++;
                                    if (w->c7_first_ev[0] == '\0') {
                                        snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                 "%s: fdinfo mnt_id=%llu != statx=%llu / part=%d",
                                                 full, fd_mnt,
                                                 static_cast<unsigned long long>(fstx.stx_mnt_id),
                                                 part_mnt->mnt_id);
                                    }
                                }
                                if (has_fd_ino && fstx.stx_ino != 0 &&
                                    static_cast<uint64_t>(fd_ino) != fstx.stx_ino) {
                                    w->c7_ino_mismatch_hits++;
                                    if (w->c7_first_ev[0] == '\0') {
                                        snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                 "%s: fdinfo ino=%llu != statx stx_ino=%llu",
                                                 full, fd_ino,
                                                 static_cast<unsigned long long>(fstx.stx_ino));
                                    }
                                }
                                struct statfs p_sfs;
                                if (statfs(fdlink, &p_sfs) == 0) {
                                    if (p_sfs.f_type != dsfs.f_type ||
                                        memcmp(&p_sfs.f_fsid, &dsfs.f_fsid, sizeof(dsfs.f_fsid)) != 0) {
                                        w->c7_fsid_mismatch_hits++;
                                        if (w->c7_first_ev[0] == '\0') {
                                            snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                     "%s: statfs(O_PATH fd) type=0x%lx/fsid != dir type=0x%lx",
                                                     full, static_cast<unsigned long>(p_sfs.f_type),
                                                     static_cast<unsigned long>(dsfs.f_type));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            /* KSM-T2: Kasumi synthetic inode [0xC0000000, 0xFFFFFF00) physical bound check */
            if (hb_is_kasumi_synthetic_ino(fstx.stx_ino, &dsfs)) {
                w->c1_kasumi_ino_hits++;
                if (w->c1_first_ev[0] == '\0') {
                    snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                             "%s: Kasumi synthetic ino=0x%llx (> FS physical bound, f_type=0x%lx)",
                             full, static_cast<unsigned long long>(fstx.stx_ino),
                             static_cast<unsigned long>(dsfs.f_type));
                    snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                }
                if (!full_truncated) {
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, dir_is_erofs, 1);
                }
            }

            /* C1: Strict EROFS statx driver metadata invariants (P0-4/AUD-09: API<30, 4.19/<5.3 & VERITY-safe!) */
            if (dir_is_erofs) {
                const uint64_t fs_mask = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
                int attr_mask_bad = 0;
                int no_immut = 0;
                if (snap->has_statx && !snap->erofs_legacy_attr_mode) {
                    attr_mask_bad = (((fs_mask & kErofsReqMask) != kErofsReqMask) ||
                                     ((fstx.stx_attributes_mask & kErofsForbidMask) != 0)) ? 1 : 0;
                    no_immut = ((fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0) ? 1 : 0;
                }
                const int has_btime = ((fstx.stx_mask & HB_STATX_BTIME) != 0) ? 1 : 0;
                const int has_enc = ((fstx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0) ? 1 : 0;

                if (attr_mask_bad) w->c1_attr_mask_hits++;
                if (no_immut) w->c1_no_immutable_hits++;
                if (has_btime || has_enc) w->c1_btime_hits++;

                int ctime_live = 0;
                if (dstx.stx_ctime.tv_nsec == 0 && fstx.stx_ctime.tv_nsec != 0) {
                    const int64_t dt_c = fstx.stx_ctime.tv_sec - dstx.stx_ctime.tv_sec;
                    if (dt_c > 86400LL) {
                        ctime_live = 1;
                        w->c1_ctime_live_hits++;
                    }
                }

                int legacy_hit = 0;
                char fctx[96] = "";
                if (!full_truncated && dstx.stx_mtime.tv_nsec == 0 && fstx.stx_mtime.tv_nsec != 0) {
                    const int64_t dt_m = fstx.stx_mtime.tv_sec - dstx.stx_mtime.tv_sec;
                    if (dt_m > 86400LL || dt_m < -86400LL) {
                        long fcl = hb::sys::raw6(
                            __NR_lgetxattr,
                            static_cast<long>(reinterpret_cast<uintptr_t>(full)),
                            static_cast<long>(reinterpret_cast<uintptr_t>("security.selinux")),
                            static_cast<long>(reinterpret_cast<uintptr_t>(fctx)),
                            static_cast<long>(sizeof(fctx) - 1), 0, 0);
                        if (fcl > 0) fctx[fcl] = '\0';
                        if (fctx[0] && dir_ctx[0] && strcmp(fctx, dir_ctx) != 0) {
                            legacy_hit = 1;
                            w->c1_legacy_erofs_hits++;
                        }
                    }
                }

                if (attr_mask_bad || no_immut || has_btime || has_enc || ctime_live || legacy_hit) {
                    if (w->c1_first_ev[0] == '\0') {
                        snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                                 "%s: attr=0x%llx mask=0x%llx(fs=0x%llx) btime=%d ctime_ns=%u ino=%llu ctx=%s",
                                 full, static_cast<unsigned long long>(fstx.stx_attributes),
                                 static_cast<unsigned long long>(fstx.stx_attributes_mask),
                                 static_cast<unsigned long long>(fs_mask), has_btime,
                                 fstx.stx_ctime.tv_nsec,
                                 static_cast<unsigned long long>(fstx.stx_ino),
                                 fctx[0] ? fctx : "?");
                        snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                    }
                    if (!full_truncated) {
                        hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                               fstx.stx_ino, 1, 1);
                    }
                } else if (!full_truncated && fstx.stx_size >= 64 &&
                           w->c2_cand_count < 8 && (*part_scanned % 25 == 1)) {
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, 1, 0);
                }
            } else if (!full_truncated && fstx.stx_size >= 64 &&
                       w->c2_cand_count < 8 && (*part_scanned % 25 == 1)) {
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                       fstx.stx_ino, 0, 0);
            }
        }
    }

    /* Release directory FD and read buffer BEFORE recursing into subdirectories */
    dirfd.reset();
    dbuf.reset();

    if (seen_mnt_cnt >= 2) {
        w->c5_starburst_dir_hits++;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: mnt_id starburst (%d distinct mnt_ids inside single RO dir)",
                     dir_path, seen_mnt_cnt);
        }
    }

    if (static_cast<unsigned long>(dsfs.f_type) == TMPFS_MAGIC &&
        dstx.stx_dev_major == 0 && dstx.stx_blocks == 0) {
        const uint64_t expected_bogo = static_cast<uint64_t>(total_entries) * 20ULL;
        w->c4_tmpfs_skeleton_hits++;
        if (w->c4_skel_ev[0] == '\0') {
            snprintf(w->c4_skel_ev, sizeof(w->c4_skel_ev),
                     "tmpfs skeleton dir %s: st_blocks=0 st_size=%llu (bogo_est=%llu entries=%d)",
                     dir_path, static_cast<unsigned long long>(dstx.stx_size),
                     static_cast<unsigned long long>(expected_bogo), total_entries);
        }
    }

    /* C3: RO EROFS & EXT4 directory st_nlink == 2 + visible_DT_DIR & EROFS V1 byte accounting (I1/I2/I3) */
    const int dir_is_ext4 = (static_cast<unsigned long>(dsfs.f_type) == EXT4_SUPER_MAGIC &&
                             exp_magic == EXT4_SUPER_MAGIC) ? 1 : 0;
    if ((dir_is_erofs || (dir_is_ext4 && dstx.stx_nlink >= 2)) && dirent_eof_clean) {
        const uint32_t expected_nlink = static_cast<uint32_t>(2 + visible_dt_dirs);
        if (dstx.stx_nlink != expected_nlink) {
            w->c3_nlink_mismatch_hits++;
            if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
            if (w->c3_first_ev[0] == '\0') {
                snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                         "dir %s: %s st_nlink=%u != 2+subdirs(%u)",
                         dir_path, dir_is_erofs ? "EROFS" : "EXT4", dstx.stx_nlink, expected_nlink);
            }
        }
        /* V1 EROFS dirent byte accounting (P1-14: no erofs_special_eof bypass!) */
        if (dir_is_erofs && total_entries > 0 && dstx.stx_size > 0) {
            if (dir_sample_doff_cnt > w->c3_sample_doff_cnt) {
                for (int si = 0; si < dir_sample_doff_cnt && si < 4; si++) {
                    w->c3_sample_doff[si] = dir_sample_doff[si];
                }
                w->c3_sample_doff_cnt = dir_sample_doff_cnt;
            }
            if (total_entries >= 2) {
                if (erofs_dialect == 1) {
                    w->c3_erofs_modern_dirs++;
                } else if (erofs_dialect == 2) {
                    w->c3_erofs_legacy_dirs++;
                    if (w->c3_erofs_legacy_first_dir[0] == '\0') {
                        snprintf(w->c3_erofs_legacy_first_dir, sizeof(w->c3_erofs_legacy_first_dir),
                                 "%s", dir_path);
                    }
                }
            }
            const uint64_t final_off = erofs_prev_doff;
            const int i1_bad = (final_off != dstx.stx_size) ? 1 : 0;
            const int i2_bad = (erofs_i2_gaps > 0 || erofs_i2_bhead > 0) ? 1 : 0;
            int i3_bad = 0;
            int64_t hidden_bytes = 0;
            if (!i1_bad && (final_off % erofs_bsz) != 0ULL) {
                const uint64_t lb = ((final_off - 1ULL) / erofs_bsz) * erofs_bsz;
                const uint64_t tail_len = final_off - lb;
                if (erofs_active_blk * erofs_bsz != lb) {
                    i3_bad = 1;
                    hidden_bytes = static_cast<int64_t>(tail_len);
                } else if (erofs_last_blk_bytes != tail_len) {
                    i3_bad = 1;
                    hidden_bytes = static_cast<int64_t>(tail_len) -
                                   static_cast<int64_t>(erofs_last_blk_bytes);
                }
            }
            if (i1_bad || i2_bad || i3_bad) {
                w->c3_erofs_acct_hits++;
                if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                if (w->c3_first_ev[0] == '\0') {
                    const long est_namelen = (hidden_bytes > 12) ? static_cast<long>(hidden_bytes - 12) : -1L;
                    const char *dmode = (erofs_dialect == 2) ? "blk" : "12";
                    snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                             "dir %s: EROFS V1(%s) acct I1=%d(fin=%llu,sz=%llu) I2=%d(g=%d,bh=%d%s%s) I3=%d(hidB=%lld,estName=%ld)",
                             dir_path, dmode, !i1_bad,
                             static_cast<unsigned long long>(final_off),
                             static_cast<unsigned long long>(dstx.stx_size),
                             !i2_bad, erofs_i2_gaps, erofs_i2_bhead,
                             erofs_gap_ev[0] ? ":" : "", erofs_gap_ev,
                             !i3_bad, static_cast<long long>(hidden_bytes), est_namelen);
                }
            }
        }
    }

    for (size_t i = 0; i < subdirs.size() && *part_scanned < part_limit; i++) {
        hb_walk_ro_dir(ctx, part_mnt, subdirs[i].path, depth + 1, max_depth, part_scanned, part_limit);
    }
}

void hb_walk_ro_hotspots(hb_ctx_t *ctx) noexcept {
    static constexpr const char *kHotspots[] = {
        "/system/etc/hosts",
        "/vendor/etc/vintf/manifest.xml",
        "/system/etc/selinux/plat_property_contexts",
        "/system/build.prop",
        "/vendor/build.prop",
        "/product/etc/build.prop",
        "/system/bin/sh",
        "/system/bin/app_process64",
        "/system/bin/app_process32",
        "/system/lib64/libc.so",
        "/system/lib/libc.so",
        "/system/lib64/libart.so",
        "/system/lib64/libandroid_runtime.so",
        "/system/fonts/Roboto-Regular.ttf",
        "/system/framework/framework.jar"
    };
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;

    for (size_t i = 0; i < sizeof(kHotspots) / sizeof(kHotspots[0]); i++) {
        const char *full = kHotspots[i];
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, full);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl) continue;
        if (strcmp(cov->fs_type, "erofs") != 0 && strcmp(cov->fs_type, "ext4") != 0) continue;
        if (!hb_is_ro_system_partition(cov->mp)) continue;

        hb_statx_t fstx;
        if (hb_raw_statx(AT_FDCWD, full, AT_SYMLINK_NOFOLLOW,
                         HB_STATX_BASIC_STATS | HB_STATX_BTIME | HB_STATX_MNT_ID, &fstx) != 0) {
            continue;
        }
        if (!S_ISREG(fstx.stx_mode)) continue;

        struct statfs fsfs;
        if (statfs(full, &fsfs) != 0) continue;
        const unsigned long exp_magic = hb_expected_magic(cov->fs_type);
        const int is_erofs = (static_cast<unsigned long>(fsfs.f_type) == EROFS_SUPER_MAGIC_V1 &&
                              exp_magic == EROFS_SUPER_MAGIC_V1) ? 1 : 0;

        if (exp_magic != 0 && static_cast<unsigned long>(fsfs.f_type) != exp_magic) {
            w->c5_hidden_dev_hits++;
            if (w->c5_first_ev[0] == '\0') {
                snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                         "hotspot %s: f_type=0x%lx != decl=%s(0x%lx)",
                         full, static_cast<unsigned long>(fsfs.f_type), cov->fs_type, exp_magic);
            }
            continue;
        }

        if (hb_is_kasumi_synthetic_ino(fstx.stx_ino, &fsfs)) {
            w->c1_kasumi_ino_hits++;
            if (w->c1_first_ev[0] == '\0') {
                snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                         "hotspot %s: Kasumi synthetic ino=0x%llx (> FS physical bound)",
                         full, static_cast<unsigned long long>(fstx.stx_ino));
                snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
            }
            hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor, fstx.stx_ino, is_erofs, 1);
        }

        if (is_erofs) {
            const uint64_t fs_mask = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
            int attr_mask_bad = 0;
            int no_immut = 0;
            if (snap->has_statx && !snap->erofs_legacy_attr_mode) {
                attr_mask_bad = (((fs_mask & kErofsReqMask) != kErofsReqMask) ||
                                 ((fstx.stx_attributes_mask & kErofsForbidMask) != 0)) ? 1 : 0;
                no_immut = ((fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0) ? 1 : 0;
            }
            const int has_btime = ((fstx.stx_mask & HB_STATX_BTIME) != 0) ? 1 : 0;
            const int has_enc = ((fstx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0) ? 1 : 0;
            if (attr_mask_bad) w->c1_attr_mask_hits++;
            if (no_immut) w->c1_no_immutable_hits++;
            if (has_btime || has_enc) w->c1_btime_hits++;
            if (attr_mask_bad || no_immut || has_btime || has_enc) {
                if (w->c1_first_ev[0] == '\0') {
                    snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                             "hotspot %s: attr=0x%llx mask=0x%llx(fs=0x%llx) btime=%d ino=%llu",
                             full, static_cast<unsigned long long>(fstx.stx_attributes),
                             static_cast<unsigned long long>(fstx.stx_attributes_mask),
                             static_cast<unsigned long long>(fs_mask), has_btime,
                             static_cast<unsigned long long>(fstx.stx_ino));
                    snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                }
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor, fstx.stx_ino, 1, 1);
            }
        }
    }
}

/* ============================================================================
 * Disposable fork() Safe Syscall Runner State
 * ============================================================================ */
struct HbForkShm {
    volatile int sigsys;
    volatile int done;
    volatile long ret;
};

volatile HbForkShm *g_fork_shm = nullptr;

void hb_fork_sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    if (g_fork_shm) g_fork_shm->sigsys = 1;
    hb::sys::raw6(__NR_exit_group, 99);
}

} // namespace

extern "C" {

uint64_t hb_monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000);
}

size_t hb_sb_appendf(char *buf, size_t cap, size_t len, const char *fmt, ...) {
    if (!buf || cap == 0) return 0;
    if (len >= cap - 1) {
        buf[cap - 1] = '\0';
        return cap - 1;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + len, cap - len, fmt, ap);
    va_end(ap);
    if (n <= 0) return len;
    if (static_cast<size_t>(n) >= cap - len) {
        buf[cap - 1] = '\0';
        return cap - 1;
    }
    return len + static_cast<size_t>(n);
}

/* Seccomp=2 & MTE-safe readable memory copy via kernel pipe copy_from_user.
 * Unmapped, non-readable, or MTE-mismatched pages return -EFAULT cleanly (zero SIGSEGV). */
int hb_safe_copy_from_self(const void *src, void *dst, size_t len) {
    if (!src || !dst || len == 0) return -1;
    int fds[2] = { -1, -1 };
    if (hb::sys::pipe2(fds, O_CLOEXEC | O_NONBLOCK) < 0) return -1;
    hb::ScopedFd rd_fd(fds[0]);
    hb::ScopedFd wr_fd(fds[1]);

    const auto *s = static_cast<const uint8_t *>(src);
    auto *d = static_cast<uint8_t *>(dst);
    size_t done = 0;

    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 4096u) chunk = 4096u;
        long w;
        do {
            w = hb::sys::write(wr_fd.get(), s + done, chunk);
        } while (w == -EINTR);
        if (w != static_cast<long>(chunk)) return -1;

        size_t rd_got = 0;
        while (rd_got < chunk) {
            long r;
            do {
                r = hb::sys::read(rd_fd.get(), d + done + rd_got, chunk - rd_got);
            } while (r == -EINTR);
            if (r <= 0) return -1;
            rd_got += static_cast<size_t>(r);
        }
        done += chunk;
    }
    return 0;
}

int hb_raw_read_file(const char *path, char **out_buf, size_t *out_len, int *out_errno) {
    if (out_buf) *out_buf = nullptr;
    if (out_len) *out_len = 0;
    if (out_errno) *out_errno = 0;

    long fd_rc = hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd_rc < 0) {
        if (out_errno) *out_errno = static_cast<int>(-fd_rc);
        return -1;
    }
    hb::ScopedFd fd(static_cast<int>(fd_rc));

    hb::OwnedBuf buf;
    if (!buf.reserve(4096u)) {
        if (out_errno) *out_errno = ENOMEM;
        return -1;
    }

    char chunk[16384];
    for (;;) {
        long r = hb::sys::read(fd.get(), chunk, sizeof(chunk));
        if (r == -EINTR) continue;
        if (r < 0) {
            if (out_errno) *out_errno = static_cast<int>(-r);
            return -1;
        }
        if (r == 0) break;
        const size_t nr = static_cast<size_t>(r);
        if (buf.size() > kMaxRawReadBytes || nr > kMaxRawReadBytes - buf.size()) {
            if (out_errno) *out_errno = EFBIG;
            return -1;
        }
        if (!buf.append_bytes(chunk, nr)) {
            if (out_errno) *out_errno = ENOMEM;
            return -1;
        }
    }

    const size_t final_len = buf.size();
    if (out_buf) {
        char *owned = buf.release_c_str();
        if (!owned) {
            if (out_errno) *out_errno = ENOMEM;
            return -1;
        }
        *out_buf = owned;
    }
    if (out_len) *out_len = final_len;
    return 0;
}

long hb_raw_statx(int dirfd, const char *path, int flags, unsigned int mask, hb_statx_t *stx) {
    if (!stx) return -EINVAL;
    memset(stx, 0, sizeof(*stx));
    (void)pthread_once(&g_seccomp_probe_once, probe_seccomp_syscalls_once);
    if (!g_statx_allowed) {
        return hb_statx_fallback_fstatat(dirfd, path, flags, stx);
    }
    long rc = hb::sys::raw6(__NR_statx,
                            static_cast<long>(dirfd),
                            static_cast<long>(reinterpret_cast<uintptr_t>(path)),
                            static_cast<long>(flags),
                            static_cast<long>(mask),
                            static_cast<long>(reinterpret_cast<uintptr_t>(stx)),
                            0);
    if (rc == -ENOSYS) {
        return hb_statx_fallback_fstatat(dirfd, path, flags, stx);
    }
    return rc;
}

int hb_is_legit_oem_overlay(const hb_mnt_t *m) {
    if (!m || strstr(m->fs_type, "overlay") == nullptr) return 0;
    if (!m->is_ro) return 0;
    if (strstr(m->super_opts, "upperdir=") != nullptr || strstr(m->super_opts, "workdir=") != nullptr) {
        return 0;
    }
    if (strstr(m->super_opts, "/data/") != nullptr ||
        strstr(m->super_opts, "/cache/") != nullptr ||
        strstr(m->super_opts, "/debug_ramdisk") != nullptr ||
        strstr(m->super_opts, "/mnt/adb") != nullptr ||
        strstr(m->super_opts, "/dev/") != nullptr) {
        return 0;
    }

    const char *ld = strstr(m->super_opts, "lowerdir=");
    if (!ld) return 0;
    ld += 9;
    const char *end = strchr(ld, ',');
    size_t ld_len = end ? static_cast<size_t>(end - ld) : strlen(ld);
    if (ld_len == 0 || ld_len >= sizeof(m->super_opts) - 16) return 0;

    char copy[1024];
    memcpy(copy, ld, ld_len);
    copy[ld_len] = '\0';

    int segs = 0;
    char *saveptr = nullptr;
    for (char *tok = strtok_r(copy, ":", &saveptr); tok; tok = strtok_r(nullptr, ":", &saveptr)) {
        segs++;
        if (!hb_is_ro_oem_prefix(tok)) return 0;
    }
    return segs > 0 ? 1 : 0;
}

int hb_is_ro_system_partition(const char *mp) {
    static constexpr const char *kRoots[] = {
        "/system", "/vendor", "/product", "/odm", "/system_ext",
        "/vendor_dlkm", "/system_dlkm",
        "/my_product", "/my_stock", "/my_region", "/my_preload",
        "/my_heytap", "/my_engineering", "/my_bigball", "/my_carrier",
        "/my_manifest", "/my_company",
        "/mi_ext", "/mnt/vendor/mi_ext", "/mi_product", "/mnt/vendor/mi_product",
        "/prism", "/optics", "/vgc", "/hw_product", "/cust", "/odm_ext"
    };
    for (size_t i = 0; i < sizeof(kRoots) / sizeof(kRoots[0]); i++) {
        if (strcmp(mp, kRoots[i]) == 0) return 1;
    }
    return 0;
}

uint32_t hb_hash_ro_mountinfo_buf(const char *buf, int *out_lines, int *out_ro_lines, int *out_debugfs) {
    uint32_t h = 2166136261u;
    int lines = 0, ro_lines = 0, dbg = 0;
    if (buf) {
        const char *p = buf;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
            lines++;
            char tmp[512];
            if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
            memcpy(tmp, p, len);
            tmp[len] = '\0';
            int mid = 0, pid = 0;
            unsigned maj = 0, min = 0;
            char root[96] = "", mp[160] = "", opts[96] = "";
            if (sscanf(tmp, "%d %d %u:%u %95s %159s %95s",
                       &mid, &pid, &maj, &min, root, mp, opts) == 7) {
                char *sep = strstr(tmp, " - ");
                char fs[40] = "";
                if (sep) sscanf(sep + 3, "%39s", fs);
                if (strcmp(fs, "debugfs") == 0 && strncmp(mp, "/sys/kernel/debug", 17) != 0) dbg++;
                if (strncmp(mp, "/system", 7) == 0 || strncmp(mp, "/vendor", 7) == 0 ||
                    strncmp(mp, "/product", 8) == 0 || strncmp(mp, "/odm", 4) == 0 ||
                    strncmp(mp, "/my_", 4) == 0) {
                    ro_lines++;
                    char canon[220];
                    int cl = snprintf(canon, sizeof(canon), "%s|%s|%u:%u", mp, fs, maj, min);
                    if (cl < 0) cl = 0;
                    if (static_cast<size_t>(cl) >= sizeof(canon)) cl = static_cast<int>(sizeof(canon)) - 1;
                    for (int k = 0; k < cl; k++) {
                        h ^= static_cast<uint8_t>(canon[k]);
                        h *= 16777619u;
                    }
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    if (out_lines) *out_lines = lines;
    if (out_ro_lines) *out_ro_lines = ro_lines;
    if (out_debugfs) *out_debugfs = dbg;
    return h;
}

const hb_mnt_t *hb_find_covering_mount(const hb_mnt_t *mnts, int n, const char *path) {
    const hb_mnt_t *best = nullptr;
    size_t best_len = 0;
    for (int i = 0; i < n; i++) {
        if (hb_path_matches_mp(path, mnts[i].mp)) {
            size_t len = strlen(mnts[i].mp);
            if (len >= best_len) {
                best_len = len;
                best = &mnts[i];
            }
        }
    }
    return best;
}

const hb_vma_t *hb_find_vma(const hb_proc_snap_t *snap, uintptr_t raw_addr, int is_code) {
    if (!snap || !snap->vmas || snap->vma_count <= 0) return nullptr;
    uintptr_t addr = is_code ? hb::arch::strip_code_ptr(raw_addr) : hb::arch::strip_data_ptr(raw_addr);
    int lo = 0, hi = snap->vma_count - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (addr < snap->vmas[mid].start) hi = mid - 1;
        else if (addr >= snap->vmas[mid].end) lo = mid + 1;
        else return &snap->vmas[mid];
    }
    return nullptr;
}

int hb_is_range_readable(const hb_proc_snap_t *snap, uintptr_t raw_addr, size_t len) {
    uintptr_t addr = hb::arch::strip_data_ptr(raw_addr);
    if (addr == 0 || len == 0) return 0;
    uintptr_t cur = addr;
    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, len, &end)) return 0;
    while (cur < end) {
        const hb_vma_t *v = hb_find_vma(snap, cur, 0);
        if (!v || !v->r) return 0;
        if (v->end >= end) return 1;
        cur = v->end;
    }
    return 1;
}

int hb_is_verified_art_jit(const hb_proc_snap_t *snap, const hb_vma_t *v) {
    if (!v || !v->path[0]) return 0;
    const bool name_match = (strstr(v->path, "dalvik-jit-code-cache") != nullptr ||
                             strstr(v->path, "dalvik-zygote-jit-code-cache") != nullptr ||
                             strstr(v->path, "jit-zygote-cache") != nullptr ||
                             strstr(v->path, "jit-cache") != nullptr);
    if (!name_match) return 0;

    if (v->s && v->inode != 0 && snap) {
        for (int i = 0; i < snap->vma_count; i++) {
            const hb_vma_t *o = &snap->vmas[i];
            if (o != v && o->s && o->inode == v->inode &&
                strstr(o->path, "jit") != nullptr) {
                return 1;
            }
        }
        if (v->dev_major == 0 && (v->dev_minor == 1 || v->dev_minor == 0)) return 1;
    }
    if (strncmp(v->path, "[anon:dalvik-jit-code-cache", 27) == 0 ||
        strncmp(v->path, "[anon:dalvik-zygote-jit-code-cache", 34) == 0) {
        return 1;
    }
    return 0;
}

/* Preloaded core Zygote ELFs: supports BOTH 64-bit (lib64, app_process64, linker64)
 * and 32-bit (lib, app_process32, linker). */
int hb_is_preloaded_core_elf(const char *path) {
    if (!path || !path[0]) return 0;
    if (path[0] == '/') {
        const bool in_sys_prefix = (strncmp(path, "/system/", 8) == 0 ||
                                    strncmp(path, "/apex/", 6) == 0 ||
                                    strncmp(path, "/system_ext/", 12) == 0 ||
                                    strncmp(path, "/bin/", 5) == 0);
        const bool in_abi_dir = (strstr(path, "/lib64/") != nullptr ||
                                 strstr(path, "/lib/") != nullptr ||
                                 strstr(path, "/bin/") != nullptr);
        if (!in_sys_prefix || !in_abi_dir) return 0;
    }
    const char *base = strrchr(path, '/');
    base = base ? (base + 1) : path;
    static constexpr const char *kPre[] = {
        "app_process64", "app_process32",
        "libc.so", "libandroid_runtime.so",
        "libart.so", "libbinder.so",
        "linker64", "linker"
    };
    for (size_t i = 0; i < sizeof(kPre) / sizeof(kPre[0]); i++) {
        if (strcmp(base, kPre[i]) == 0) return 1;
    }
    return 0;
}

/* Parse on-disk ELF PT_NOTE for GNU_PROPERTY_AARCH64_FEATURE_1_BTI (0xc0000000 bit 0x1).
 * Multi-ABI safe: returns 0 on non-aarch64; validates e_phentsize & alignment overflows. */
int hb_elf_has_bti_note(const char *path) {
#if !defined(__aarch64__)
    (void)path;
    return 0;
#else
    if (!path || !path[0]) return -1;
    long fd_rc = hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd_rc < 0) return -1;
    hb::ScopedFd fd(static_cast<int>(fd_rc));

    ElfW(Ehdr) eh;
    if (hb::sys::pread64(fd.get(), &eh, sizeof(eh), 0) != static_cast<long>(sizeof(eh)) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != hb::arch::kElfClass ||
        eh.e_phentsize != sizeof(ElfW(Phdr)) ||
        eh.e_phnum > 64) {
        return -1;
    }

    int has_bti = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        uint64_t ph_off = 0;
        if (__builtin_add_overflow(static_cast<uint64_t>(eh.e_phoff),
                                   static_cast<uint64_t>(i) * static_cast<uint64_t>(eh.e_phentsize),
                                   &ph_off) ||
            ph_off > static_cast<uint64_t>(INT64_MAX)) {
            break;
        }
        ElfW(Phdr) ph;
        if (hb::sys::pread64(fd.get(), &ph, sizeof(ph), static_cast<int64_t>(ph_off)) !=
            static_cast<long>(sizeof(ph))) {
            continue;
        }
        if (ph.p_type != PT_NOTE || ph.p_filesz == 0 || ph.p_filesz > 8192u ||
            static_cast<uint64_t>(ph.p_offset) > static_cast<uint64_t>(INT64_MAX)) {
            continue;
        }
        uint8_t nbuf[8192];
        long nr = hb::sys::pread64(fd.get(), nbuf, static_cast<size_t>(ph.p_filesz),
                                   static_cast<int64_t>(ph.p_offset));
        if (nr < 16) continue;

        hb::CheckedSpan nspan(nbuf, static_cast<size_t>(nr));
        size_t pos = 0;
        while (nspan.in_bounds(pos, 12u)) {
            uint32_t namesz = 0, descsz = 0, type = 0;
            if (!nspan.read<uint32_t>(pos, &namesz) ||
                !nspan.read<uint32_t>(pos + 4u, &descsz) ||
                !nspan.read<uint32_t>(pos + 8u, &type)) {
                break;
            }
            /* Reject huge sizes BEFORE adding alignment slack to prevent 32-bit/size_t wrap */
            if (namesz > 8192u || descsz > 8192u) break;
            const size_t name_aligned = (static_cast<size_t>(namesz) + 3u) & ~static_cast<size_t>(3u);
            const size_t desc_aligned = (static_cast<size_t>(descsz) + 3u) & ~static_cast<size_t>(3u);
            const size_t name_off = pos + 12u;
            size_t desc_off = 0, next_pos = 0;
            if (__builtin_add_overflow(name_off, name_aligned, &desc_off) ||
                __builtin_add_overflow(desc_off, desc_aligned, &next_pos) ||
                next_pos > nspan.size() || next_pos <= pos) {
                break;
            }

            /* NT_GNU_PROPERTY_TYPE_0 == 5, name == "GNU\0" */
            if (type == 5u && namesz == 4u && nspan.in_bounds(name_off, 4u) &&
                memcmp(nspan.data() + name_off, "GNU", 4) == 0) {
                size_t dp = desc_off;
                const size_t dend = desc_off + static_cast<size_t>(descsz);
                while (dp + 8u <= dend && nspan.in_bounds(dp, 8u)) {
                    uint32_t pr_type = 0, pr_datasz = 0;
                    if (!nspan.read<uint32_t>(dp, &pr_type) ||
                        !nspan.read<uint32_t>(dp + 4u, &pr_datasz)) {
                        break;
                    }
                    if (pr_datasz > descsz) break;
                    const size_t pr_aligned =
                        (static_cast<size_t>(pr_datasz) + 7u) & ~static_cast<size_t>(7u);
                    const size_t dstart = dp + 8u;
                    size_t dnext = 0;
                    if (__builtin_add_overflow(dstart, pr_aligned, &dnext) ||
                        dnext > dend || dnext <= dp) {
                        break;
                    }
                    if (pr_type == 0xc0000000U && pr_datasz >= 4u) {
                        uint32_t feat = 0;
                        if (nspan.read<uint32_t>(dstart, &feat) && (feat & 0x1U)) {
                            has_bti = 1;
                        }
                    }
                    dp = dnext;
                }
            }
            pos = next_pos;
        }
    }
    return has_bti;
#endif /* __aarch64__ */
}

void hb_snapshot_init(hb_ctx_t *ctx) {
    if (!ctx || ctx->snap.initialized) return;
    hb_proc_snap_t *snap = &ctx->snap;
    memset(snap, 0, sizeof(*snap));

    long pg = sysconf(_SC_PAGESIZE);
    snap->page_size = (pg > 0) ? static_cast<size_t>(pg) : 4096u;

    struct utsname u;
    if (uname(&u) == 0) {
        sscanf(u.release, "%d.%d", &snap->kernel_major, &snap->kernel_minor);
    }

#if defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    snap->has_paca = (hwcap & HWCAP_PACA) != 0 ? 1 : 0;
    snap->has_bti  = (hwcap2 & HWCAP2_BTI) != 0 ? 1 : 0;
    snap->has_mte  = (hwcap2 & (HWCAP2_MTE | HWCAP2_MTE3)) != 0 ? 1 : 0;
#else
    snap->has_paca = 0;
    snap->has_bti  = 0;
    snap->has_mte  = 0;
#endif

    /* 1. Freeze /proc/self/smaps FIRST (before any fork(), statx(), or allocations!) */
    {
        ScopedMallocChar sm_buf;
        if (hb_raw_read_file("/proc/self/smaps", sm_buf.addr(), nullptr, nullptr) == 0 && sm_buf) {
            snap->smaps_ok = 1;
            parse_smaps_buffer(snap, sm_buf.get(), 1);
        } else if (hb_raw_read_file("/proc/self/maps", sm_buf.addr(), nullptr, nullptr) == 0 && sm_buf) {
            snap->smaps_ok = 0;
            parse_smaps_buffer(snap, sm_buf.get(), 0);
        }
    }

    /* 2. P0-3: Safely probe Seccomp allowance for statx & renameat2 via disposable fork() */
    (void)pthread_once(&g_seccomp_probe_once, probe_seccomp_syscalls_once);
    snap->has_statx = g_statx_allowed;
    snap->has_renameat2 = g_renameat2_allowed;

    /* 3. Freeze auxv, mounts, fds, dl_iterate_phdr, CPU affinity, and EROFS legacy attr mode */
    load_auxv_snapshot(snap);
    load_mounts_snapshot(snap);
    calibrate_erofs_legacy_attr_mode(snap);
    load_fds_snapshot(snap);
    dl_iterate_phdr(dl_collect_cb, snap);

    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        snap->init_affinity_cpus = CPU_COUNT(&set);
    }

    /* Mirror hardware & mount metrics into report */
    if (ctx->rep) {
        ctx->rep->page_size = snap->page_size;
        ctx->rep->kernel_major = snap->kernel_major;
        ctx->rep->kernel_minor = snap->kernel_minor;
        ctx->rep->has_paca = snap->has_paca;
        ctx->rep->has_bti = snap->has_bti;
        ctx->rep->has_mte = snap->has_mte;
        ctx->rep->has_gpu_or_webview = snap->has_gpu_or_webview;
        ctx->rep->mountinfo_lines = snap->mountinfo_lines;
        ctx->rep->mounts_lines = snap->mounts_lines;
        ctx->rep->mountstats_lines = snap->mountstats_lines;
        ctx->rep->mountstats_errno = snap->mountstats_errno;
        ctx->rep->ro_mount_lines = snap->ro_mount_lines;
        ctx->rep->ro_mount_hash = snap->ro_mount_hash;
    }

    snap->initialized = 1;
}

void hb_snapshot_free(hb_proc_snap_t *snap) {
    if (!snap) return;
    free(snap->vmas);
    free(snap->mnts);
    free(snap->dl_segs);
    free(snap->fds);
    memset(snap, 0, sizeof(*snap));
}

void hb_vfs_walk_init(hb_ctx_t *ctx) {
    if (!ctx || ctx->vfs.initialized) return;
    hb_snapshot_init(ctx);
    memset(&ctx->vfs, 0, sizeof(ctx->vfs));

    static constexpr const char *kSubs[] = {
        "etc", "firmware", "bin",
#if HB_ARCH_IS_64BIT
        "lib64",
#else
        "lib",
#endif
        "framework", "fonts", "overlay", "app", "priv-app"
    };

    int walked_sysext_app = 0;
    for (int i = 0; i < ctx->snap.mnt_count; i++) {
        const hb_mnt_t *m = &ctx->snap.mnts[i];
        if (!m->is_ro) continue;
        if (strcmp(m->fs_type, "erofs") != 0 && strcmp(m->fs_type, "ext4") != 0) continue;
        if (!hb_is_ro_system_partition(m->mp)) continue;

        const int sub_limit = 160;
        for (size_t s = 0; s < sizeof(kSubs) / sizeof(kSubs[0]); s++) {
            int sub_scanned = 0;
            char sub[280];
            snprintf(sub, sizeof(sub), "%s/%s", m->mp, kSubs[s]);
            if (strcmp(sub, "/system_ext/app") == 0) walked_sysext_app = 1;
            hb_walk_ro_dir(ctx, m, sub, 0, 2, &sub_scanned, sub_limit);
        }
    }

    if (!walked_sysext_app) {
        const hb_mnt_t *cov = hb_find_covering_mount(ctx->snap.mnts, ctx->snap.mnt_count, "/system_ext/app");
        if (cov && cov->is_ro && !cov->is_oem_legit_ovl &&
            (strcmp(cov->fs_type, "erofs") == 0 || strcmp(cov->fs_type, "ext4") == 0) &&
            hb_is_ro_system_partition(cov->mp)) {
            int sa_scanned = 0;
            hb_walk_ro_dir(ctx, cov, "/system_ext/app", 0, 1, &sa_scanned, 64);
        }
    }

    static constexpr const char *kHotspotDirs[] = {
        "/system_ext/app/SoterService",
        "/system/app/SoterService",
        "/product/app/SoterService",
        "/vendor/app/SoterService"
    };
    for (size_t d = 0; d < sizeof(kHotspotDirs) / sizeof(kHotspotDirs[0]); d++) {
        const hb_mnt_t *cov = hb_find_covering_mount(ctx->snap.mnts, ctx->snap.mnt_count, kHotspotDirs[d]);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl) continue;
        if (strcmp(cov->fs_type, "erofs") != 0 && strcmp(cov->fs_type, "ext4") != 0) continue;
        if (!hb_is_ro_system_partition(cov->mp)) continue;
        int hs_scanned = 0;
        hb_walk_ro_dir(ctx, cov, kHotspotDirs[d], 1, 2, &hs_scanned, 16);
    }

    hb_walk_ro_hotspots(ctx);

    /* C3 cross-directory EROFS d_off dialect consistency guard */
    if (ctx->vfs.c3_erofs_modern_dirs > 0 && ctx->vfs.c3_erofs_legacy_dirs > 0) {
        ctx->vfs.c3_erofs_acct_hits++;
        if (ctx->vfs.c3_first_ev[0] == '\0') {
            snprintf(ctx->vfs.c3_first_ev, sizeof(ctx->vfs.c3_first_ev),
                     "mixed EROFS d_off dialects: modern(+12)=%d legacy(blk)=%d (legacy sample: %s)",
                     ctx->vfs.c3_erofs_modern_dirs, ctx->vfs.c3_erofs_legacy_dirs,
                     ctx->vfs.c3_erofs_legacy_first_dir[0] ? ctx->vfs.c3_erofs_legacy_first_dir : "?");
        }
    } else if (ctx->vfs.c3_erofs_legacy_dirs > 0 && ctx->snap.kernel_major >= 6) {
        ctx->vfs.c3_erofs_acct_hits++;
        if (ctx->vfs.c3_first_ev[0] == '\0') {
            snprintf(ctx->vfs.c3_first_ev, sizeof(ctx->vfs.c3_first_ev),
                     "legacy block-base EROFS d_off (%d dirs, sample: %s) on Linux %d.%d (>=6.0 expects +12)",
                     ctx->vfs.c3_erofs_legacy_dirs,
                     ctx->vfs.c3_erofs_legacy_first_dir[0] ? ctx->vfs.c3_erofs_legacy_first_dir : "?",
                     ctx->snap.kernel_major, ctx->snap.kernel_minor);
        }
    }

    if (ctx->rep) {
        ctx->rep->ro_files_scanned    = ctx->vfs.total_files;
        ctx->rep->ro_dirs_scanned     = ctx->vfs.total_dirs;
        ctx->rep->hidden_mount_hits   = ctx->vfs.c5_hidden_dev_hits + ctx->vfs.c5_ghost_mntid_hits +
                                        ctx->vfs.c5_mntid_32_64_split_hits + ctx->vfs.c5_starburst_dir_hits +
                                        ctx->vfs.c5_hidden_mnt_root_hits;
        ctx->rep->erofs_redirect_hits = ctx->vfs.c1_attr_mask_hits + ctx->vfs.c1_no_immutable_hits +
                                        ctx->vfs.c1_btime_hits + ctx->vfs.c1_ctime_live_hits +
                                        ctx->vfs.c1_legacy_erofs_hits + ctx->vfs.c1_kasumi_ino_hits +
                                        ctx->vfs.c1_vdir_xattr_hits;
        ctx->rep->dpath_leak_hits     = ctx->vfs.c3_dpath_leak_hits;
        ctx->rep->dirent_anomaly_hits = ctx->vfs.c3_doff_oob_hits + ctx->vfs.c3_cursor_sig_hits +
                                        ctx->vfs.c3_lex_order_hits + ctx->vfs.c3_nlink_mismatch_hits +
                                        ctx->vfs.c3_dino_mismatch_hits + ctx->vfs.c3_erofs_acct_hits +
                                        ctx->vfs.c3_dirent_enoent_hits;
    }

    ctx->vfs.initialized = 1;
}

/* Async-signal-safe disposable fork() syscall runner:
 * Installs SIGSYS via raw kernel rt_sigaction (bypassing libsigchain.so mutex deadlock!)
 * and waits with EINTR-safe waitpid_eintr in the parent. */
int hb_fork_safe_syscall(size_t page_size, long nr, long a0, long a1, long a2,
                         long a3, long a4, long a5, long *out_ret) {
    const size_t pg = page_size ? page_size : 4096u;
    hb::ScopedMmap shm_map = hb::ScopedMmap::map(
        nullptr, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!shm_map) return -1;

    auto *shm = shm_map.as<HbForkShm>();
    if (!shm) return -1;
    shm->sigsys = 0;
    shm->done = 0;
    shm->ret = 0;

    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    } else if (pid == 0) {
        g_fork_shm = shm;
        hb_kernel_sigaction_t ksa;
        memset(&ksa, 0, sizeof(ksa));
        ksa.sa_handler_fn = reinterpret_cast<void *>(&hb_fork_sigsys_handler);
        ksa.sa_flags = SA_SIGINFO;
        (void)hb::sys::rt_sigaction_raw(SIGSYS, &ksa, nullptr);
        shm->ret = hb::sys::raw6(nr, a0, a1, a2, a3, a4, a5);
        hb::arch::mem_barrier();
        shm->done = 1;
        hb::sys::raw6(__NR_exit_group, 0);
        __builtin_unreachable();
    }

    int wst = 0;
    pid_t wr = hb::sys::waitpid_timeout_ms(pid, &wst, 2000u);
    hb::arch::mem_barrier();
    if (shm->sigsys || (wr == pid && WIFSIGNALED(wst) && WTERMSIG(wst) == SIGSYS)) {
        return 1;
    }
    if (wr == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && shm->done == 1) {
        if (out_ret) *out_ret = shm->ret;
        return 0;
    }
    return -1;
}

} // extern "C"
