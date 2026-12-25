#define _GNU_SOURCE
#include "hb_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

uint64_t hb_monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000);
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
    if ((size_t)n >= cap - len) {
        buf[cap - 1] = '\0';
        return cap - 1;
    }
    return len + (size_t)n;
}

/* Seccomp=2 & MTE-safe readable memory copy via kernel pipe copy_from_user.
 * Unmapped, non-readable, or MTE-mismatched pages return -EFAULT cleanly (zero SIGSEGV). */
int hb_safe_copy_from_self(const void *src, void *dst, size_t len) {
    if (!src || !dst || len == 0) return -1;
    int fds[2] = { -1, -1 };
    long rc = hb_raw_syscall6(__NR_pipe2, (long)(uintptr_t)fds, O_CLOEXEC | O_NONBLOCK, 0, 0, 0, 0);
    if (rc < 0) return -1;

    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    size_t done = 0;
    int ok = 0;

    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 4096) chunk = 4096;
        long w;
        do {
            w = hb_raw_syscall6(__NR_write, fds[1], (long)(uintptr_t)(s + done), (long)chunk, 0, 0, 0);
        } while (w == -EINTR);
        if (w != (long)chunk) {
            ok = -1;
            break;
        }
        size_t rd_got = 0;
        while (rd_got < chunk) {
            long r;
            do {
                r = hb_raw_syscall6(__NR_read, fds[0], (long)(uintptr_t)(d + done + rd_got),
                                    (long)(chunk - rd_got), 0, 0, 0);
            } while (r == -EINTR);
            if (r <= 0) {
                ok = -1;
                break;
            }
            rd_got += (size_t)r;
        }
        if (ok < 0) break;
        done += chunk;
    }

    hb_raw_syscall6(__NR_close, fds[0], 0, 0, 0, 0, 0);
    hb_raw_syscall6(__NR_close, fds[1], 0, 0, 0, 0, 0);
    return ok;
}

int hb_raw_read_file(const char *path, char **out_buf, size_t *out_len, int *out_errno) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (out_errno) *out_errno = 0;

    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        if (out_errno) *out_errno = (int)(-fd);
        return -1;
    }

    size_t cap = 65536;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        if (out_errno) *out_errno = ENOMEM;
        return -1;
    }

    int read_err = 0;
    for (;;) {
        if (len + 16384 + 1 > cap) {
            size_t ncap = cap * 2;
            if (ncap > 32 * 1024 * 1024) break; /* 32 MB safety cap */
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) {
                free(buf);
                hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
                if (out_errno) *out_errno = ENOMEM;
                return -1;
            }
            buf = nb;
            cap = ncap;
        }
        long r = hb_raw_syscall6(__NR_read, fd, (long)(uintptr_t)(buf + len), 16384, 0, 0, 0);
        if (r == -EINTR) continue;
        if (r < 0) {
            read_err = (int)(-r);
            break;
        }
        if (r == 0) break;
        len += (size_t)r;
    }

    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (read_err != 0) {
        free(buf);
        if (out_errno) *out_errno = read_err;
        return -1;
    }
    buf[len] = '\0';
    if (out_buf) *out_buf = buf;
    else free(buf);
    if (out_len) *out_len = len;
    return 0;
}

long hb_raw_statx(int dirfd, const char *path, int flags, unsigned int mask, hb_statx_t *stx) {
    memset(stx, 0, sizeof(*stx));
    return hb_raw_syscall6(__NR_statx, (long)dirfd, (long)(uintptr_t)path,
                           (long)flags, (long)mask, (long)(uintptr_t)stx, 0);
}

/* ============================================================================
 * OEM Structural Overlay Whitelist (Zero-Blacklist Semantic Filtering)
 * ============================================================================ */
static int hb_is_ro_oem_prefix(const char *p) {
    if (!p || !p[0]) return 0;
    /* Normalize relative OEM lowerdir segments (e.g. HyperOS 3 "product/etc/precust_theme"),
     * strictly rejecting any path traversal ("..")! */
    char norm[256];
    const char *s = p;
    if (p[0] != '/') {
        if (strstr(p, "..") != NULL) return 0;
        snprintf(norm, sizeof(norm), "/%s", p);
        s = norm;
    }
    static const char *const k_prefixes[] = {
        "/system", "/system_ext", "/vendor", "/product", "/odm",
        "/vendor_dlkm", "/system_dlkm", "/my_", "/mnt/vendor/my_",
        "/mnt/vendor/mi_", "/mi_", "/mnt/opex", "/mnt/product",
        "/mnt/vendor/cust", "/mnt/vendor/oem", "/mnt/vendor/preload",
        "/prism", "/optics", "/carrier", "/omr", "/spu",
        "/vgc", "/oem", "/cust", "/hw_product", "/version",
        "/preas", "/preload", "/odm_ext", "/fsg", "/idd", "/xrom"
    };
    for (size_t i = 0; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
        size_t len = strlen(k_prefixes[i]);
        if (strncmp(s, k_prefixes[i], len) != 0) continue;
        /* Prefixes ending in '_' (/my_, /mi_, /mnt/vendor/my_, /mnt/vendor/mi_) match OEM family names;
         * all other partition prefixes require an exact path boundary so /system_ksu cannot bypass! */
        if (k_prefixes[i][len - 1] == '_' || s[len] == '\0' || s[len] == '/') return 1;
    }
    return 0;
}

int hb_is_legit_oem_overlay(const hb_mnt_t *m) {
    if (!m || strstr(m->fs_type, "overlay") == NULL) return 0;
    /* 1. Must be read-only */
    if (!m->is_ro) return 0;
    /* 2. Must NOT contain upperdir= or workdir= */
    if (strstr(m->super_opts, "upperdir=") != NULL || strstr(m->super_opts, "workdir=") != NULL) return 0;
    /* 3. Must NOT reference /data/, /cache/, /debug_ramdisk, /mnt/adb, /dev/ */
    if (strstr(m->super_opts, "/data/") != NULL ||
        strstr(m->super_opts, "/cache/") != NULL ||
        strstr(m->super_opts, "/debug_ramdisk") != NULL ||
        strstr(m->super_opts, "/mnt/adb") != NULL ||
        strstr(m->super_opts, "/dev/") != NULL) return 0;

    /* 4. Every colon-separated segment in lowerdir= must reside inside RO system/OEM prefixes */
    const char *ld = strstr(m->super_opts, "lowerdir=");
    if (!ld) return 0;
    ld += 9;
    const char *end = strchr(ld, ',');
    size_t ld_len = end ? (size_t)(end - ld) : strlen(ld);
    if (ld_len == 0 || ld_len >= sizeof(m->super_opts) - 16) return 0;

    char copy[1024];
    memcpy(copy, ld, ld_len);
    copy[ld_len] = '\0';

    int segs = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ":", &saveptr); tok; tok = strtok_r(NULL, ":", &saveptr)) {
        segs++;
        if (!hb_is_ro_oem_prefix(tok)) return 0;
    }
    return segs > 0;
}

int hb_is_ro_system_partition(const char *mp) {
    static const char *const k_roots[] = {
        "/system", "/vendor", "/product", "/odm", "/system_ext",
        "/vendor_dlkm", "/system_dlkm",
        "/my_product", "/my_stock", "/my_region", "/my_preload",
        "/my_heytap", "/my_engineering", "/my_bigball", "/my_carrier",
        "/my_manifest", "/my_company",
        "/mi_ext", "/mnt/vendor/mi_ext", "/mi_product", "/mnt/vendor/mi_product",
        "/prism", "/optics", "/vgc", "/hw_product", "/cust", "/odm_ext"
    };
    for (size_t i = 0; i < sizeof(k_roots) / sizeof(k_roots[0]); i++) {
        if (strcmp(mp, k_roots[i]) == 0) return 1;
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
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            lines++;
            char tmp[512];
            if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
            memcpy(tmp, p, len);
            tmp[len] = '\0';
            int mid = 0, pid = 0;
            unsigned maj = 0, min = 0;
            char root[96] = "", mp[160] = "", opts[96] = "";
            if (sscanf(tmp, "%d %d %u:%u %95s %159s %95s", &mid, &pid, &maj, &min, root, mp, opts) == 7) {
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
                    if ((size_t)cl >= sizeof(canon)) cl = (int)sizeof(canon) - 1;
                    for (int k = 0; k < cl; k++) {
                        h ^= (uint8_t)canon[k];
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

static int hb_path_matches_mp(const char *path, const char *mp) {
    size_t mplen = strlen(mp);
    if (mplen == 1 && mp[0] == '/') return path[0] == '/';
    if (strncmp(path, mp, mplen) != 0) return 0;
    return (path[mplen] == '\0' || path[mplen] == '/');
}

const hb_mnt_t *hb_find_covering_mount(const hb_mnt_t *mnts, int n, const char *path) {
    const hb_mnt_t *best = NULL;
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

/* ============================================================================
 * VMA Binary Search (ARM64 TBI/MTE & XPACI Tag-Safe) & ART JIT Verifier
 * ============================================================================ */
const hb_vma_t *hb_find_vma(const hb_proc_snap_t *snap, uintptr_t raw_addr, int is_code) {
    if (!snap || !snap->vmas || snap->vma_count <= 0) return NULL;
    uintptr_t addr = is_code ? hb_strip_code_ptr(raw_addr) : hb_strip_data_ptr(raw_addr);
    int lo = 0, hi = snap->vma_count - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (addr < snap->vmas[mid].start) hi = mid - 1;
        else if (addr >= snap->vmas[mid].end) lo = mid + 1;
        else return &snap->vmas[mid];
    }
    return NULL;
}

int hb_is_range_readable(const hb_proc_snap_t *snap, uintptr_t raw_addr, size_t len) {
    uintptr_t addr = hb_strip_data_ptr(raw_addr);
    if (addr == 0 || len == 0) return 0;
    uintptr_t cur = addr;
    uintptr_t end = addr + len;
    if (end < addr) return 0;
    while (cur < end) {
        const hb_vma_t *v = hb_find_vma(snap, cur, 0);
        if (!v || !v->r) return 0;
        if (v->end >= end) return 1;
        cur = v->end;
    }
    return 1;
}

/* Verified ART JIT check (Android 13-17):
 * Real ART JIT exec mappings are MAP_SHARED (s=1) and share an inode with a
 * paired /memfd:jit* or [anon_shmem:dalvik-*jit*] mapping; private (r-xp)
 * fake "jit-cache" mappings are rejected! */
int hb_is_verified_art_jit(const hb_proc_snap_t *snap, const hb_vma_t *v) {
    if (!v || !v->path[0]) return 0;
    int name_match = (strstr(v->path, "dalvik-jit-code-cache") != NULL ||
                      strstr(v->path, "dalvik-zygote-jit-code-cache") != NULL ||
                      strstr(v->path, "jit-zygote-cache") != NULL ||
                      strstr(v->path, "jit-cache") != NULL);
    if (!name_match) return 0;

    /* Android 14-17 standard: MAP_SHARED (r-xs) with matching shmem inode */
    if (v->s && v->inode != 0 && snap) {
        for (int i = 0; i < snap->vma_count; i++) {
            const hb_vma_t *o = &snap->vmas[i];
            if (o != v && o->s && o->inode == v->inode &&
                (strstr(o->path, "jit") != NULL)) {
                return 1;
            }
        }
        /* Even single shared jit-zygote-cache (e.g. if ro map omitted) is MAP_SHARED + dev 00:01 */
        if (v->dev_major == 0 && (v->dev_minor == 1 || v->dev_minor == 0)) return 1;
    }
    /* Android 13 legacy fallback: [anon:dalvik-jit-code-cache] (no \x7fELF header) */
    if (strncmp(v->path, "[anon:dalvik-jit-code-cache", 27) == 0 ||
        strncmp(v->path, "[anon:dalvik-zygote-jit-code-cache", 34) == 0) {
        return 1;
    }
    return 0;
}

/* Strictly the 6 ELFs guaranteed preloaded before Zygote fork() */
int hb_is_preloaded_core_elf(const char *path) {
    if (!path || !path[0]) return 0;
    const char *base = strrchr(path, '/');
    base = base ? (base + 1) : path;
    static const char *const k_pre[] = {
        "app_process64", "libc.so", "libandroid_runtime.so",
        "libart.so", "libbinder.so", "linker64"
    };
    for (size_t i = 0; i < sizeof(k_pre) / sizeof(k_pre[0]); i++) {
        if (strcmp(base, k_pre[i]) == 0) return 1;
    }
    return 0;
}

/* Parse on-disk ELF PT_NOTE for GNU_PROPERTY_AARCH64_FEATURE_1_BTI (0xc0000000 bit 0x1) */
int hb_elf_has_bti_note(const char *path) {
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;

    Elf64_Ehdr eh;
    if (hb_raw_syscall6(__NR_pread64, fd, (long)(uintptr_t)&eh, sizeof(eh), 0, 0, 0) != (long)sizeof(eh) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_phnum > 64) {
        hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }

    int has_bti = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        long off = (long)(eh.e_phoff + (uint64_t)i * eh.e_phentsize);
        if (hb_raw_syscall6(__NR_pread64, fd, (long)(uintptr_t)&ph, sizeof(ph), off, 0, 0) != (long)sizeof(ph)) {
            continue;
        }
        if (ph.p_type != PT_NOTE || ph.p_filesz == 0 || ph.p_filesz > 8192) continue;
        uint8_t nbuf[8192];
        long nr = hb_raw_syscall6(__NR_pread64, fd, (long)(uintptr_t)nbuf, (long)ph.p_filesz, (long)ph.p_offset, 0, 0);
        if (nr < 16) continue;

        size_t pos = 0;
        while (pos + 12 <= (size_t)nr) {
            uint32_t namesz, descsz, type;
            memcpy(&namesz, nbuf + pos, 4);
            memcpy(&descsz, nbuf + pos + 4, 4);
            memcpy(&type, nbuf + pos + 8, 4);
            size_t name_off = pos + 12;
            size_t desc_off = name_off + ((namesz + 3u) & ~3u);
            size_t next_pos = desc_off + ((descsz + 3u) & ~3u);
            if (next_pos > (size_t)nr || next_pos <= pos) break;

            /* NT_GNU_PROPERTY_TYPE_0 == 5, name == "GNU\0" */
            if (type == 5 && namesz == 4 && memcmp(nbuf + name_off, "GNU", 4) == 0) {
                size_t dp = desc_off;
                size_t dend = desc_off + descsz;
                while (dp + 8 <= dend) {
                    uint32_t pr_type, pr_datasz;
                    memcpy(&pr_type, nbuf + dp, 4);
                    memcpy(&pr_datasz, nbuf + dp + 4, 4);
                    size_t dstart = dp + 8;
                    size_t dnext = dstart + ((pr_datasz + 7u) & ~7u);
                    if (dnext > dend || dnext <= dp) break;
                    if (pr_type == 0xc0000000U && pr_datasz >= 4) {
                        uint32_t feat = 0;
                        memcpy(&feat, nbuf + dstart, 4);
                        if (feat & 0x1U) has_bti = 1;
                    }
                    dp = dnext;
                }
            }
            pos = next_pos;
        }
    }

    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    return has_bti;
}

/* ============================================================================
 * Phase 0a Frozen Process Snapshot Builders
 * ============================================================================ */
static void parse_smaps_buffer(hb_proc_snap_t *snap, char *buf, int is_smaps) {
    snap->vma_cap = 4096;
    snap->vmas = (hb_vma_t *)calloc((size_t)snap->vma_cap, sizeof(hb_vma_t));
    snap->vma_count = 0;
    if (!snap->vmas || !buf) return;

    hb_vma_t *cur = NULL;
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        /* Detect VMA header line: starts with hex addr and contains '-' */
        if (isxdigit((unsigned char)line[0]) && strchr(line, '-') != NULL && strchr(line, ':') != NULL) {
            unsigned long long s = 0, e = 0, off = 0, ino = 0;
            unsigned int dmaj = 0, dmin = 0;
            char perm[8] = "", path[256] = "";
            int m = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %255[^\n]",
                           &s, &e, perm, &off, &dmaj, &dmin, &ino, path);
            if (m >= 7 && snap->vma_count < HB_MAX_VMAS) {
                if (snap->vma_count >= snap->vma_cap) {
                    int ncap = snap->vma_cap * 2;
                    if (ncap > HB_MAX_VMAS) ncap = HB_MAX_VMAS;
                    hb_vma_t *nv = (hb_vma_t *)realloc(snap->vmas, (size_t)ncap * sizeof(hb_vma_t));
                    if (!nv) break;
                    snap->vmas = nv;
                    snap->vma_cap = ncap;
                }
                cur = &snap->vmas[snap->vma_count++];
                memset(cur, 0, sizeof(*cur));
                cur->start = (uintptr_t)s;
                cur->end = (uintptr_t)e;
                cur->offset = (unsigned long)off;
                cur->dev_major = dmaj;
                cur->dev_minor = dmin;
                cur->inode = (uint64_t)ino;
                cur->r = (perm[0] == 'r');
                cur->w = (perm[1] == 'w');
                cur->x = (perm[2] == 'x');
                cur->p = (perm[3] == 'p');
                cur->s = (perm[3] == 's');
                cur->size_kb = (long)((e - s) / 1024ULL);
                if (m >= 8) {
                    char *p = path;
                    while (*p == ' ' || *p == '\t') p++;
                    snprintf(cur->path, sizeof(cur->path), "%s", p);
                }
                if (cur->path[0]) {
                    if (strstr(cur->path, "adreno") || strstr(cur->path, "libGLES_mali") ||
                        strstr(cur->path, "libvulkan_") || strstr(cur->path, "libIMGegl") ||
                        strstr(cur->path, "libxclipse") || strstr(cur->path, "webviewchromium") ||
                        strstr(cur->path, "monochrome") || strstr(cur->path, "trichrome") ||
                        strstr(cur->path, "libxwebcore") || strstr(cur->path, "libflutter")) {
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
                /* Check space-delimited two-letter flags "bt", "mt", and "lo" */
                char *saveptr = NULL;
                for (char *t = strtok_r(vf, " \t", &saveptr); t; t = strtok_r(NULL, " \t", &saveptr)) {
                    if (strcmp(t, "bt") == 0) cur->has_bt = 1;
                    else if (strcmp(t, "mt") == 0) cur->has_mt = 1;
                    else if (strcmp(t, "lo") == 0) cur->has_lo = 1;
                }
            }
        }
        line = nl ? (nl + 1) : NULL;
    }

    /* Check libc.so BTI baseline */
    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        if (v->x && strstr(v->path, "/libc.so") != NULL) {
            if (v->has_bt) snap->libc_has_bt = 1;
        }
    }
}

static int count_buf_lines(const char *buf, const char *prefix) {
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

static void load_mounts_snapshot(hb_proc_snap_t *snap) {
    snap->mnts = (hb_mnt_t *)calloc(HB_MAX_MOUNTS, sizeof(hb_mnt_t));
    snap->mnt_count = 0;
    snap->mountinfo_lines = -1;
    snap->mounts_lines = -1;
    snap->mountstats_lines = -1;
    snap->mountstats_errno = 0;

    char *mi_buf = NULL, *m_buf = NULL, *ms_buf = NULL;
    int err = 0;

    if (hb_raw_read_file("/proc/self/mountinfo", &mi_buf, NULL, &err) == 0 && mi_buf) {
        snap->ro_mount_hash = hb_hash_ro_mountinfo_buf(mi_buf, &snap->mountinfo_lines, &snap->ro_mount_lines, NULL);
        char *line = mi_buf;
        while (line && *line && snap->mnts && snap->mnt_count < HB_MAX_MOUNTS) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';

            hb_mnt_t *m = &snap->mnts[snap->mnt_count];
            memset(m, 0, sizeof(*m));
            if (sscanf(line, "%d %d %u:%u %159s %223s %191s",
                       &m->mnt_id, &m->parent_id, &m->major, &m->minor,
                       m->root, m->mp, m->opts) == 7) {
                m->is_ro = (strncmp(m->opts, "ro,", 3) == 0 || strcmp(m->opts, "ro") == 0 ||
                            strstr(m->opts, ",ro,") != NULL ||
                            (strlen(m->opts) >= 3 && strcmp(m->opts + strlen(m->opts) - 3, ",ro") == 0));
                char *sep = strstr(line, " - ");
                if (sep) {
                    /* Optional fields sit between opts and " - " */
                    *sep = '\0';
                    const char *mp_tag = strstr(line, " master:");
                    if (mp_tag != NULL) {
                        m->has_master = 1;
                        int mid = atoi(mp_tag + 8);
                        if (mid > 0) m->master_id = mid;
                    }
                    const char *sp_tag = strstr(line, " shared:");
                    if (sp_tag != NULL) {
                        m->has_shared = 1;
                        int sid = atoi(sp_tag + 8);
                        if (sid > 0) m->shared_id = sid;
                    }
                    sscanf(sep + 3, "%39s %159s %1023[^\n]", m->fs_type, m->source, m->super_opts);
                    /* Also check super_opts for ro if vfs opts omitted it */
                    if (!m->is_ro && (strncmp(m->super_opts, "ro,", 3) == 0 || strcmp(m->super_opts, "ro") == 0)) {
                        m->is_ro = 1;
                    }
                    m->is_oem_legit_ovl = hb_is_legit_oem_overlay(m);
                }
                snap->mnt_count++;
            }
            line = nl ? (nl + 1) : NULL;
        }
        free(mi_buf);
    }

    if (hb_raw_read_file("/proc/self/mounts", &m_buf, NULL, &err) == 0 && m_buf) {
        snap->mounts_lines = count_buf_lines(m_buf, NULL);
        free(m_buf);
    }

    if (hb_raw_read_file("/proc/self/mountstats", &ms_buf, NULL, &snap->mountstats_errno) == 0 && ms_buf) {
        snap->mountstats_lines = count_buf_lines(ms_buf, "device ");
        free(ms_buf);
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
        if (getcwd(cwd, sizeof(cwd)) != NULL && strncmp(cwd, "/data/", 6) == 0 &&
            hb_raw_statx(AT_FDCWD, cwd, AT_SYMLINK_NOFOLLOW, HB_STATX_MNT_ID_UNIQUE, &data_stx64) == 0 &&
            (data_stx64.stx_mask & HB_STATX_MNT_ID_UNIQUE)) {
            snap->data_mnt_id_unique = data_stx64.stx_mnt_id;
        }
    }
}

static void load_auxv_snapshot(hb_proc_snap_t *snap) {
    memset(&snap->auxv, 0, sizeof(snap->auxv));
    char *buf = NULL;
    size_t len = 0;
    if (hb_raw_read_file("/proc/self/auxv", &buf, &len, NULL) == 0 && buf && len >= 16) {
        snap->auxv.auxv_file_ok = 1;
        size_t pairs = len / (2 * sizeof(uint64_t));
        const uint64_t *p = (const uint64_t *)buf;
        for (size_t i = 0; i < pairs; i++) {
            uint64_t k = p[i * 2];
            uint64_t v = p[i * 2 + 1];
            if (k == 0) break;
            switch (k) {
                case AT_PHDR:         snap->auxv.at_phdr = (uintptr_t)v; break;
                case AT_PHENT:        snap->auxv.at_phent = (uintptr_t)v; break;
                case AT_PHNUM:        snap->auxv.at_phnum = (uintptr_t)v; break;
                case AT_BASE:         snap->auxv.at_base = (uintptr_t)v; break;
                case AT_ENTRY:        snap->auxv.at_entry = (uintptr_t)v; break;
                case AT_SYSINFO_EHDR: snap->auxv.at_sysinfo_ehdr = (uintptr_t)v; break;
                case AT_HWCAP:        snap->auxv.at_hwcap = (uintptr_t)v; break;
                case AT_HWCAP2:       snap->auxv.at_hwcap2 = (uintptr_t)v; break;
                default: break;
            }
        }
        free(buf);
    }
}

static int dl_collect_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    hb_proc_snap_t *snap = (hb_proc_snap_t *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_memsz == 0) continue;
        if (snap->dl_seg_count >= HB_MAX_DL_SEGS) break;
        if (snap->dl_seg_count >= snap->dl_seg_cap) {
            int ncap = snap->dl_seg_cap ? snap->dl_seg_cap * 2 : 512;
            if (ncap > HB_MAX_DL_SEGS) ncap = HB_MAX_DL_SEGS;
            hb_dl_exec_seg_t *ns = (hb_dl_exec_seg_t *)realloc(snap->dl_segs, (size_t)ncap * sizeof(*ns));
            if (!ns) break;
            snap->dl_segs = ns;
            snap->dl_seg_cap = ncap;
        }
        hb_dl_exec_seg_t *seg = &snap->dl_segs[snap->dl_seg_count++];
        memset(seg, 0, sizeof(*seg));
        seg->base = (uintptr_t)info->dlpi_addr;
        uintptr_t s = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t e = s + (uintptr_t)ph->p_memsz;
        /* Page-align down/up to match VMA ranges */
        size_t pg = snap->page_size ? snap->page_size : 4096;
        seg->start = s & ~(pg - 1);
        seg->end   = (e + pg - 1) & ~(pg - 1);
        snprintf(seg->name, sizeof(seg->name), "%s", info->dlpi_name ? info->dlpi_name : "");
    }
    return 0;
}

static void load_fds_snapshot(hb_proc_snap_t *snap) {
    snap->fds = (hb_fd_entry_t *)calloc(HB_MAX_FDS, sizeof(hb_fd_entry_t));
    snap->fd_count = 0;
    if (!snap->fds) return;

    long dirfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/proc/self/fd",
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (dirfd < 0) return;

    char dbuf[8192];
    for (;;) {
        long nread = hb_raw_syscall6(__NR_getdents64, dirfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
        if (nread <= 0) break;
        long pos = 0;
        while (pos < nread && snap->fd_count < HB_MAX_FDS) {
            const hb_dirent64_t *de = (const hb_dirent64_t *)(dbuf + pos);
            if (de->d_reclen == 0 || pos + de->d_reclen > nread) break;
            pos += de->d_reclen;
            if (!isdigit((unsigned char)de->d_name[0])) continue;
            int fdnum = atoi(de->d_name);
            if (fdnum == (int)dirfd) continue;

            char target[320];
            long rl = hb_raw_syscall6(__NR_readlinkat, dirfd, (long)(uintptr_t)de->d_name,
                                      (long)(uintptr_t)target, sizeof(target) - 1, 0, 0);
            if (rl <= 0) continue;
            target[rl] = '\0';

            hb_fd_entry_t *fe = &snap->fds[snap->fd_count++];
            memset(fe, 0, sizeof(*fe));
            fe->fd_num = fdnum;
            fe->seals = -1;
            fe->peer_uid = -1;
            fe->peer_pid = -1;
            snprintf(fe->target, sizeof(fe->target), "%s", target);

            if (strncmp(target, "/memfd:", 7) == 0 || strstr(target, "memfd:") != NULL) {
                long s = hb_raw_syscall6(__NR_fcntl, fdnum, F_GET_SEALS, 0, 0, 0, 0);
                if (s >= 0) fe->seals = (int)s;
            } else if (strncmp(target, "socket:[", 8) == 0) {
                struct ucred uc;
                socklen_t ulen = sizeof(uc);
                if (getsockopt(fdnum, SOL_SOCKET, SO_PEERCRED, &uc, &ulen) == 0) {
                    fe->peer_uid = (int)uc.uid;
                    fe->peer_pid = (int)uc.pid;
                }
                struct sockaddr_storage ss;
                socklen_t slen = sizeof(ss);
                if (getpeername(fdnum, (struct sockaddr *)&ss, &slen) == 0 && ss.ss_family == AF_UNIX) {
                    const struct sockaddr_un *su = (const struct sockaddr_un *)&ss;
                    size_t plen = (slen > offsetof(struct sockaddr_un, sun_path))
                                      ? (size_t)(slen - offsetof(struct sockaddr_un, sun_path))
                                      : 0;
                    if (plen > 0) {
                        if (su->sun_path[0] == '\0' && plen > 1) {
                            size_t c = plen - 1;
                            if (c >= sizeof(fe->peer_addr) - 2) c = sizeof(fe->peer_addr) - 2;
                            fe->peer_addr[0] = '@';
                            memcpy(fe->peer_addr + 1, su->sun_path + 1, c);
                            fe->peer_addr[c + 1] = '\0';
                        } else {
                            size_t c = plen;
                            if (c >= sizeof(fe->peer_addr) - 1) c = sizeof(fe->peer_addr) - 1;
                            memcpy(fe->peer_addr, su->sun_path, c);
                            fe->peer_addr[c] = '\0';
                        }
                    }
                }
            }
        }
    }
    hb_raw_syscall6(__NR_close, dirfd, 0, 0, 0, 0, 0);
}

void hb_snapshot_init(hb_ctx_t *ctx) {
    if (!ctx || ctx->snap.initialized) return;
    hb_proc_snap_t *snap = &ctx->snap;
    memset(snap, 0, sizeof(*snap));

    long pg = sysconf(_SC_PAGESIZE);
    snap->page_size = (pg > 0) ? (size_t)pg : 4096;

    /* Parse kernel version (major.minor) */
    struct utsname u;
    if (uname(&u) == 0) {
        sscanf(u.release, "%d.%d", &snap->kernel_major, &snap->kernel_minor);
    }

    unsigned long hwcap = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    snap->has_paca = (hwcap & HWCAP_PACA) != 0;
    snap->has_bti  = (hwcap2 & HWCAP2_BTI) != 0;
    snap->has_mte  = (hwcap2 & (HWCAP2_MTE | HWCAP2_MTE3)) != 0;

    /* 1. Freeze /proc/self/smaps FIRST (before any other snapshot reads/allocations) */
    char *sm_buf = NULL;
    if (hb_raw_read_file("/proc/self/smaps", &sm_buf, NULL, NULL) == 0 && sm_buf) {
        snap->smaps_ok = 1;
        parse_smaps_buffer(snap, sm_buf, 1);
        free(sm_buf);
    } else if (hb_raw_read_file("/proc/self/maps", &sm_buf, NULL, NULL) == 0 && sm_buf) {
        snap->smaps_ok = 0;
        parse_smaps_buffer(snap, sm_buf, 0);
        free(sm_buf);
    }

    /* 2. Freeze auxv, mounts, fds, dl_iterate_phdr, CPU affinity */
    load_auxv_snapshot(snap);
    load_mounts_snapshot(snap);
    load_fds_snapshot(snap);
    dl_iterate_phdr(dl_collect_cb, snap);

    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        snap->init_affinity_cpus = CPU_COUNT(&set);
    }

    /* Mirror hardware capabilities into report */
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

/* ============================================================================
 * Phase 1 Consolidated Bounded Read-Only VFS Walk (Feeds C1, C3, C5, C2/C4 cands)
 * ============================================================================ */
static int hb_mntid_in_mountinfo(const hb_proc_snap_t *snap, uint32_t mnt_id) {
    for (int i = 0; i < snap->mnt_count; i++) {
        if ((uint32_t)snap->mnts[i].mnt_id == mnt_id) return 1;
    }
    return 0;
}

static unsigned long hb_expected_magic(const char *fs_type) {
    if (strcmp(fs_type, "erofs") == 0) return EROFS_SUPER_MAGIC_V1;
    if (strcmp(fs_type, "ext4") == 0)  return EXT4_SUPER_MAGIC;
    if (strcmp(fs_type, "f2fs") == 0)  return F2FS_SUPER_MAGIC;
    if (strcmp(fs_type, "tmpfs") == 0) return TMPFS_MAGIC;
    if (strstr(fs_type, "overlay") != NULL) return OVERLAYFS_SUPER_MAGIC;
    return 0;
}

static int hb_check_cursor_sig(uint64_t uoff) {
    uint16_t hi16  = (uint16_t)((uoff >> 48) & 0xffffU);
    uint16_t mid16 = (uint16_t)((uoff >> 32) & 0xffffU);
    if (hi16 == 0x686dU || mid16 == 0x686dU) return 1; /* "hm" hybridmount */
    if (hi16 == 0x6e6dU || mid16 == 0x6e6dU) return 2; /* "nm" NoMount */
    if (uoff >= 0x1000000000000000ULL && uoff < 0x1000000000100000ULL) return 3; /* KASUMI_MAGIC_POS */
    return 0;
}

/* Kasumi API 19 hardcodes synthetic vnode inode numbers sequentially in [0xC0000000, 0xFFFFFF00)
 * (core/kasumi_identity.c:13-14). Verify both the exact magic band AND physical FS impossibility
 * (pure EROFS max nid = total_bytes/32 -> 2x margin /16; pure EXT4 max ino = f_files). */
static int hb_is_kasumi_synthetic_ino(uint64_t ino, const struct statfs *sfs) {
    if (ino < 0xC0000000ULL || ino >= 0xFFFFFF00ULL || !sfs) return 0;
    if ((unsigned long)sfs->f_type == EROFS_SUPER_MAGIC_V1) {
        if (sfs->f_blocks > 0 && sfs->f_bsize >= 4096) {
            uint64_t max_nid_safe = ((uint64_t)sfs->f_blocks * (uint64_t)sfs->f_bsize) / 16ULL;
            if (max_nid_safe > 0 && ino >= max_nid_safe) return 1;
        }
    } else if ((unsigned long)sfs->f_type == EXT4_SUPER_MAGIC) {
        if (sfs->f_files > 0 && ino > (uint64_t)sfs->f_files) return 1;
    }
    return 0;
}

static void hb_record_c2_candidate(hb_vfs_walk_t *w, const char *path,
                                   uint32_t maj, uint32_t min, uint64_t ino,
                                   int is_erofs, int priority) {
    if (!priority && w->c2_cand_count >= HB_MAX_SAMPLES) return;
    /* Deduplicate */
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

static void hb_walk_ro_dir(
    hb_ctx_t *ctx,
    const hb_mnt_t *part_mnt,
    const char *dir_path,
    int depth,
    int max_depth,
    int *part_scanned,
    int part_limit
) {
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;

    if (depth > max_depth || *part_scanned >= part_limit) return;

    const hb_mnt_t *dir_cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, dir_path);
    if (!dir_cov) return;

    /* If mountinfo explicitly shows a legitimate OEM read-only overlay covering this dir, skip it! */
    if (dir_cov != part_mnt) {
        if (dir_cov->is_oem_legit_ovl) return;
        /* Non-OEM child mount under RO partition: let C5 mountinfo audit report it; do not mix FS baselines */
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

    /* Record (parent, child) dir pairs for Phase 3B C4 renameat2 oracle */
    if (depth == 0 && w->c4_pair_count < HB_MAX_SAMPLES) {
        int idx = w->c4_pair_count++;
        snprintf(w->c4_parents[idx], sizeof(w->c4_parents[0]), "%s", part_mnt->mp);
        snprintf(w->c4_children[idx], sizeof(w->c4_children[0]), "%s", dir_path);
    }

    w->total_dirs++;

    unsigned long exp_magic = hb_expected_magic(part_mnt->fs_type);
    int dir_is_erofs = (dsfs.f_type == EROFS_SUPER_MAGIC_V1 && exp_magic == EROFS_SUPER_MAGIC_V1);

    /* C5 on directory itself: hidden mount / tmpfs skeleton / overlay over declared EROFS/EXT4 */
    if (exp_magic != 0 && (unsigned long)dsfs.f_type != exp_magic) {
        w->c5_hidden_dev_hits++;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: f_type=0x%lx != decl=%s(0x%lx) dev=%u:%u",
                     dir_path, (unsigned long)dsfs.f_type, part_mnt->fs_type, exp_magic,
                     dstx.stx_dev_major, dstx.stx_dev_minor);
        }
    }
    int is_soter_parent_dir = (strcmp(dir_path, "/system_ext/app") == 0 ||
                               strcmp(dir_path, "/system/app") == 0 ||
                               strcmp(dir_path, "/product/app") == 0 ||
                               strcmp(dir_path, "/vendor/app") == 0);
    int is_soter_dir = is_soter_parent_dir || (strstr(dir_path, "/SoterService") != NULL);
    if ((dstx.stx_mask & HB_STATX_MNT_ID) && (uint32_t)dstx.stx_mnt_id != (uint32_t)part_mnt->mnt_id) {
        if (!hb_mntid_in_mountinfo(snap, (uint32_t)dstx.stx_mnt_id)) {
            w->c5_ghost_mntid_hits++;
        } else {
            w->c5_hidden_dev_hits++;
        }
        if (is_soter_dir) w->c3_soter_app_dir_anom = 1;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: stx_mnt_id=%llu != part_mnt_id=%d",
                     dir_path, (unsigned long long)dstx.stx_mnt_id, part_mnt->mnt_id);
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

    /* Check 64-bit STATX_MNT_ID_UNIQUE on directory (+ J5 late-load time-arrow check on 5 core partitions) */
    hb_statx_t dstx64;
    uint64_t dir_uniq_id = 0;
    int is_core_first_stage_part = (strcmp(part_mnt->mp, "/system") == 0 ||
                                    strcmp(part_mnt->mp, "/vendor") == 0 ||
                                    strcmp(part_mnt->mp, "/product") == 0 ||
                                    strcmp(part_mnt->mp, "/system_ext") == 0 ||
                                    strcmp(part_mnt->mp, "/odm") == 0);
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
                         dir_path, (unsigned long long)dir_uniq_id,
                         (unsigned long long)snap->data_mnt_id_unique);
            }
        }
    }

    char dir_ctx[96] = "";
    long dcl = hb_raw_syscall6(__NR_lgetxattr, (long)(uintptr_t)dir_path,
                               (long)(uintptr_t)"security.selinux",
                               (long)(uintptr_t)dir_ctx, sizeof(dir_ctx) - 1, 0, 0);
    if (dcl > 0) dir_ctx[dcl] = '\0';

    /* Open directory via raw syscall and iterate with raw getdents64 (for C3 physical invariants!) */
    long dirfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)dir_path,
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (dirfd < 0) return;

    char subdirs[32][320];
    int n_sub = 0;
    int total_entries = 0;
    int visible_dt_dirs = 0;
    int dirent_eof_clean = 0;
    char prev_name[256] = "";

    /* V1: EROFS dirent byte accounting across complete getdents64 stream (O(1) memory) */
    uint64_t erofs_bsz = (dsfs.f_bsize > 0) ? (uint64_t)dsfs.f_bsize : 4096ULL;
    uint64_t erofs_prev_pos = 0;
    uint64_t erofs_prev_doff = 0;
    uint64_t erofs_active_blk = 0;
    uint64_t erofs_last_blk_bytes = 0;
    int erofs_i2_gaps = 0;
    int erofs_i2_bhead = 0;
    int erofs_special_eof = 0;
    char erofs_gap_ev[160] = "";

    /* Track distinct mnt_ids inside this directory for Magic Mount starburst detection */
    uint32_t seen_mnts[8];
    int seen_mnt_cnt = 0;
    if (dstx.stx_mask & HB_STATX_MNT_ID) {
        seen_mnts[seen_mnt_cnt++] = (uint32_t)dstx.stx_mnt_id;
    }

    char dbuf[8192];
    for (;;) {
        long nread = hb_raw_syscall6(__NR_getdents64, dirfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
        if (nread == 0) {
            dirent_eof_clean = 1;
            break;
        }
        if (nread < 0) break;

        long pos = 0;
        while (pos < nread) {
            const hb_dirent64_t *de = (const hb_dirent64_t *)(dbuf + pos);
            if (de->d_reclen == 0 || pos + de->d_reclen > nread) break;
            pos += de->d_reclen;
            int ent_idx = total_entries++;

            if (dir_is_erofs) {
                uint64_t cur_pos = (ent_idx == 0) ? 0ULL : erofs_prev_doff;
                uint64_t cur_doff = (uint64_t)de->d_off;
                if (cur_doff == 0x7fffffffffffffffULL || cur_doff == 0xffffffffffffffffULL) {
                    erofs_special_eof = 1;
                }
                if (ent_idx > 0 && !erofs_special_eof) {
                    uint64_t pb = erofs_prev_pos / erofs_bsz;
                    uint64_t cb = cur_pos / erofs_bsz;
                    if (cur_pos < erofs_prev_pos) {
                        erofs_i2_gaps++;
                    } else if (cb == pb) {
                        if (cur_pos - erofs_prev_pos != 12ULL) {
                            erofs_i2_gaps++;
                            if (erofs_gap_ev[0] == '\0') {
                                snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                         "step=%llu before '%s'",
                                         (unsigned long long)(cur_pos - erofs_prev_pos), de->d_name);
                            }
                        }
                    } else if ((cur_pos % erofs_bsz) != 0ULL) {
                        erofs_i2_bhead++;
                        if (erofs_gap_ev[0] == '\0') {
                            snprintf(erofs_gap_ev, sizeof(erofs_gap_ev),
                                     "blk_head_off=%llu before '%s'",
                                     (unsigned long long)(cur_pos % erofs_bsz), de->d_name);
                        }
                    }
                }
                uint64_t cur_blk = cur_pos / erofs_bsz;
                if (ent_idx == 0 || cur_blk != erofs_active_blk) {
                    erofs_active_blk = cur_blk;
                    erofs_last_blk_bytes = 0;
                }
                erofs_last_blk_bytes += 12ULL + (uint64_t)strlen(de->d_name);
                erofs_prev_pos = cur_pos;
                erofs_prev_doff = cur_doff;
            }

            int is_dot = (de->d_name[0] == '.' &&
                          (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')));

            /* C3: EROFS-strict getdents64 invariants (d_off upper bits / hm|nm sig / ASCII lex order) */
            if (dir_is_erofs && !is_dot) {
                uint64_t uoff = (uint64_t)de->d_off;
                if (uoff != 0x7fffffffffffffffULL && uoff != 0xffffffffffffffffULL) {
                    int csig = hb_check_cursor_sig(uoff);
                    uint64_t max_erofs_off = ((dstx.stx_size + 4095ULL) & ~4095ULL) + 65536ULL;
                    if (csig != 0) {
                        w->c3_cursor_sig_hits++;
                        if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                        if (w->c3_first_ev[0] == '\0') {
                            const char *sig_nm = (csig == 1) ? "0x686D(hm)" :
                                                 (csig == 2) ? "0x6E6D(nm)" : "0x1000..00(ksm)";
                            snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                     "%s/%s: VFS cursor sig %s in d_off=0x%llx (dir_sz=%llu)",
                                     dir_path, de->d_name, sig_nm,
                                     (unsigned long long)uoff, (unsigned long long)dstx.stx_size);
                        }
                    } else if ((uoff >> 32) != 0 || uoff > max_erofs_off) {
                        w->c3_doff_oob_hits++;
                        if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                        if (w->c3_first_ev[0] == '\0') {
                            snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                     "%s/%s: EROFS d_off=0x%llx > dir_sz=%llu",
                                     dir_path, de->d_name, (unsigned long long)uoff,
                                     (unsigned long long)dstx.stx_size);
                        }
                    }
                }
                if (prev_name[0] != '\0' && strcmp(prev_name, de->d_name) >= 0) {
                    w->c3_lex_order_hits++;
                    if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                    if (w->c3_first_ev[0] == '\0') {
                        snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                 "%s: EROFS ASCII lex order break ('%s' >= '%s')",
                                 dir_path, prev_name, de->d_name);
                    }
                }
                snprintf(prev_name, sizeof(prev_name), "%s", de->d_name);
            }

            if (is_dot) continue;

            char full[384];
            snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);

            /* Check child covering mount in mountinfo BEFORE per-entry checks */
            const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, full);
            int is_declared_child_mnt = (cov && cov != part_mnt);

            if (de->d_type == DT_DIR) {
                visible_dt_dirs++;
            } else if (de->d_type == DT_UNKNOWN) {
                hb_statx_t tstx;
                if (hb_raw_statx((int)dirfd, de->d_name, AT_SYMLINK_NOFOLLOW, HB_STATX_BASIC_STATS, &tstx) == 0 &&
                    S_ISDIR(tstx.stx_mode)) {
                    visible_dt_dirs++;
                }
            }

            if (is_declared_child_mnt) continue;
            if (*part_scanned >= part_limit) continue;

            hb_statx_t fstx;
            long stx_rc = hb_raw_statx((int)dirfd, de->d_name, AT_SYMLINK_NOFOLLOW,
                                       HB_STATX_BASIC_STATS | HB_STATX_BTIME | HB_STATX_MNT_ID, &fstx);
            if (stx_rc != 0) {
                /* On an immutable RO EROFS dir, a dirent just listed by getdents64 cannot vanish;
                 * SELinux denials return -EACCES, whereas -ENOENT proves VFS lookup/statx path hiding. */
                if (dir_is_erofs && stx_rc == -ENOENT) {
                    w->c3_dirent_enoent_hits++;
                    if (strcmp(dir_path, "/system_ext/app") == 0 || strcmp(dir_path, "/system/app") == 0 ||
                        strcmp(dir_path, "/product/app") == 0 || strcmp(dir_path, "/vendor/app") == 0) {
                        w->c3_soter_app_dir_anom = 1;
                    }
                    if (w->c3_first_ev[0] == '\0') {
                        snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                 "%s: getdents64 listed entry yet statx(NOFOLLOW) returned -ENOENT on RO EROFS",
                                 full);
                    }
                }
                continue;
            }

            /* Track mnt_id starburst inside directory */
            if ((fstx.stx_mask & HB_STATX_MNT_ID) && seen_mnt_cnt < 8) {
                uint32_t mid = (uint32_t)fstx.stx_mnt_id;
                int exists = 0;
                for (int k = 0; k < seen_mnt_cnt; k++) {
                    if (seen_mnts[k] == mid) { exists = 1; break; }
                }
                if (!exists) seen_mnts[seen_mnt_cnt++] = mid;
            }

            /* C5: Ghost mnt_id / hidden mount root / 32-vs-64 split on ANY entry (dir/file/symlink!) */
            int entry_is_soter = (is_soter_dir || strstr(full, "/SoterService") != NULL);
            if ((fstx.stx_mask & HB_STATX_MNT_ID) && (uint32_t)fstx.stx_mnt_id != (uint32_t)part_mnt->mnt_id) {
                if (!hb_mntid_in_mountinfo(snap, (uint32_t)fstx.stx_mnt_id)) w->c5_ghost_mntid_hits++;
                else w->c5_hidden_dev_hits++;
                if (entry_is_soter) w->c3_soter_app_dir_anom = 1;
                if (w->c5_first_ev[0] == '\0') {
                    snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                             "%s: stx_mnt_id=%llu != dir_mnt_id=%d",
                             full, (unsigned long long)fstx.stx_mnt_id, part_mnt->mnt_id);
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
                if (hb_raw_statx((int)dirfd, de->d_name, AT_SYMLINK_NOFOLLOW, HB_STATX_MNT_ID_UNIQUE, &fstx64) == 0 &&
                    (fstx64.stx_mask & HB_STATX_MNT_ID_UNIQUE) &&
                    fstx64.stx_mnt_id != dir_uniq_id) {
                    w->c5_mntid_32_64_split_hits++;
                    if (w->c5_first_ev[0] == '\0') {
                        snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                                 "%s: mnt_id_unique=%llu != dir_unique=%llu",
                                 full, (unsigned long long)fstx64.stx_mnt_id,
                                 (unsigned long long)dir_uniq_id);
                    }
                }
            }

            /* C4: Rebuilt symlink in tmpfs skeleton (under RO EROFS/EXT4, major==0 && st_blocks==0) */
            if (S_ISLNK(fstx.stx_mode)) {
                if (fstx.stx_dev_major == 0 && dstx.stx_dev_major != 0) {
                    w->c4_tmpfs_skeleton_hits++;
                    if (w->c4_skel_ev[0] == '\0') {
                        snprintf(w->c4_skel_ev, sizeof(w->c4_skel_ev),
                                 "symlink %s: anon dev=0:%u blk=%llu under block dev=%u:%u",
                                 full, fstx.stx_dev_minor, (unsigned long long)fstx.stx_blocks,
                                 dstx.stx_dev_major, dstx.stx_dev_minor);
                    }
                }
                continue;
            }

            if (S_ISDIR(fstx.stx_mode)) {
                /* KSM-T2/T3: Detect Kasumi synthetic dir vnode (0xC0000000+ or virtual-dir listxattr==0 && selinux>0) */
                int dir_ksm_ino = hb_is_kasumi_synthetic_ino(fstx.stx_ino, &dsfs);
                if (dir_ksm_ino) {
                    w->c1_kasumi_ino_hits++;
                    if (w->c1_first_ev[0] == '\0') {
                        snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                                 "dir %s: Kasumi synthetic ino=0x%llx (> FS physical bound)",
                                 full, (unsigned long long)fstx.stx_ino);
                    }
                }
                if (dir_is_erofs) {
                    uint64_t dfsm = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
                    if (dir_ksm_ino || dfsm == 0 || (fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0) {
                        char xlbuf[256], sxbuf[96];
                        long xlr = hb_raw_syscall6(__NR_llistxattr, (long)(uintptr_t)full,
                                                   (long)(uintptr_t)xlbuf, sizeof(xlbuf), 0, 0, 0);
                        long sxr = hb_raw_syscall6(__NR_lgetxattr, (long)(uintptr_t)full,
                                                   (long)(uintptr_t)"security.selinux",
                                                   (long)(uintptr_t)sxbuf, sizeof(sxbuf) - 1, 0, 0);
                        if (xlr == 0 && sxr > 0) {
                            w->c1_vdir_xattr_hits++;
                            if (w->c1_first_ev[0] == '\0') {
                                sxbuf[sxr] = '\0';
                                snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                                         "vdir %s: listxattr==0 yet security.selinux='%s' (ino=0x%llx mask=0x%llx)",
                                         full, sxbuf, (unsigned long long)fstx.stx_ino,
                                         (unsigned long long)dfsm);
                            }
                        }
                    }
                }
                if (depth < max_depth && n_sub < 32) {
                    snprintf(subdirs[n_sub++], sizeof(subdirs[0]), "%s", full);
                }
                continue;
            }

            if (!S_ISREG(fstx.stx_mode)) continue;

            (*part_scanned)++;
            w->total_files++;
            if (dir_is_erofs) w->erofs_files++;
            else w->ext4_files++;

            /* C5: Device / magic / RO flag contradiction */
            int dev_diff = (fstx.stx_dev_major != dstx.stx_dev_major || fstx.stx_dev_minor != dstx.stx_dev_minor);
            struct statfs fsfs;
            int has_sfs = (statfs(full, &fsfs) == 0);
            int magic_diff = (has_sfs && exp_magic != 0 && (unsigned long)fsfs.f_type != exp_magic);
            int rw_diff = (has_sfs && part_mnt->is_ro && !(fsfs.f_flags & ST_RDONLY));

            if (dev_diff || magic_diff || rw_diff) {
                w->c5_hidden_dev_hits++;
                if (w->c5_first_ev[0] == '\0') {
                    snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                             "%s: dev=%u:%u(dir=%u:%u) magic=0x%lx(decl=%s) ro=%d",
                             full, fstx.stx_dev_major, fstx.stx_dev_minor,
                             dstx.stx_dev_major, dstx.stx_dev_minor,
                             has_sfs ? (unsigned long)fsfs.f_type : 0UL, part_mnt->fs_type,
                             has_sfs ? ((fsfs.f_flags & ST_RDONLY) ? 1 : 0) : -1);
                }
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                       fstx.stx_ino, dir_is_erofs, 1);
                continue;
            }

            /* C3: d_ino vs stx_ino mismatch (when same dev & not mount root) */
            if (dir_is_erofs && de->d_ino != 0 && de->d_ino != fstx.stx_ino) {
                w->c3_dino_mismatch_hits++;
                if (w->c3_first_ev[0] == '\0') {
                    snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                             "%s: getdents64 d_ino=%llu != statx stx_ino=%llu",
                             full, (unsigned long long)de->d_ino, (unsigned long long)fstx.stx_ino);
                }
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                       fstx.stx_ino, dir_is_erofs, 1);
            }

            /* C3 + C7: O_PATH d_path leak + /proc/self/fdinfo/<pfd> <-> statx <-> fstatfs(f_fsid) */
            if (*part_scanned <= 120) {
                long pfd = hb_raw_syscall6(__NR_openat, (long)dirfd, (long)(uintptr_t)de->d_name,
                                           O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
                if (pfd >= 0) {
                    char fdlink[64], resolved[384];
                    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%ld", pfd);
                    long rl = hb_raw_syscall6(__NR_readlinkat, AT_FDCWD, (long)(uintptr_t)fdlink,
                                              (long)(uintptr_t)resolved, sizeof(resolved) - 1, 0, 0);
                    if (rl > 0) {
                        resolved[rl] = '\0';
                        if (strcmp(resolved, full) != 0) {
                            w->c3_dpath_leak_hits++;
                            if (w->c3_first_ev[0] == '\0') {
                                snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                                         "%s -> O_PATH d_path=%s", full, resolved);
                            }
                        }
                    }

                    /* C7: Parse /proc/self/fdinfo/<pfd> (independent fs/proc/fd.c path) + fstatfs(pfd) */
                    char fdi_path[64], fdi_buf[512];
                    snprintf(fdi_path, sizeof(fdi_path), "/proc/self/fdinfo/%ld", pfd);
                    long ifd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)fdi_path,
                                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
                    if (ifd >= 0) {
                        long nr = hb_raw_syscall6(__NR_read, ifd, (long)(uintptr_t)fdi_buf,
                                                  sizeof(fdi_buf) - 1, 0, 0, 0);
                        hb_raw_syscall6(__NR_close, ifd, 0, 0, 0, 0, 0);
                        if (nr > 0) {
                            fdi_buf[nr] = '\0';
                            int has_fd_mnt = 0, has_fd_ino = 0;
                            unsigned long long fd_mnt = 0, fd_ino = 0;
                            char *fl = fdi_buf;
                            while (fl && *fl) {
                                char *fnl = strchr(fl, '\n');
                                if (fnl) *fnl = '\0';
                                if (strncmp(fl, "mnt_id:", 7) == 0) {
                                    fd_mnt = strtoull(fl + 7, NULL, 10);
                                    has_fd_mnt = 1;
                                } else if (strncmp(fl, "ino:", 4) == 0) {
                                    fd_ino = strtoull(fl + 4, NULL, 10);
                                    has_fd_ino = 1;
                                }
                                fl = fnl ? (fnl + 1) : NULL;
                            }
                            if (has_fd_mnt || has_fd_ino) {
                                w->c7_files_checked++;
                                if (has_fd_mnt && (fstx.stx_mask & HB_STATX_MNT_ID) &&
                                    ((uint32_t)fd_mnt != (uint32_t)fstx.stx_mnt_id ||
                                     (uint32_t)fd_mnt != (uint32_t)part_mnt->mnt_id)) {
                                    w->c7_mntid_mismatch_hits++;
                                    if (w->c7_first_ev[0] == '\0') {
                                        snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                 "%s: fdinfo mnt_id=%llu != statx=%llu / part=%d",
                                                 full, fd_mnt, (unsigned long long)fstx.stx_mnt_id,
                                                 part_mnt->mnt_id);
                                    }
                                }
                                if (has_fd_ino && fstx.stx_ino != 0 && (uint64_t)fd_ino != fstx.stx_ino) {
                                    w->c7_ino_mismatch_hits++;
                                    if (w->c7_first_ev[0] == '\0') {
                                        snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                 "%s: fdinfo ino=%llu != statx stx_ino=%llu",
                                                 full, fd_ino, (unsigned long long)fstx.stx_ino);
                                    }
                                }
                                /* statfs("/proc/self/fd/<pfd>") resolves pfd's real struct path directly (works on O_PATH!) */
                                struct statfs p_sfs;
                                if (statfs(fdlink, &p_sfs) == 0) {
                                    if (p_sfs.f_type != dsfs.f_type ||
                                        memcmp(&p_sfs.f_fsid, &dsfs.f_fsid, sizeof(dsfs.f_fsid)) != 0) {
                                        w->c7_fsid_mismatch_hits++;
                                        if (w->c7_first_ev[0] == '\0') {
                                            snprintf(w->c7_first_ev, sizeof(w->c7_first_ev),
                                                     "%s: statfs(O_PATH fd) type=0x%lx/fsid != dir type=0x%lx",
                                                     full, (unsigned long)p_sfs.f_type,
                                                     (unsigned long)dsfs.f_type);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    hb_raw_syscall6(__NR_close, pfd, 0, 0, 0, 0, 0);
                }
            }

            /* KSM-T2: Kasumi synthetic inode [0xC0000000, 0xFFFFFF00) physical bound check (EROFS & EXT4!) */
            if (hb_is_kasumi_synthetic_ino(fstx.stx_ino, &dsfs)) {
                w->c1_kasumi_ino_hits++;
                if (w->c1_first_ev[0] == '\0') {
                    snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                             "%s: Kasumi synthetic ino=0x%llx (> FS physical bound, f_type=0x%lx)",
                             full, (unsigned long long)fstx.stx_ino, (unsigned long)dsfs.f_type);
                    snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                }
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                       fstx.stx_ino, dir_is_erofs, 1);
            }

            /* C1: Strict EROFS statx driver metadata invariants (immune to touch + chcon!) */
            if (dir_is_erofs) {
                uint64_t fs_mask = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
                int attr_mask_bad = (fs_mask != (HB_STATX_ATTR_COMPRESSED | HB_STATX_ATTR_IMMUTABLE));
                int no_immut = ((fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0);
                int has_btime = ((fstx.stx_mask & HB_STATX_BTIME) != 0);
                int has_enc = ((fstx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0);

                if (attr_mask_bad) w->c1_attr_mask_hits++;
                if (no_immut) w->c1_no_immutable_hits++;
                if (has_btime || has_enc) w->c1_btime_hits++;

                /* Unforgeable st_ctime anchor (defeats utimensat/touch!; forward-only > +86400s avoids OEM historical prebuilts) */
                int ctime_live = 0;
                if (dstx.stx_ctime.tv_nsec == 0 && fstx.stx_ctime.tv_nsec != 0) {
                    int64_t dt_c = fstx.stx_ctime.tv_sec - dstx.stx_ctime.tv_sec;
                    if (dt_c > 86400LL) {
                        ctime_live = 1;
                        w->c1_ctime_live_hits++;
                    }
                }

                /* Legacy sub-second mtime + SELinux mismatch corroboration */
                int legacy_hit = 0;
                char fctx[96] = "";
                if (dstx.stx_mtime.tv_nsec == 0 && fstx.stx_mtime.tv_nsec != 0) {
                    int64_t dt_m = fstx.stx_mtime.tv_sec - dstx.stx_mtime.tv_sec;
                    if (dt_m > 86400LL || dt_m < -86400LL) {
                        long fcl = hb_raw_syscall6(__NR_lgetxattr, (long)(uintptr_t)full,
                                                   (long)(uintptr_t)"security.selinux",
                                                   (long)(uintptr_t)fctx, sizeof(fctx) - 1, 0, 0);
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
                                 full, (unsigned long long)fstx.stx_attributes,
                                 (unsigned long long)fstx.stx_attributes_mask,
                                 (unsigned long long)fs_mask, has_btime,
                                 fstx.stx_ctime.tv_nsec, (unsigned long long)fstx.stx_ino,
                                 fctx[0] ? fctx : "?");
                        snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                    }
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, 1, 1);
                } else if (fstx.stx_size >= 64 && w->c2_cand_count < 8 && (*part_scanned % 25 == 1)) {
                    /* Sample clean baseline files for Phase 3B C2 mmap+W_OK check */
                    hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                           fstx.stx_ino, 1, 0);
                }
            } else if (fstx.stx_size >= 64 && w->c2_cand_count < 8 && (*part_scanned % 25 == 1)) {
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor,
                                       fstx.stx_ino, 0, 0);
            }
        }
    }
    hb_raw_syscall6(__NR_close, dirfd, 0, 0, 0, 0, 0);

    /* Post-directory checks */
    if (seen_mnt_cnt >= 2) {
        w->c5_starburst_dir_hits++;
        if (w->c5_first_ev[0] == '\0') {
            snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                     "dir %s: mnt_id starburst (%d distinct mnt_ids inside single RO dir)",
                     dir_path, seen_mnt_cnt);
        }
    }

    /* C4: tmpfs skeleton directory BOGO_DIRENT_SIZE (40 + 20 * N_non_dot_entries) */
    if (dsfs.f_type == TMPFS_MAGIC && dstx.stx_dev_major == 0 && dstx.stx_blocks == 0) {
        uint64_t expected_bogo = (uint64_t)total_entries * 20ULL;
        w->c4_tmpfs_skeleton_hits++;
        if (w->c4_skel_ev[0] == '\0') {
            snprintf(w->c4_skel_ev, sizeof(w->c4_skel_ev),
                     "tmpfs skeleton dir %s: st_blocks=0 st_size=%llu (bogo_est=%llu entries=%d)",
                     dir_path, (unsigned long long)dstx.stx_size,
                     (unsigned long long)expected_bogo, total_entries);
        }
    }

    /* C3: RO EROFS & EXT4 directory st_nlink == 2 + visible_DT_DIR & EROFS V1 byte accounting (I1/I2/I3) */
    int dir_is_ext4 = (dsfs.f_type == EXT4_SUPER_MAGIC && exp_magic == EXT4_SUPER_MAGIC);
    if ((dir_is_erofs || (dir_is_ext4 && dstx.stx_nlink >= 2)) && dirent_eof_clean) {
        uint32_t expected_nlink = (uint32_t)(2 + visible_dt_dirs);
        if (dstx.stx_nlink != expected_nlink) {
            w->c3_nlink_mismatch_hits++;
            if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
            if (w->c3_first_ev[0] == '\0') {
                snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                         "dir %s: %s st_nlink=%u != 2+subdirs(%u)",
                         dir_path, dir_is_erofs ? "EROFS" : "EXT4", dstx.stx_nlink, expected_nlink);
            }
        }
        /* V1 EROFS dirent byte accounting (resists sus_kstat size/nlink spoofing):
         * I1: final d_off == stx_size
         * I2: +12 intra-block step & block head at offset 0
         * I3: non-block-aligned tail byte closure 12*n + sum(namelen) == final_off - last_blk_start */
        if (dir_is_erofs && total_entries > 0 && !erofs_special_eof && dstx.stx_size > 0) {
            uint64_t final_off = erofs_prev_doff;
            int i1_bad = (final_off != dstx.stx_size);
            int i2_bad = (erofs_i2_gaps > 0 || erofs_i2_bhead > 0);
            int i3_bad = 0;
            int64_t hidden_bytes = 0;
            if (!i1_bad && (final_off % erofs_bsz) != 0ULL) {
                uint64_t lb = ((final_off - 1ULL) / erofs_bsz) * erofs_bsz;
                uint64_t tail_len = final_off - lb;
                if (erofs_active_blk * erofs_bsz != lb) {
                    i3_bad = 1;
                    hidden_bytes = (int64_t)tail_len;
                } else if (erofs_last_blk_bytes != tail_len) {
                    i3_bad = 1;
                    hidden_bytes = (int64_t)tail_len - (int64_t)erofs_last_blk_bytes;
                }
            }
            if (i1_bad || i2_bad || i3_bad) {
                w->c3_erofs_acct_hits++;
                if (is_soter_parent_dir) w->c3_soter_app_dir_anom = 1;
                if (w->c3_first_ev[0] == '\0') {
                    long est_namelen = (hidden_bytes > 12) ? (long)(hidden_bytes - 12) : -1;
                    snprintf(w->c3_first_ev, sizeof(w->c3_first_ev),
                             "dir %s: EROFS V1 acct I1=%d(fin=%llu,sz=%llu) I2=%d(g=%d,bh=%d%s%s) I3=%d(hidB=%lld,estName=%ld)",
                             dir_path, !i1_bad, (unsigned long long)final_off, (unsigned long long)dstx.stx_size,
                             !i2_bad, erofs_i2_gaps, erofs_i2_bhead,
                             erofs_gap_ev[0] ? ":" : "", erofs_gap_ev,
                             !i3_bad, (long long)hidden_bytes, est_namelen);
                }
            }
        }
    }

    for (int i = 0; i < n_sub && *part_scanned < part_limit; i++) {
        hb_walk_ro_dir(ctx, part_mnt, subdirs[i], depth + 1, max_depth, part_scanned, part_limit);
    }
}

/* Unthrottled high-value RO hotspot audit (immune to 160-file per-subdir quota starvation!) */
static void hb_walk_ro_hotspots(hb_ctx_t *ctx) {
    static const char *const k_hotspots[] = {
        "/system/etc/hosts",
        "/vendor/etc/vintf/manifest.xml",
        "/system/etc/selinux/plat_property_contexts",
        "/system/build.prop",
        "/vendor/build.prop",
        "/product/etc/build.prop",
        "/system/bin/sh",
        "/system/bin/app_process64",
        "/system/lib64/libc.so",
        "/system/lib64/libart.so",
        "/system/lib64/libandroid_runtime.so",
        "/system/fonts/Roboto-Regular.ttf",
        "/system/framework/framework.jar"
    };
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;

    for (size_t i = 0; i < sizeof(k_hotspots) / sizeof(k_hotspots[0]); i++) {
        const char *full = k_hotspots[i];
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
        unsigned long exp_magic = hb_expected_magic(cov->fs_type);
        int is_erofs = ((unsigned long)fsfs.f_type == EROFS_SUPER_MAGIC_V1 && exp_magic == EROFS_SUPER_MAGIC_V1);

        if (exp_magic != 0 && (unsigned long)fsfs.f_type != exp_magic) {
            w->c5_hidden_dev_hits++;
            if (w->c5_first_ev[0] == '\0') {
                snprintf(w->c5_first_ev, sizeof(w->c5_first_ev),
                         "hotspot %s: f_type=0x%lx != decl=%s(0x%lx)",
                         full, (unsigned long)fsfs.f_type, cov->fs_type, exp_magic);
            }
            continue;
        }

        if (hb_is_kasumi_synthetic_ino(fstx.stx_ino, &fsfs)) {
            w->c1_kasumi_ino_hits++;
            if (w->c1_first_ev[0] == '\0') {
                snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                         "hotspot %s: Kasumi synthetic ino=0x%llx (> FS physical bound)",
                         full, (unsigned long long)fstx.stx_ino);
                snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
            }
            hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor, fstx.stx_ino, is_erofs, 1);
        }

        if (is_erofs) {
            uint64_t fs_mask = fstx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
            int attr_mask_bad = (fs_mask != (HB_STATX_ATTR_COMPRESSED | HB_STATX_ATTR_IMMUTABLE));
            int no_immut = ((fstx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0);
            int has_btime = ((fstx.stx_mask & HB_STATX_BTIME) != 0);
            int has_enc = ((fstx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0);
            if (attr_mask_bad) w->c1_attr_mask_hits++;
            if (no_immut) w->c1_no_immutable_hits++;
            if (has_btime || has_enc) w->c1_btime_hits++;
            if (attr_mask_bad || no_immut || has_btime || has_enc) {
                if (w->c1_first_ev[0] == '\0') {
                    snprintf(w->c1_first_ev, sizeof(w->c1_first_ev),
                             "hotspot %s: attr=0x%llx mask=0x%llx(fs=0x%llx) btime=%d ino=%llu",
                             full, (unsigned long long)fstx.stx_attributes,
                             (unsigned long long)fstx.stx_attributes_mask,
                             (unsigned long long)fs_mask, has_btime,
                             (unsigned long long)fstx.stx_ino);
                    snprintf(w->c1_sample_path, sizeof(w->c1_sample_path), "%s", full);
                }
                hb_record_c2_candidate(w, full, fstx.stx_dev_major, fstx.stx_dev_minor, fstx.stx_ino, 1, 1);
            }
        }
    }
}

void hb_vfs_walk_init(hb_ctx_t *ctx) {
    if (!ctx || ctx->vfs.initialized) return;
    hb_snapshot_init(ctx);
    memset(&ctx->vfs, 0, sizeof(ctx->vfs));

    static const char *const k_subs[] = {
        "etc", "firmware", "bin", "lib64", "framework", "fonts", "overlay", "app", "priv-app"
    };

    int walked_sysext_app = 0;
    for (int i = 0; i < ctx->snap.mnt_count; i++) {
        const hb_mnt_t *m = &ctx->snap.mnts[i];
        if (!m->is_ro) continue;
        if (strcmp(m->fs_type, "erofs") != 0 && strcmp(m->fs_type, "ext4") != 0) continue;
        if (!hb_is_ro_system_partition(m->mp)) continue;

        /* Per-subdir independent quota (160 files each) so large etc/ directories NEVER starve bin/lib64/firmware! */
        const int sub_limit = 160;
        for (size_t s = 0; s < sizeof(k_subs) / sizeof(k_subs[0]); s++) {
            int sub_scanned = 0;
            char sub[280];
            snprintf(sub, sizeof(sub), "%s/%s", m->mp, k_subs[s]);
            if (strcmp(sub, "/system_ext/app") == 0) walked_sysext_app = 1;
            hb_walk_ro_dir(ctx, m, sub, 0, 2, &sub_scanned, sub_limit);
        }
    }

    /* Ensure /system_ext/app is audited once even on merged/SAR ROMs where /system_ext is not a separate mountpoint */
    if (!walked_sysext_app) {
        const hb_mnt_t *cov = hb_find_covering_mount(ctx->snap.mnts, ctx->snap.mnt_count, "/system_ext/app");
        if (cov && cov->is_ro && !cov->is_oem_legit_ovl &&
            (strcmp(cov->fs_type, "erofs") == 0 || strcmp(cov->fs_type, "ext4") == 0) &&
            hb_is_ro_system_partition(cov->mp)) {
            int sa_scanned = 0;
            hb_walk_ro_dir(ctx, cov, "/system_ext/app", 0, 1, &sa_scanned, 64);
        }
    }

    /* Explicit high-value system app dirs immune to subdirs[32] alphabetical truncation */
    static const char *const k_hotspot_dirs[] = {
        "/system_ext/app/SoterService",
        "/system/app/SoterService",
        "/product/app/SoterService",
        "/vendor/app/SoterService"
    };
    for (size_t d = 0; d < sizeof(k_hotspot_dirs) / sizeof(k_hotspot_dirs[0]); d++) {
        const hb_mnt_t *cov = hb_find_covering_mount(ctx->snap.mnts, ctx->snap.mnt_count, k_hotspot_dirs[d]);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl) continue;
        if (strcmp(cov->fs_type, "erofs") != 0 && strcmp(cov->fs_type, "ext4") != 0) continue;
        if (!hb_is_ro_system_partition(cov->mp)) continue;
        int hs_scanned = 0;
        hb_walk_ro_dir(ctx, cov, k_hotspot_dirs[d], 1, 2, &hs_scanned, 16);
    }

    hb_walk_ro_hotspots(ctx);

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

/* ============================================================================
 * Disposable fork() Safe Syscall Runner (Dynamic g_pg + SIGSYS Trap)
 * ============================================================================ */
typedef struct {
    volatile int sigsys;
    volatile long ret;
} hb_fork_shm_t;

static volatile hb_fork_shm_t *g_fork_shm = NULL;

static void hb_fork_sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info; (void)uctx;
    if (g_fork_shm) g_fork_shm->sigsys = 1;
    hb_raw_syscall6(__NR_exit_group, 99, 0, 0, 0, 0, 0);
}

int hb_fork_safe_syscall(size_t page_size, long nr, long a0, long a1, long a2,
                         long a3, long a4, long a5, long *out_ret) {
    size_t pg = page_size ? page_size : 4096;
    hb_fork_shm_t *shm = (hb_fork_shm_t *)mmap(
        NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0
    );
    if (shm == MAP_FAILED) return -1;
    shm->sigsys = 0;
    shm->ret = 0;

    pid_t pid = fork();
    if (pid < 0) {
        munmap(shm, pg);
        return -1;
    } else if (pid == 0) {
        g_fork_shm = shm;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = hb_fork_sigsys_handler;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSYS, &sa, NULL);
        shm->ret = hb_raw_syscall6(nr, a0, a1, a2, a3, a4, a5);
        hb_raw_syscall6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    } else {
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
        if (WIFSIGNALED(wst) && WTERMSIG(wst) == SIGSYS) shm->sigsys = 1;
    }

    int is_sigsys = shm->sigsys;
    if (out_ret) *out_ret = shm->ret;
    munmap(shm, pg);
    return is_sigsys;
}
